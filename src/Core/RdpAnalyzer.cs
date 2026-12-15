using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;

namespace RdpSafetyHelper.Core
{
    public enum Severity { Info, Caution, Danger }

    /// <param name="StaysInCopy">The cleaned copy still has this setting, so it must be confirmed before signing.</param>
    public sealed record Finding(Severity Severity, string Text, bool BlocksSigning = false, bool StaysInCopy = false);

    public sealed record RdpReport(
        IReadOnlyList<string> Destinations, SignatureInfo Signature,
        IReadOnlyList<Redirection> Requested, IReadOnlyList<Finding> Findings)
    {
        public string DestinationText => Destinations.Count == 0 ? "(no address)" : string.Join("; ", Destinations);
        public bool CanSign => !Findings.Any(f => f.BlocksSigning);
        public Severity Worst => Findings.Select(f => f.Severity).DefaultIfEmpty(Severity.Info).Max();
        public IReadOnlyList<string> SigningConcerns => Findings.Where(f => f.StaysInCopy).Select(f => f.Text).ToList();

        /// <summary>Files share one confirmation only if their addresses and concerns are identical.</summary>
        public string ConfirmationKey => string.Join("\n", new[] { DestinationText }.Concat(SigningConcerns));
    }

    public static class RdpAnalyzer
    {
        private const int MaxAddressLength = 200;
        private static readonly string[] AddressSettings = { "full address", "alternate full address", "gatewayhostname" };
        private static readonly string[] ProgramSettings = { "alternate shell", "remoteapplicationprogram", "remoteapplicationcmdline" };

        public static RdpReport Analyze(RdpFile file, bool isFromInternet)
        {
            var signature = RdpSignature.Read(file);
            var findings = AddressFindings(file)
                .Concat(SignatureFindings(file, signature))
                .Concat(SettingFindings(file))
                .Concat(isFromInternet
                    ? new[] { new Finding(Severity.Caution, "Windows marked this file as coming from the internet or an email.") }
                    : new Finding[0])
                .OrderByDescending(f => f.Severity)
                .ToList();
            return new RdpReport(Destinations(file), signature,
                Redirections.All.Where(r => r.IsRequestedBy(file)).ToList(), findings);
        }

        private static bool HasSecondAddress(RdpFile file)
        {
            var alternate = file.Value("alternate full address");
            return alternate.Length > 0
                && !string.Equals(alternate, file.Value("full address"), StringComparison.OrdinalIgnoreCase);
        }

        private static IReadOnlyList<string> Destinations(RdpFile file) =>
            file.Values("full address").Select(a => (Label: "", Address: a))
                .Concat(file.Values("alternate full address").Where(_ => HasSecondAddress(file)).Select(a => (Label: "alternate: ", Address: a)))
                .Concat(file.Values("gatewayhostname").Select(a => (Label: "gateway: ", Address: a)))
                .Where(d => d.Address.Length > 0)
                .Select(d => d.Label + TextSafety.Clean(d.Address))
                .ToList();

        private static IEnumerable<Finding> AddressFindings(RdpFile file)
        {
            var addresses = AddressSettings.SelectMany(file.Values).ToList();
            if (file.Value("full address").Length == 0)
                yield return new(Severity.Danger, "The file has no computer address, so it can't be signed.", BlocksSigning: true);
            if (file.RepeatedNames.Count > 0)
                yield return new(Severity.Danger,
                    "These settings appear more than once, which can hide the real value: "
                    + TextSafety.Clean(string.Join(", ", file.RepeatedNames)) + ". No copy can be made.", BlocksSigning: true);
            if (addresses.Any(TextSafety.HasHidden))
                yield return new(Severity.Danger, "An address contains hidden characters. It can't be signed.", BlocksSigning: true);
            if (addresses.Any(a => a.Length > MaxAddressLength))
                yield return new(Severity.Danger, "An address is unusually long, which can hide where it leads. It can't be signed.", BlocksSigning: true);
            if (HasSecondAddress(file))
                yield return new(Severity.Danger, "There is a second, different computer address. Remote Desktop may use that one instead.", StaysInCopy: true);
            if (addresses.Any(a => a.IndexOf("xn--", StringComparison.OrdinalIgnoreCase) >= 0 || a.Any(ch => ch > 127)))
                yield return new(Severity.Danger, "An address uses non-English letters, which can imitate a familiar name.", StaysInCopy: true);
            if (addresses.Any(IsPublicIp))
                yield return new(Severity.Caution, "An address is a bare internet IP address instead of a name.", StaysInCopy: true);
        }

        private static IEnumerable<Finding> SignatureFindings(RdpFile file, SignatureInfo signature)
        {
            yield return new(signature.State switch
            {
                SignatureState.Verified => Severity.Info,
                SignatureState.Invalid => Severity.Danger,
                _ => Severity.Caution,
            }, signature.Detail);

            if (signature.Certificate is null)
                yield break;
            bool IsCovered(string name) => signature.CoveredSettings.Contains(name, StringComparer.OrdinalIgnoreCase);
            var redirections = Redirections.All.Where(r => r.IsRequestedBy(file)
                && (r.IsMissingFrom(file) || file.Settings.Any(s => r.Controls(s) && !IsCovered(s.Name)))).Select(r => r.Label);
            var settings = AddressSettings.Concat(ProgramSettings).Concat(new[] { "kdcproxyname", "authentication level", "enablecredsspsupport" })
                .Where(n => file.Value(n).Length > 0 && !IsCovered(n));
            var uncovered = redirections.Concat(settings).ToList();
            if (uncovered.Count > 0)
                yield return new(Severity.Caution,
                    "The signature does not protect these, so someone could have changed them later: " + string.Join(", ", uncovered) + ".");
        }

        private static IEnumerable<Finding> SettingFindings(RdpFile file)
        {
            if (file.IsZero("authentication level"))
                yield return new(Severity.Danger, "Remote Desktop is told to connect even if the computer can't prove its identity. The copy asks first instead.");
            if (file.IsZero("enablecredsspsupport"))
                yield return new(Severity.Caution, "Network Level Authentication support is turned off.", StaysInCopy: true);
            if (file.Settings.Any(s => s.Name.StartsWith("password 51", StringComparison.OrdinalIgnoreCase)))
                yield return new(Severity.Caution, "The file contains a saved password.", StaysInCopy: true);
            foreach (var name in ProgramSettings.Where(n => file.Value(n).Length > 0))
                yield return new(Severity.Caution, $"A program starts on the remote computer ({name}): " + TextSafety.Clean(file.Value(name)), StaysInCopy: true);
            if (file.Value("kdcproxyname").Length > 0)
                yield return new(Severity.Caution, "Sign-in goes through a proxy: " + TextSafety.Clean(file.Value("kdcproxyname")), StaysInCopy: true);
            if (file.UnreadableLines.Count > 0)
                yield return new(Severity.Caution, "Some lines could not be read. They are left out of the copy.");
        }

        private static bool IsPublicIp(string address)
        {
            var host = address.Count(ch => ch == ':') == 1 ? address.Split(':')[0] : address.Split(']')[0].TrimStart('[');
            if (!IPAddress.TryParse(host, out var ip))
                return false;
            var bytes = ip.GetAddressBytes();
            if (ip.AddressFamily == AddressFamily.InterNetworkV6)
                return !(IPAddress.IsLoopback(ip) || ip.IsIPv6LinkLocal || (bytes[0] & 0xFE) == 0xFC);
            return !(bytes[0] is 10 or 127
                || (bytes[0] == 172 && bytes[1] is >= 16 and <= 31)
                || (bytes[0] == 192 && bytes[1] == 168)
                || (bytes[0] == 169 && bytes[1] == 254)
                || (bytes[0] == 100 && bytes[1] is >= 64 and <= 127));
        }
    }

    public static class RdpCleaner
    {
        private const string AuthenticationLevel = "authentication level";

        /// <summary>
        /// Removes the old signature, turns off every redirection that is not kept, and never
        /// lets Remote Desktop skip the identity check.
        /// </summary>
        public static RdpFile Clean(RdpFile file, ISet<string> keepIds)
        {
            if (file.RepeatedNames.Count > 0)
                throw new InvalidOperationException("Some settings appear more than once, so the real value is unclear.");
            var unsigned = file.Without("signature", "signscope");
            var checkedIdentity = unsigned.IsZero(AuthenticationLevel) ? unsigned.With(AuthenticationLevel, 'i', "2") : unsigned;
            return Redirections.All.Aggregate(checkedIdentity,
                (current, r) => keepIds.Contains(r.Id) ? r.TurnOn(current) : r.TurnOff(current));
        }
    }
}
