using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace RdpSafetyHelper.Core
{
    public enum SignatureState { Unsigned, Invalid, UnverifiedPublisher, Verified }

    public sealed record SignatureInfo(
        SignatureState State, string Publisher, string Detail,
        X509Certificate2? Certificate, IReadOnlyList<string> CoveredSettings);

    /// <summary>Checks the signature that rdpsign.exe writes into an RDP file.</summary>
    public static class RdpSignature
    {
        private const int HeaderBytes = 12;
        private static readonly string[] None = new string[0];

        public static SignatureInfo Read(RdpFile file)
        {
            var signature = file.Find("signature");
            var scope = file.Find("signscope");
            if (signature is null && scope is null)
                return new(SignatureState.Unsigned, "Unknown publisher", "This file is not signed.", null, None);
            if (signature is null || scope is null)
                return Invalid("The signature is incomplete.");

            var covered = scope.Value.Split(',').Select(n => n.Trim()).Where(n => n.Length > 0).ToList();
            if (covered.Count > RdpFile.MaxSettings)
                return Invalid("The signature is damaged.");
            if (file.RepeatedNames.Any(n => covered.Contains(n, StringComparer.OrdinalIgnoreCase) || IsSignatureSetting(n)))
                return Invalid("A signed setting appears more than once.");
            var signed = covered.Select(file.Find).ToList();
            if (signed.Any(s => s is null))
                return Invalid("A signed setting has been removed.");
            if (!covered.Contains("full address", StringComparer.OrdinalIgnoreCase))
                return Invalid("The signature does not cover the computer address.");

            try
            {
                return Verify(signature.Value, SignedContent(signed!, scope), covered);
            }
            catch (Exception ex) when (ex is FormatException or CryptographicException or Win32Exception)
            {
                return Invalid("The file was changed after it was signed, or the signature is damaged.");
            }
        }

        private static bool IsSignatureSetting(string name) =>
            new[] { "signature", "signscope" }.Contains(name, StringComparer.OrdinalIgnoreCase);

        private static byte[] SignedContent(IEnumerable<RdpSetting> settings, RdpSetting scope) =>
            Encoding.Unicode.GetBytes(string.Concat(settings.Select(s => s.Line + "\r\n")) + scope.Line + "\r\n\0");

        private static SignatureInfo Verify(string encoded, byte[] content, IReadOnlyList<string> covered)
        {
            var blob = Convert.FromBase64String(string.Concat(encoded.Where(ch => !char.IsWhiteSpace(ch))));
            if (blob.Length <= HeaderBytes)
                return Invalid("The signature is damaged.");

            var cms = new SignedCms(new ContentInfo(content), detached: true);
            cms.Decode(blob.Skip(HeaderBytes).ToArray());
            cms.CheckSignature(verifySignatureOnly: true);
            if (cms.SignerInfos.Count != 1 || cms.SignerInfos[0].Certificate is not { } certificate)
                return Invalid("The signature does not name a single publisher.");

            var problem = Certificates.TrustProblem(certificate, cms.Certificates)
                ?? (Certificates.IsMeantForSigning(certificate) ? null : "The publisher's certificate is not meant for signing files.");
            var name = Certificates.DisplayName(certificate);
            return problem is null
                ? new(SignatureState.Verified, name, $"Signed as \"{name}\", a name confirmed by \"{Certificates.IssuerName(certificate)}\". Check that this is exactly who you expect. A signature doesn't mean the file is safe.", certificate, covered)
                : new(SignatureState.UnverifiedPublisher, name + " (not confirmed)", problem, certificate, covered);
        }

        private static SignatureInfo Invalid(string reason) =>
            new(SignatureState.Invalid, "Signature not valid", reason, null, None);
    }
}
