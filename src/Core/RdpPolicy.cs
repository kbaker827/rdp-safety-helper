using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32;

namespace RdpSafetyHelper.Core
{
    /// <summary>Reads and changes the two Remote Desktop policies this program manages.</summary>
    public sealed class RdpPolicy
    {
        private const string PolicyPath = @"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services";
        private const string ClientPath = PolicyPath + @"\Client";
        private const string TrustedValue = "TrustedCertThumbprints";
        private const string DialogValue = "RedirectionWarningDialogVersion";
        private const int OldDialog = 1;
        private const string OwnPath = @"SOFTWARE\RdpSafetyHelper";
        private readonly Func<RegistryKey> _openRoot;

        public RdpPolicy(Func<RegistryKey> openRoot) => _openRoot = openRoot;

        public static RdpPolicy ThisComputer() =>
            new(() => RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64));

        /// <summary>The entry to use here and in Group Policy. Entries without a prefix are read as SHA-1.</summary>
        public static string TrustEntry(X509Certificate2 certificate) => "sha256:" + Certificates.Sha256(certificate);

        public IReadOnlyList<string> TrustedEntries =>
            (Read(PolicyPath, TrustedValue) as string ?? "").Split(',')
                .Select(e => e.Trim()).Where(e => e.Length > 0).ToList();

        public bool IsTrusted(X509Certificate2 certificate) => TrustedEntries.Any(e => IsFor(e, certificate));

        private static bool IsFor(string entry, X509Certificate2 certificate) =>
            new[]
            {
                certificate.Thumbprint,
                TrustEntry(certificate),
                "sha384:" + certificate.GetCertHashString(HashAlgorithmName.SHA384),
                "sha512:" + certificate.GetCertHashString(HashAlgorithmName.SHA512),
            }.Contains(entry.Replace(" ", ""), StringComparer.OrdinalIgnoreCase);

        // Remembers which root certificates this program added, so it never removes anyone else's.
        public bool HasAddedRoot(X509Certificate2 certificate) => Read(OwnPath, Certificates.Sha256(certificate)) is not null;

        public void RecordAddedRoot(X509Certificate2 certificate) =>
            Write(OwnPath, Certificates.Sha256(certificate), Certificates.DisplayName(certificate), RegistryValueKind.String);

        public void ForgetAddedRoot(X509Certificate2 certificate) => Delete(OwnPath, Certificates.Sha256(certificate));

        public bool IsOldDialogOn => Read(ClientPath, DialogValue) is int version && version == OldDialog;

        public void Trust(X509Certificate2 certificate)
        {
            if (!TrustedEntries.Contains(TrustEntry(certificate), StringComparer.OrdinalIgnoreCase))
                Write(PolicyPath, TrustedValue, string.Join(",", TrustedEntries.Concat(new[] { TrustEntry(certificate) })), RegistryValueKind.String);
        }

        public void Untrust(X509Certificate2 certificate)
        {
            if (!IsTrusted(certificate))
                return;
            var rest = TrustedEntries.Where(e => !IsFor(e, certificate)).ToList();
            if (rest.Count > 0)
                Write(PolicyPath, TrustedValue, string.Join(",", rest), RegistryValueKind.String);
            else
                Delete(PolicyPath, TrustedValue);
        }

        public void SetOldDialog(bool isOn)
        {
            if (isOn)
                Write(ClientPath, DialogValue, OldDialog, RegistryValueKind.DWord);
            else
                Delete(ClientPath, DialogValue);
        }

        private object? Read(string path, string name)
        {
            using var root = _openRoot();
            using var key = root.OpenSubKey(path);
            return key?.GetValue(name);
        }

        private void Write(string path, string name, object value, RegistryValueKind kind)
        {
            using var root = _openRoot();
            using var key = root.CreateSubKey(path);
            key.SetValue(name, value, kind);
        }

        private void Delete(string path, string name)
        {
            using var root = _openRoot();
            using var key = root.OpenSubKey(path, writable: true);
            key?.DeleteValue(name, throwOnMissingValue: false);
        }
    }
}
