using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace RdpSafetyHelper.Core
{
    public sealed record SigningCertificate(X509Certificate2 Certificate, string Name, bool IsTrusted, bool IsCodeSigning, bool IsWholePc = false)
    {
        public bool IsRecommended => IsTrusted && IsCodeSigning;
        public override string ToString() =>
            $"{Name} (expires {Certificate.NotAfter:d}{(IsTrusted ? "" : ", not trusted on this PC")}{(IsWholePc ? ", installed for the whole PC" : "")})";
    }

    public static class Certificates
    {
        public const string CodeSigningOid = "1.3.6.1.5.5.7.3.3";
        private const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";
        private const string KeyUsageOid = "2.5.29.15";
        private const int KeyBits = 3072;
        private const int SelfSignedYears = 3;

        /// <summary>
        /// Certificates that can sign RDP files, best first. They come from the user's Personal store
        /// and, if this account may use the key, from the whole PC's Personal store.
        /// </summary>
        public static IReadOnlyList<SigningCertificate> FindForSigning() =>
            Choose(ReadPersonal(StoreLocation.CurrentUser), ReadWholePc(), CanUseKey);

        internal static IReadOnlyList<SigningCertificate> Choose(
            IEnumerable<X509Certificate2> own, IEnumerable<X509Certificate2> wholePc, Func<X509Certificate2, bool> canUseKey) =>
            own.Where(IsUsable).Select(c => (Certificate: c, IsWholePc: false))
                .Concat(wholePc.Where(c => IsUsable(c) && canUseKey(c)).Select(c => (Certificate: c, IsWholePc: true)))
                .GroupBy(c => c.Certificate.Thumbprint)
                .Select(g => g.First())
                .Select(c => new SigningCertificate(
                    c.Certificate, DisplayName(c.Certificate), IsTrustedSafely(c.Certificate),
                    Usages(c.Certificate).Contains(CodeSigningOid), c.IsWholePc))
                .OrderByDescending(c => c.IsRecommended)
                .ThenByDescending(c => c.IsCodeSigning)
                .ThenByDescending(c => c.Certificate.NotAfter)
                .ToList();

        /// <summary>Opens the private key to see whether Windows lets this account use it.</summary>
        internal static bool CanUseKey(X509Certificate2 certificate)
        {
            try
            {
                using var rsa = certificate.GetRSAPrivateKey();
                using var ecdsa = rsa is null ? certificate.GetECDsaPrivateKey() : null;
                return rsa is not null || ecdsa is not null;
            }
            catch (CryptographicException)
            {
                return false;
            }
        }

        private static IReadOnlyList<X509Certificate2> ReadPersonal(StoreLocation location)
        {
            using var store = new X509Store(StoreName.My, location);
            store.Open(OpenFlags.ReadOnly);
            return store.Certificates.Cast<X509Certificate2>().ToList();
        }

        // The whole-PC store is an extra, so a problem with it must not hide the user's own certificates.
        private static IReadOnlyList<X509Certificate2> ReadWholePc()
        {
            try
            {
                return ReadPersonal(StoreLocation.LocalMachine);
            }
            catch (CryptographicException)
            {
                return new X509Certificate2[0];
            }
        }

        // One damaged certificate must not stop the program from starting.
        private static bool IsTrustedSafely(X509Certificate2 certificate)
        {
            try
            {
                return TrustProblem(certificate) is null;
            }
            catch (Exception ex) when (ex is Win32Exception or CryptographicException)
            {
                return false;
            }
        }

        // Organizations often sign RDP files with a server certificate, so both kinds count.
        public static bool IsMeantForSigning(X509Certificate2 certificate)
        {
            var usages = Usages(certificate);
            return usages.Count == 0 || usages.Contains(CodeSigningOid) || usages.Contains(ServerAuthOid);
        }

        public static bool IsCurrent(X509Certificate2 certificate) =>
            certificate.NotBefore <= DateTime.Now && certificate.NotAfter > DateTime.Now;

        private static bool IsUsable(X509Certificate2 certificate)
        {
            return certificate.HasPrivateKey
                && IsCurrent(certificate)
                && Usages(certificate).Count > 0 && IsMeantForSigning(certificate)
                && !string.Equals(DisplayName(certificate), "localhost", StringComparison.OrdinalIgnoreCase);
        }

        public static IReadOnlyList<string> Usages(X509Certificate2 certificate) =>
            certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>()
                .SelectMany(e => e.EnhancedKeyUsages.Cast<Oid>()).Select(o => o.Value).ToList();

        public static string DisplayName(X509Certificate2 certificate)
        {
            var name = certificate.GetNameInfo(X509NameType.SimpleName, forIssuer: false);
            return TextSafety.Clean(string.IsNullOrWhiteSpace(name) ? certificate.Subject : name);
        }

        public static string IssuerName(X509Certificate2 certificate)
        {
            var name = certificate.GetNameInfo(X509NameType.SimpleName, forIssuer: true);
            return TextSafety.Clean(string.IsNullOrWhiteSpace(name) ? certificate.Issuer : name);
        }

        /// <summary>Returns null if Windows trusts the certificate, otherwise the reason in plain words.</summary>
        public static string? TrustProblem(X509Certificate2 certificate, X509Certificate2Collection? extra = null)
        {
            var errors = OfflineChain.GetErrors(certificate, extra ?? new X509Certificate2Collection());
            if (errors == 0)
                return null;
            if ((errors & OfflineChain.NotTimeValid) != 0)
                return "The publisher's certificate has expired or is not valid yet.";
            if ((errors & (OfflineChain.UntrustedRoot | OfflineChain.PartialChain)) != 0)
                return "This PC does not trust the issuer of the publisher's certificate, so the name is not proven.";
            return "Windows could not confirm the publisher's certificate.";
        }

        public static string Sha256(X509Certificate2 certificate) => certificate.GetCertHashString(HashAlgorithmName.SHA256);

        public static bool IsSelfSigned(X509Certificate2 certificate) =>
            certificate.SubjectName.RawData.SequenceEqual(certificate.IssuerName.RawData);

        /// <summary>True only for a self-signed certificate that can sign code and nothing else.</summary>
        public static bool IsLimitedSelfSigned(X509Certificate2 certificate)
        {
            var usages = Usages(certificate);
            var constraints = certificate.Extensions.OfType<X509BasicConstraintsExtension>().FirstOrDefault();
            var keyUsage = certificate.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
            return IsSelfSigned(certificate)
                && usages.Count == 1 && usages[0] == CodeSigningOid
                && constraints is { CertificateAuthority: false }
                && keyUsage is { KeyUsages: X509KeyUsageFlags.DigitalSignature };
        }

        /// <summary>Creates a certificate in the user's Personal store. The private key cannot be exported.</summary>
        public static X509Certificate2 CreateSelfSigned(string publisherName)
        {
            var name = publisherName.Trim();
            if (name.Length is 0 or > 64)
                throw new ArgumentException("The publisher name must be 1 to 64 characters long.");

            var keyOptions = new CngKeyCreationParameters
            {
                ExportPolicy = CngExportPolicies.None,
                Parameters = { new CngProperty("Length", BitConverter.GetBytes(KeyBits), CngPropertyOptions.None) }
            };
            using var key = CngKey.Create(CngAlgorithm.Rsa, "RdpSafetyHelper-" + Guid.NewGuid().ToString("N"), keyOptions);
            try
            {
                using var rsa = new RSACng(key);
                var request = new CertificateRequest(
                    new X500DistinguishedName("CN=\"" + name.Replace("\"", "\"\"") + "\""), rsa,
                    HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
                request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
                request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid(CodeSigningOid) }, true));
                request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
                var certificate = request.CreateSelfSigned(DateTimeOffset.Now.AddMinutes(-5), DateTimeOffset.Now.AddYears(SelfSignedYears));
                using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
                store.Open(OpenFlags.ReadWrite);
                store.Add(certificate);
                return certificate;
            }
            catch
            {
                key.Delete();
                throw;
            }
        }
    }
}
