using System;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using RdpSafetyHelper.Core;
using Xunit;

namespace RdpSafetyHelper.Tests
{
    public class CertificateListTests
    {
        private static readonly X509Certificate2[] None = new X509Certificate2[0];

        [Fact]
        public void WholePcCertificate_IsListedAndLabeled_WhenItsKeyCanBeUsed() => TestCertificate.Use("Shared Test", certificate =>
        {
            var found = Assert.Single(Certificates.Choose(None, new[] { certificate }, canUseKey: _ => true));
            Assert.True(found.IsWholePc);
            Assert.Contains("installed for the whole PC", found.ToString());
        });

        [Fact]
        public void WholePcCertificate_IsHidden_WhenItsKeyIsRefused() => TestCertificate.Use("Shared Test", certificate =>
            Assert.Empty(Certificates.Choose(None, new[] { certificate }, canUseKey: _ => false)));

        [Fact]
        public void CertificateInBothStores_IsListedOnceAsTheUsersOwn() => TestCertificate.Use("Shared Test", certificate =>
        {
            var found = Assert.Single(Certificates.Choose(new[] { certificate }, new[] { certificate }, canUseKey: _ => true));
            Assert.False(found.IsWholePc);
        });

        [Fact]
        public void KeyCheck_AcceptsAKeyThisUserOwns() => TestCertificate.Use("Key Test", certificate =>
            Assert.True(Certificates.CanUseKey(certificate)));

        [Fact]
        public void KeyCheck_RejectsACertificateWithoutItsKey() => TestCertificate.Use("Key Test", certificate =>
            Assert.False(Certificates.CanUseKey(new X509Certificate2(certificate.RawData))));

        [Fact]
        public void NewCertificate_IsFoundAfterAnImport() => TestCertificate.Use("Import Test", certificate =>
        {
            var after = Certificates.FindForSigning();
            var before = after.Where(c => c.Certificate.Thumbprint != certificate.Thumbprint).ToList();
            Assert.Equal(certificate.Thumbprint, CertificateImport.FindNew(before, after)?.Certificate.Thumbprint);
            Assert.Null(CertificateImport.FindNew(after, after));
        });
    }
}
