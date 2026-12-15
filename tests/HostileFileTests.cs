using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using RdpSafetyHelper.Core;
using Xunit;

namespace RdpSafetyHelper.Tests
{
    /// <summary>Files built to slip something past the person who signs.</summary>
    public class HostileFileTests
    {
        private const string Address = "full address:s:server01\r\n";

        // The settings Remote Desktop Connection writes when someone saves an ordinary connection.
        private const string OrdinaryFile = "screen mode id:i:2\r\nuse multimon:i:0\r\ndesktopwidth:i:1920\r\ndesktopheight:i:1080\r\nsession bpp:i:32\r\n"
            + "winposstr:s:0,3,0,0,800,600\r\ncompression:i:1\r\nkeyboardhook:i:2\r\naudiocapturemode:i:0\r\nvideoplaybackmode:i:1\r\nconnection type:i:7\r\n"
            + "networkautodetect:i:1\r\nbandwidthautodetect:i:1\r\ndisplayconnectionbar:i:1\r\nenableworkspacereconnect:i:0\r\nremoteappmousemoveinject:i:1\r\n"
            + "disable wallpaper:i:0\r\nallow font smoothing:i:0\r\nallow desktop composition:i:0\r\ndisable full window drag:i:1\r\ndisable menu anims:i:1\r\n"
            + "disable themes:i:0\r\ndisable cursor setting:i:0\r\nbitmapcachepersistenable:i:1\r\nfull address:s:server01\r\naudiomode:i:0\r\nredirectprinters:i:1\r\n"
            + "redirectlocation:i:0\r\nredirectcomports:i:0\r\nredirectsmartcards:i:1\r\nredirectwebauthn:i:1\r\nredirectclipboard:i:1\r\nredirectposdevices:i:0\r\n"
            + "autoreconnection enabled:i:1\r\nauthentication level:i:2\r\nprompt for credentials:i:0\r\nnegotiate security layer:i:1\r\nremoteapplicationmode:i:0\r\n"
            + "alternate shell:s:\r\nshell working directory:s:\r\ngatewayhostname:s:\r\ngatewayusagemethod:i:4\r\ngatewaycredentialssource:i:4\r\n"
            + "gatewayprofileusagemethod:i:0\r\npromptcredentialonce:i:0\r\ngatewaybrokeringtype:i:0\r\nuse redirection server name:i:0\r\nrdgiskdcproxy:i:0\r\n"
            + "kdcproxyname:s:\r\nenablerdsaadauth:i:0\r\ndrivestoredirect:s:\r\nusername:s:CORP\\bob\r\n";

        private static RdpReport Report(string text) => RdpAnalyzer.Analyze(RdpFile.Parse(text), false);

        [Fact]
        public void OrdinaryFile_HasNothingToConfirm() => Assert.Empty(Report(OrdinaryFile).SigningConcerns);

        [Theory]
        [InlineData("loadbalanceinfo:s:tsv://evil")]
        [InlineData("noconsentprompt:i:1")]
        [InlineData("negotiate security layer:i:0")]
        [InlineData("password 50:b:0102")]
        [InlineData("gatewayaccesstoken:s:abc")]
        [InlineData("some future setting:s:x")]
        public void UnusualSettings_AreShownBeforeSigning(string line)
        {
            var name = line.Split(':')[0];
            Assert.Contains(Report(Address + line).SigningConcerns, c => c.IndexOf(name, StringComparison.OrdinalIgnoreCase) >= 0);
        }

        [Fact]
        public void ServerPort_IsPartOfTheAddressShown() =>
            Assert.Contains("4444", Report(Address + "server port:i:4444").DestinationText);

        [Fact]
        public void LongCommands_AreShownInFull()
        {
            var concerns = Report(Address + "alternate shell:s:notepad.exe" + new string(' ', 300) + "& evil.exe").SigningConcerns;
            Assert.Contains(concerns, c => c.Contains("evil.exe"));
        }

        [Theory]
        [InlineData("\U000E0041")]
        [InlineData("\u2800")]
        [InlineData("\u3164")]
        public void InvisibleCharacters_BlockSigning(string invisible) =>
            Assert.False(Report("full address:s:server01" + invisible + ".example").CanSign);

        [Fact]
        public void HugeSettingLists_AreRejected() =>
            Assert.Throws<InvalidDataException>(() => RdpFile.Parse(Address + string.Concat(Enumerable.Range(0, 60_000).Select(i => $"a{i}:i:1\r\n"))));

        [Fact]
        public void VeryLongValues_BlockSigning() =>
            Assert.False(Report(Address + "alternate shell:s:" + new string('a', 3000)).CanSign);

        [Fact]
        public void Secrets_AreNotPrinted() =>
            Assert.DoesNotContain(Report(Address + "gatewayaccesstoken:s:abc123").Findings, f => f.Text.Contains("abc123"));

        [Fact]
        public void EveryRiskyChoiceGoesThroughConfirmation_WhenFromTheInternet() =>
            Assert.Single(RdpAnalyzer.Analyze(RdpFile.Parse(Address), isFromInternet: true).SigningConcerns);

        [Fact]
        public void OldTextEncoding_KeepsAccentedNames()
        {
            var path = Path.GetTempFileName();
            try
            {
                File.WriteAllBytes(path, Encoding.GetEncoding(1252).GetBytes(Address + "username:s:Jos\u00e9\r\n"));
                Assert.Equal("Jos\u00e9", RdpFile.Load(path).Value("username"));
            }
            finally { File.Delete(path); }
        }

        [Fact]
        public void UnprovenPublisher_IsNotShownAsARealName() => TestCertificate.Use("Microsoft Corporation", certificate =>
        {
            var folder = Path.Combine(Path.GetTempPath(), "rdp helper hostile " + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(folder);
            try
            {
                var path = Path.Combine(folder, "a.rdp");
                File.WriteAllText(path, Address);
                var copy = SafeCopyWriter.Create(path, RdpFile.Load(path), new HashSet<string>(), certificate);
                Assert.Contains("not confirmed", Report(File.ReadAllText(copy.FullPath)).Signature.Publisher);
            }
            finally { Directory.Delete(folder, true); }
        });
    }

    internal static class TestCertificate
    {
        public static void Use(string name, Action<X509Certificate2> test)
        {
            var certificate = Certificates.CreateSelfSigned(name);
            try { test(certificate); }
            finally
            {
                using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
                store.Open(OpenFlags.ReadWrite);
                store.Remove(certificate);
                using var rsa = (RSACng)certificate.GetRSAPrivateKey();
                rsa.Key.Delete();
            }
        }
    }
}
