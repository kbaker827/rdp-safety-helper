using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Xunit;
using Microsoft.Win32;
using RdpSafetyHelper.Core;
using RdpSafetyHelper.UI;

namespace RdpSafetyHelper.Tests
{
    public class CoreTests
    {
        private static readonly ISet<string> KeepNothing = new HashSet<string>();
        private const string Risky = "full address:s:server01.example.test\r\ndrivestoredirect:s:C:\\;\r\nredirectclipboard:i:1\r\ncamerastoredirect:s:*\r\nusername:s:a:b\r\n";

        private static RdpReport Report(string text, bool internet = false) => RdpAnalyzer.Analyze(RdpFile.Parse(text), internet);
        private static string[] Ids(RdpFile f) => Redirections.All.Where(r => r.IsRequestedBy(f)).Select(r => r.Id).ToArray();

        [Fact]
        public void Parse_KeepsColonsInValues() => Assert.Equal("a:b", RdpFile.Parse(Risky).Value("USERNAME"));

        [Fact]
        public void Parse_RejectsTextWithoutSettings() =>
            Assert.Throws<InvalidDataException>(() => RdpFile.Parse("hello\r\nworld"));

        [Fact]
        public void Requested_IncludesThoseOnWhenMissing() =>
            Assert.Equal(new[] { "clipboard", "smartcards", "webauthn", "printers", "ports" }, Ids(RdpFile.Parse("full address:s:x")));

        [Fact]
        public void Requested_SeesLegacyDriveSetting() =>
            Assert.Contains("drives", Ids(RdpFile.Parse("redirectdrives:i:1\r\ndrivestoredirect:s:")));

        [Fact]
        public void Clean_TurnsEverythingOffExplicitly()
        {
            var clean = RdpCleaner.Clean(RdpFile.Parse(Risky + "signscope:s:x\r\nsignature:s:y"), KeepNothing);
            Assert.Empty(Ids(clean));
            Assert.True(Redirections.All.All(r => r.Off.All(o => clean.Find(o.Name) is not null)));
            Assert.Null(clean.Find("signature"));
            Assert.Equal("server01.example.test", clean.Value("full address"));
        }

        [Fact]
        public void Clean_KeepsOnlyTickedItemsWithTheirOriginalValue()
        {
            var clean = RdpCleaner.Clean(RdpFile.Parse(Risky), new HashSet<string> { "drives", "microphone" });
            Assert.Equal(new[] { "drives", "microphone" }, Ids(clean));
            Assert.Equal("C:\\;", clean.Value("drivestoredirect"));
        }

        [Theory]
        [InlineData("full address:s:a\r\nfull address:s:b")]
        [InlineData("username:s:bob")]
        [InlineData("full address:s:server\u202Emoc")]
        public void Analyze_BlocksSigningMisleadingFiles(string text) => Assert.False(Report(text).CanSign);

        [Theory]
        [InlineData("full address:s:good\r\nalternate full address:s:evil", "second, different")]
        [InlineData("full address:s:good\r\nauthentication level:i:0", "prove its identity")]
        [InlineData("full address:s:xn--pple-43d.example", "imitate")]
        [InlineData("full address:s:8.8.8.8:3389", "bare internet IP")]
        [InlineData("full address:s:[2001:4860::8888]:3389", "bare internet IP")]
        [InlineData("full address:s:good\r\npassword 51:b:01", "saved password")]
        public void Analyze_ReportsWarningSigns(string text, string expected) =>
            Assert.True(Report(text).Findings.Any(f => f.Text.Contains(expected)));

        [Theory]
        [InlineData("10.1.2.3")]
        [InlineData("192.168.1.4:3390")]
        [InlineData("server01:3389")]
        public void Analyze_DoesNotFlagPrivateAddresses(string address) =>
            Assert.False(Report("full address:s:" + address).Findings.Any(f => f.Text.Contains("bare internet IP")));

        [Fact]
        public void InternetMark_ReadsZones()
        {
            Assert.True(InternetMark.IsFromInternet("[ZoneTransfer]\r\nZoneId=3\r\n"));
            Assert.False(InternetMark.IsFromInternet("[ZoneTransfer]\r\nZoneId=1"));
            Assert.False(InternetMark.IsFromInternet(null));
        }

        [Fact]
        public void SafeCopy_UnsignedKeepsMarkAndNeverOverwrites() => InTempFolder(folder =>
        {
            var path = Path.Combine(folder, "pc.rdp");
            File.WriteAllText(path, Risky);
            InternetMark.Write(path, "[ZoneTransfer]\r\nZoneId=3\r\n");
            var before = File.ReadAllBytes(path);
            var first = SafeCopyWriter.Create(path, RdpFile.Load(path), KeepNothing, null);
            var second = SafeCopyWriter.Create(path, RdpFile.Load(path), KeepNothing, null);
            Assert.NotEqual(first.FullPath, second.FullPath);
            Assert.False(first.IsSigned);
            Assert.True(InternetMark.IsFromInternet(InternetMark.Read(first.FullPath)));
            Assert.Equal(before, File.ReadAllBytes(path));
        });

        [Fact]
        public void SafeCopy_SignsWithWindowsAndDetectsTampering() => WithTestCertificate(certificate => InTempFolder(folder =>
        {
            var path = Path.Combine(folder, "pc.rdp");
            File.WriteAllText(path, Risky);
            var copy = SafeCopyWriter.Create(path, RdpFile.Load(path), new HashSet<string> { "camera" }, certificate);

            var text = File.ReadAllText(copy.FullPath);
            var report = Report(text);
            Assert.Equal(SignatureState.UnverifiedPublisher, report.Signature.State);
            Assert.Equal("RDP Helper Test, \"Quoted\" (not confirmed)", report.Signature.Publisher);
            Assert.True(report.Findings.Any(f => f.Text.Contains("does not protect") && f.Text.Contains("Cameras")));

            Assert.Equal(SignatureState.Invalid, Report(text.Replace("server01", "evil01")).Signature.State);
            Assert.Equal(SignatureState.Invalid, Report(text.Replace("redirectclipboard:i:0", "redirectclipboard:i:1")).Signature.State);
            Assert.Equal(SignatureState.Invalid, Report(text + "\r\nfull address:s:evil\r\n").Signature.State);
        }));

        [Fact]
        public void SelfSigned_IsLimitedToCodeSigning() => WithTestCertificate(certificate =>
        {
            Assert.True(Certificates.IsLimitedSelfSigned(certificate));
            Assert.NotNull(Certificates.TrustProblem(certificate));
            Assert.True(Certificates.FindForSigning().Any(c => c.Certificate.Thumbprint == certificate.Thumbprint && !c.IsRecommended));
        });

        [Fact]
        public void Policy_KeepsOtherPublishersAndReversesCleanly() => WithTestPolicy((policy, root) => WithTestCertificate(certificate =>
        {
            const string path = @"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services";
            using (var key = root().CreateSubKey(path)) key.SetValue("TrustedCertThumbprints", "AAAA, sha256:BBBB");
            policy.Trust(certificate);
            policy.Trust(certificate);
            Assert.Equal(new[] { "AAAA", "sha256:BBBB", RdpPolicy.TrustEntry(certificate) }, policy.TrustedEntries.ToArray());
            using (var key = root().CreateSubKey(path)) key.SetValue("TrustedCertThumbprints", key.GetValue("TrustedCertThumbprints") + "," + certificate.Thumbprint.ToLowerInvariant());
            policy.Untrust(certificate);
            Assert.False(policy.IsTrusted(certificate));
            Assert.Equal(new[] { "AAAA", "sha256:BBBB" }, policy.TrustedEntries.ToArray());
        }));

        [Fact]
        public void AdminActions_SwitchOldDialogAndRejectUnknownActions() => WithTestPolicy((policy, _) =>
        {
            Assert.False(policy.IsOldDialogOn);
            Assert.Equal(0, AdminActions.Execute(new[] { "--admin", "old-dialog-on" }, policy, new FakePrompt(true)));
            Assert.True(policy.IsOldDialogOn);
            Assert.Equal(0, AdminActions.Execute(new[] { "--admin", "old-dialog-off" }, policy, new FakePrompt(true)));
            Assert.False(policy.IsOldDialogOn);
            AdminActions.Execute(new[] { "--admin", "old-dialog-on" }, policy, new FakePrompt(false));
            Assert.False(policy.IsOldDialogOn);
            var prompt = new FakePrompt(true);
            Assert.Equal(1, AdminActions.Execute(new[] { "--admin", "trust", "not-a-certificate" }, policy, prompt));
            Assert.NotNull(prompt.Error);
            Assert.Empty(policy.TrustedEntries);
        });

        [Fact]
        public void FileSearch_LooksInsideFoldersButSkipsOwnCopies() => InTempFolder(folder =>
        {
            foreach (var name in new[] { "a.rdp", "note.txt", @"sub\b.RDP", SafeCopyWriter.FolderName + @"\a.rdp" })
            {
                var path = Path.Combine(folder, name);
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                File.WriteAllText(path, Risky);
            }
            var found = FileSearch.Find(new[] { folder, Path.Combine(folder, "a.rdp") });
            Assert.Equal(new[] { "a.rdp", "b.RDP" }, found.Files.Select(Path.GetFileName).OrderBy(n => n));
        });

        [Fact]
        public void FileEntry_ReportsUnreadableFilesInsteadOfFailing() => InTempFolder(folder =>
        {
            var path = Path.Combine(folder, "bad.rdp");
            File.WriteAllText(path, "not an rdp file");
            var entry = FileEntry.Load(path);
            Assert.False(entry.IsReady);
            Assert.NotNull(entry.Problem);
        });

        [Fact]
        public void Trust_ChangesNothingWhenDeclined() => WithTestPolicy((policy, _) => WithTestCertificate(certificate =>
        {
            var prompt = new FakePrompt(false);
            AdminActions.Execute(new[] { "--admin", "trust", Convert.ToBase64String(certificate.RawData) }, policy, prompt);
            Assert.Null(prompt.Error);
            Assert.Contains(Certificates.Sha256(certificate), prompt.Question);
            Assert.Empty(policy.TrustedEntries);
            Assert.False(policy.HasAddedRoot(certificate));
        }));

        [Fact]
        public void TrustProblem_AcceptsARootWindowsTrusts()
        {
            using var store = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadOnly);
            var roots = store.Certificates.Cast<X509Certificate2>().Where(c => c.NotAfter > DateTime.Now && c.NotBefore < DateTime.Now);
            Assert.Contains(roots, c => Certificates.TrustProblem(c) is null);
        }

        [Fact]
        public void Clean_NeverSkipsTheIdentityCheck() =>
            Assert.Equal("2", RdpCleaner.Clean(RdpFile.Parse("full address:s:x\r\nauthentication level:i:00"), KeepNothing).Value("authentication level"));

        [Fact]
        public void Clean_RefusesRepeatedSettings() =>
            Assert.Throws<InvalidOperationException>(() => RdpCleaner.Clean(RdpFile.Parse("full address:s:a\r\nfull address:s:b"), KeepNothing));

        [Fact]
        public void Parse_RejectsHiddenNulCharacters() =>
            Assert.Throws<InvalidDataException>(() => RdpFile.Parse("full address:s:good\0.evil"));

        [Fact]
        public void Confirmation_SeparatesFilesThatStartPrograms()
        {
            var plain = Report("full address:s:server01");
            var program = Report("full address:s:server01\r\nalternate shell:s:evil.exe");
            Assert.NotEqual(plain.ConfirmationKey, program.ConfirmationKey);
            Assert.Empty(plain.SigningConcerns);
            Assert.Contains(program.SigningConcerns, c => c.Contains("evil.exe"));
        }

        [Fact]
        public void Analyze_BlocksSigningVeryLongAddresses() =>
            Assert.False(Report("full address:s:server01." + new string('a', 220) + ".evil").CanSign);

        [Fact]
        public void ConfirmationKey_IncludesWhatIsStillShared()
        {
            var entry = new FileEntry("a.rdp", RdpFile.Parse("full address:s:x"), Report("full address:s:x"), null, new string[0], "");
            var sharing = entry with { KeepIds = new[] { "drives" } };
            Assert.NotEqual(entry.ConfirmationKey, sharing.ConfirmationKey);
            Assert.Equal("Drives", sharing.KeptText);
        }

        private sealed class FakePrompt : IAdminPrompt
        {
            private readonly bool _answer;
            public FakePrompt(bool answer) => _answer = answer;
            public string Question { get; private set; } = "";
            public string? Error { get; private set; }
            public bool Confirm(string question) { Question = question; return _answer; }
            public void ShowError(string message) => Error = message;
        }

        private static void InTempFolder(Action<string> test)
        {
            var folder = Path.Combine(Path.GetTempPath(), "rdp helper tests " + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(folder);
            try { test(folder); } finally { Directory.Delete(folder, true); }
        }

        private static void WithTestCertificate(Action<X509Certificate2> test)
        {
            var certificate = Certificates.CreateSelfSigned("RDP Helper Test, \"Quoted\"");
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

        private static void WithTestPolicy(Action<RdpPolicy, Func<RegistryKey>> test)
        {
            var path = @"Software\RdpSafetyHelperTests-" + Guid.NewGuid().ToString("N");
            Func<RegistryKey> root = () => Registry.CurrentUser.CreateSubKey(path);
            try { test(new RdpPolicy(root), root); } finally { Registry.CurrentUser.DeleteSubKeyTree(path, false); }
        }
    }
}

