using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Security.Cryptography.X509Certificates;

namespace RdpSafetyHelper.Core
{
    public sealed record SafeCopy(string FullPath, bool IsSigned);

    /// <summary>Creates a cleaned, optionally signed copy. The original file is only read.</summary>
    public static class SafeCopyWriter
    {
        public const string FolderName = "Safe RDP files";
        private const int SignTimeoutMs = 120_000;
        private const int StopTimeoutMs = 5_000;

        /// <param name="certificate">Null writes an unsigned copy, which keeps the original's internet mark.</param>
        public static SafeCopy Create(string originalPath, RdpFile file, ISet<string> keepIds, X509Certificate2? certificate)
        {
            var cleaned = RdpCleaner.Clean(file, keepIds);
            var work = Path.Combine(Path.GetTempPath(), "RdpSafetyHelper-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(work);
            try
            {
                var draft = Path.Combine(work, "file.rdp");
                cleaned.SaveNew(draft);
                if (certificate is not null)
                    Sign(draft, certificate);
                else if (InternetMark.Read(originalPath) is { } mark)
                    InternetMark.Write(draft, mark); // File.Copy carries the mark along.

                var folder = PrepareFolder(Path.GetDirectoryName(Path.GetFullPath(originalPath))!);
                var target = CopyToFreeName(draft, folder, Path.GetFileNameWithoutExtension(originalPath));
                return new SafeCopy(target, certificate is not null);
            }
            finally
            {
                TryDelete(work);
            }
        }

        private static string PrepareFolder(string parent)
        {
            var folder = Path.Combine(parent, FolderName);
            Directory.CreateDirectory(folder);
            if (File.GetAttributes(folder).HasFlag(FileAttributes.ReparsePoint) && LinkedFolder.IsLink(folder))
                throw new IOException($"\"{FolderName}\" is a link to another place, so nothing was written to it.");
            return folder;
        }

        private static string CopyToFreeName(string source, string folder, string name)
        {
            const int maxCopies = 1000;
            for (var number = 1; number <= maxCopies; number++)
            {
                var target = Path.Combine(folder, name + (number == 1 ? "" : $" ({number})") + ".rdp");
                if (File.Exists(target))
                    continue;
                File.Copy(source, target, overwrite: false);
                return target;
            }
            throw new IOException($"There are already {maxCopies} copies named \"{name}\".");
        }

        private static void Sign(string path, X509Certificate2 certificate)
        {
            // rdpsign's /sha256 option only accepts the SHA-1 thumbprint, despite its name.
            // The file itself is still signed with SHA-256.
            var start = new ProcessStartInfo(
                Path.Combine(Environment.SystemDirectory, "rdpsign.exe"),
                $"/sha256 {certificate.Thumbprint} /q \"{path}\"")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            using var process = Process.Start(start) ?? throw new InvalidOperationException("rdpsign.exe could not be started.");
            if (!process.WaitForExit(SignTimeoutMs))
            {
                process.Kill();
                process.WaitForExit(StopTimeoutMs);
                throw new TimeoutException("Signing took too long and was stopped.");
            }

            // rdpsign can report success without signing, so the file itself is checked.
            var result = RdpSignature.Read(RdpFile.Load(path));
            if (process.ExitCode != 0 || result.Certificate?.Thumbprint != certificate.Thumbprint)
                throw new InvalidOperationException($"Windows could not sign the file (code 0x{process.ExitCode:X8}).");
        }

        private static void TryDelete(string folder)
        {
            try
            {
                Directory.Delete(folder, recursive: true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Only a temporary draft is left behind. Failing here would hide the real result.
                Trace.TraceWarning("Could not delete " + folder + ": " + ex.Message);
            }
        }
    }
}
