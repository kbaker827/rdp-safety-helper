using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using RdpSafetyHelper.Core;

namespace RdpSafetyHelper.UI
{
    /// <summary>A file in the list. Changes produce a new entry.</summary>
    internal sealed record FileEntry(
        string FullPath, RdpFile? Content, RdpReport? Report, string? Problem, IReadOnlyList<string> KeepIds, string Result)
    {
        public bool IsReady => Content is not null && Report is not null;

        public string Status =>
            Result.Length > 0 ? Result
            : Report is { } report ? $"{Theme.Word(report.Worst)}, asks for {report.Requested.Count}"
            : "Not readable";

        /// <summary>What the user chose to keep sharing, in words.</summary>
        public string KeptText => string.Join(", ", Redirections.All.Where(r => KeepIds.Contains(r.Id)).Select(r => r.Label));

        /// <summary>Files share one confirmation only if everything that gets signed looks the same.</summary>
        public string ConfirmationKey => Report?.ConfirmationKey + "\n" + KeptText;

        public static FileEntry Load(string path)
        {
            try
            {
                var content = RdpFile.Load(path);
                var report = RdpAnalyzer.Analyze(content, InternetMark.IsFromInternet(InternetMark.Read(path)));
                return new(path, content, report, null, new string[0], "");
            }
            catch (Exception ex)
            {
                // A crafted file can fail in many ways. It must not stop the other files from loading.
                return new(path, null, null, ex.Message, new string[0], "");
            }
        }
    }

    internal sealed record FileSearch(IReadOnlyList<string> Files, int SkippedFolders)
    {
        /// <summary>Finds RDP files in the given files and folders, leaving out copies this program made.</summary>
        public static FileSearch Find(IReadOnlyList<string> paths)
        {
            var files = paths.Where(p => IsRdp(p) && File.Exists(p)).Select(Path.GetFullPath).ToList();
            var folders = new Stack<string>(paths.Where(Directory.Exists));
            var skipped = 0;
            while (folders.Count > 0)
            {
                try
                {
                    var folder = new DirectoryInfo(folders.Pop());
                    files.AddRange(folder.GetFiles("*.rdp").Where(f => IsRdp(f.Name)).Select(f => f.FullName));
                    foreach (var child in folder.GetDirectories().Where(ShouldSearch))
                        folders.Push(child.FullName);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    skipped++;
                }
            }
            return new(files.Distinct(StringComparer.OrdinalIgnoreCase).ToList(), skipped);
        }

        private static bool IsRdp(string path) => path.EndsWith(".rdp", StringComparison.OrdinalIgnoreCase);

        private static bool ShouldSearch(DirectoryInfo folder) =>
            !folder.Name.Equals(SafeCopyWriter.FolderName, StringComparison.OrdinalIgnoreCase)
            && !IsLink(folder);

        // OneDrive folders are reparse points too, so only links that could loop are skipped.
        private static bool IsLink(DirectoryInfo folder) =>
            folder.Attributes.HasFlag(FileAttributes.ReparsePoint) && LinkedFolder.IsLink(folder.FullName);
    }
}

