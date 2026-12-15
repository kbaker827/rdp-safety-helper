using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace RdpSafetyHelper.Core
{
    /// <summary>Reads and writes the mark Windows puts on files from the internet.</summary>
    public static class InternetMark
    {
        private const int ErrorAccessDenied = 5;
        private const int ErrorSharingViolation = 32;
        private const int InternetZone = 3;

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint mode, uint flags, IntPtr template);

        private static string StreamPath(string path) => Path.GetFullPath(path) + ":Zone.Identifier";

        public static string? Read(string path)
        {
            const uint genericRead = 0x80000000, shareRead = 1, openExisting = 3;
            using var handle = CreateFileW(StreamPath(path), genericRead, shareRead, IntPtr.Zero, openExisting, 0, IntPtr.Zero);
            if (handle.IsInvalid)
            {
                // Most files have no mark. Only a mark that exists but can't be read is a problem.
                var error = Marshal.GetLastWin32Error();
                return error is ErrorAccessDenied or ErrorSharingViolation
                    ? throw new IOException("Could not check whether this file came from the internet.", new Win32Exception(error))
                    : null;
            }
            using var reader = new StreamReader(new FileStream(handle, FileAccess.Read));
            return reader.ReadToEnd();
        }

        public static bool IsFromInternet(string? mark)
        {
            foreach (var line in (mark ?? "").Split('\r', '\n'))
                if (line.StartsWith("ZoneId=", StringComparison.OrdinalIgnoreCase))
                    return int.TryParse(line.Substring(7).Trim(), out var zone) && zone >= InternetZone;
            return false;
        }

        public static void Write(string path, string mark)
        {
            const uint genericWrite = 0x40000000, createAlways = 2;
            using var handle = CreateFileW(StreamPath(path), genericWrite, 0, IntPtr.Zero, createAlways, 0, IntPtr.Zero);
            if (handle.IsInvalid)
                throw new IOException("Could not keep the internet mark on the copy.", new Win32Exception(Marshal.GetLastWin32Error()));
            using var writer = new StreamWriter(new FileStream(handle, FileAccess.Write));
            writer.Write(mark);
        }
    }
}
