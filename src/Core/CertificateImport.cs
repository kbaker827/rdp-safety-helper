using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Linq;
using System.Runtime.InteropServices;

namespace RdpSafetyHelper.Core
{
    /// <summary>
    /// Opens Windows' own Certificate Import Wizard. Windows asks for the file's password and stores
    /// the key, so this program never sees either one.
    /// </summary>
    public static class CertificateImport
    {
        private const int ImportToCurrentUser = 0x00200000;
        private const int SourceIsFile = 1;
        private const int Cancelled = 1223;

        /// <remarks>Windows also reports success when the user cancels, so check what was added afterwards.</remarks>
        public static void Run(IntPtr owner, string path)
        {
            var source = new ImportSource { Size = Marshal.SizeOf(typeof(ImportSource)), Kind = SourceIsFile, FileName = path };
            // Without a destination, Windows puts each certificate in the file where it belongs.
            if (CryptUIWizImport(ImportToCurrentUser, owner, null, ref source, IntPtr.Zero))
                return;
            var error = Marshal.GetLastWin32Error();
            if (error != Cancelled)
                throw new Win32Exception(error);
        }

        public static SigningCertificate? FindNew(IEnumerable<SigningCertificate> before, IEnumerable<SigningCertificate> after)
        {
            var known = new HashSet<string>(before.Select(c => c.Certificate.Thumbprint));
            return after.FirstOrDefault(c => !known.Contains(c.Certificate.Thumbprint));
        }

        [DllImport("cryptui.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CryptUIWizImport(int flags, IntPtr owner, string? title, ref ImportSource source, IntPtr store);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct ImportSource
        {
            public int Size;
            public int Kind;
            [MarshalAs(UnmanagedType.LPWStr)] public string FileName;
            public int Flags;
            [MarshalAs(UnmanagedType.LPWStr)] public string? Password;
        }
    }
}
