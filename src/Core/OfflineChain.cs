using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace RdpSafetyHelper.Core
{
    /// <summary>
    /// Checks a certificate chain without network access. .NET Framework's own chain check can
    /// download files from addresses named in the certificate, so a suspicious file could phone home.
    /// </summary>
    internal static class OfflineChain
    {
        public const uint NotTimeValid = 0x1;
        public const uint UntrustedRoot = 0x20;
        public const uint PartialChain = 0x10000;

        private const uint CacheOnly = 0x4;
        private const uint AddAlways = 4;
        private const int ErrorStatusOffset = 4;
        private static readonly IntPtr MemoryStore = new(2);

        [StructLayout(LayoutKind.Sequential)]
        private struct ChainParameters
        {
            public uint Size;
            public uint UsageType;
            public uint UsageCount;
            public IntPtr Usages;
        }

        [DllImport("crypt32.dll", SetLastError = true)]
        private static extern IntPtr CertOpenStore(IntPtr provider, uint encoding, IntPtr cryptProvider, uint flags, IntPtr parameter);

        [DllImport("crypt32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CertCloseStore(IntPtr store, uint flags);

        [DllImport("crypt32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CertAddCertificateContextToStore(IntPtr store, IntPtr certificate, uint disposition, IntPtr added);

        [DllImport("crypt32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CertGetCertificateChain(IntPtr engine, IntPtr certificate, IntPtr time, IntPtr store,
            ref ChainParameters parameters, uint flags, IntPtr reserved, out IntPtr chain);

        [DllImport("crypt32.dll")]
        private static extern void CertFreeCertificateChain(IntPtr chain);

        /// <summary>Returns Windows' trust error bits. Zero means the chain is trusted.</summary>
        public static uint GetErrors(X509Certificate2 certificate, X509Certificate2Collection extra)
        {
            var store = CertOpenStore(MemoryStore, 0, IntPtr.Zero, 0, IntPtr.Zero);
            if (store == IntPtr.Zero)
                throw new Win32Exception();
            try
            {
                foreach (var other in extra)
                    if (!CertAddCertificateContextToStore(store, other.Handle, AddAlways, IntPtr.Zero))
                        throw new Win32Exception();
                var parameters = new ChainParameters { Size = (uint)Marshal.SizeOf(typeof(ChainParameters)) };
                if (!CertGetCertificateChain(IntPtr.Zero, certificate.Handle, IntPtr.Zero, store, ref parameters, CacheOnly, IntPtr.Zero, out var chain))
                    throw new Win32Exception();
                var errors = unchecked((uint)Marshal.ReadInt32(chain, ErrorStatusOffset));
                CertFreeCertificateChain(chain);
                return errors;
            }
            finally
            {
                CertCloseStore(store, 0);
                GC.KeepAlive(certificate);
                GC.KeepAlive(extra);
            }
        }
    }
}
