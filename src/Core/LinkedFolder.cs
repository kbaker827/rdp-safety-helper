using System;
using System.Runtime.InteropServices;

namespace RdpSafetyHelper.Core
{
    /// <summary>Tells real folders (including OneDrive ones) from links that could loop.</summary>
    internal static class LinkedFolder
    {
        private const uint MountPointTag = 0xA0000003;
        private const uint SymbolicLinkTag = 0xA000000C;
        private static readonly IntPtr InvalidHandle = new(-1);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct FindData
        {
            public uint Attributes;
            public uint CreatedLow, CreatedHigh, AccessedLow, AccessedHigh, WrittenLow, WrittenHigh;
            public uint SizeHigh, SizeLow, ReparseTag, Reserved;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Name;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string ShortName;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr FindFirstFileW(string path, out FindData data);

        [DllImport("kernel32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool FindClose(IntPtr handle);

        /// <summary>Returns true for a link, or if Windows can't say.</summary>
        public static bool IsLink(string path)
        {
            var handle = FindFirstFileW(path, out var data);
            if (handle == InvalidHandle)
                return true;
            FindClose(handle);
            return data.ReparseTag is MountPointTag or SymbolicLinkTag;
        }
    }
}

