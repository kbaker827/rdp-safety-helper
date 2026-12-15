using System.Globalization;
using System.Linq;

namespace RdpSafetyHelper.Core
{
    public static class TextSafety
    {
        private const int MaxLength = 200;

        /// <summary>Shows hidden and direction-changing characters, which can disguise an address or a name.</summary>
        public static string Clean(string text)
        {
            var visible = string.Concat(text.Select(ch => IsHidden(ch) ? $"[U+{(int)ch:X4}]" : ch.ToString()));
            return visible.Length > MaxLength ? visible.Substring(0, MaxLength) + "..." : visible;
        }

        public static bool HasHidden(string text) => text.Any(IsHidden);

        private static bool IsHidden(char ch) =>
            char.IsControl(ch) || char.GetUnicodeCategory(ch) is UnicodeCategory.Format
                or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator;
    }
}
