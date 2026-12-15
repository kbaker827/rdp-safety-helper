using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.RegularExpressions;

namespace RdpSafetyHelper.Core
{
    public static class TextSafety
    {
        /// <summary>Longer values block signing, so everything that can be signed is shown in full.</summary>
        public const int MaxValueLength = 2000;

        private const int ShortLength = 200;
        private static readonly Regex LongGap = new(" {4,}", RegexOptions.CultureInvariant);

        // Characters that look like nothing but are not classed as hidden by Unicode.
        private static readonly HashSet<string> Blanks = new() { "͏", "ᅟ", "ᅠ", "⠀", "ㅤ", "ﾠ" };

        /// <summary>A short, safe form for names and lists. Long text is cut off.</summary>
        public static string Clean(string text)
        {
            var visible = ShowHidden(text.Length > ShortLength ? text.Substring(0, ShortLength) : text);
            return text.Length > ShortLength ? visible + "..." : visible;
        }

        /// <summary>The whole value, with hidden characters and long gaps made visible.</summary>
        public static string Full(string text)
        {
            var limited = text.Length > MaxValueLength ? text.Substring(0, MaxValueLength) + "..." : text;
            return LongGap.Replace(ShowHidden(limited), gap => $" [{gap.Length} spaces] ");
        }

        public static bool HasHidden(string text) => Characters(text).Any(IsHidden);

        private static string ShowHidden(string text) =>
            string.Concat(Characters(text).Select(c => IsHidden(c) ? $"[U+{CodePoint(c):X4}]" : c));

        private static IEnumerable<string> Characters(string text)
        {
            for (var i = 0; i < text.Length; i++)
            {
                if (i + 1 < text.Length && char.IsSurrogatePair(text[i], text[i + 1]))
                    yield return text.Substring(i++, 2);
                else
                    yield return text[i].ToString();
            }
        }

        private static int CodePoint(string character) =>
            character.Length == 2 ? char.ConvertToUtf32(character[0], character[1]) : character[0];

        private static bool IsHidden(string character) =>
            character != " " && (Blanks.Contains(character)
                || CharUnicodeInfo.GetUnicodeCategory(character, 0) is UnicodeCategory.Control or UnicodeCategory.Format
                    or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator
                    or UnicodeCategory.SpaceSeparator or UnicodeCategory.Surrogate);
    }
}
