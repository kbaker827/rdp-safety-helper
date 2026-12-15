using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

namespace RdpSafetyHelper.Core
{
    public sealed record RdpSetting(string Name, char Type, string Value)
    {
        public string Line => $"{Name}:{Type}:{Value}";
        public bool Is(string name) => string.Equals(Name, name, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>An immutable view of the settings in an RDP file.</summary>
    public sealed class RdpFile
    {
        public const long MaxFileBytes = 1024 * 1024;

        public IReadOnlyList<RdpSetting> Settings { get; }
        public IReadOnlyList<string> UnreadableLines { get; }

        private RdpFile(IReadOnlyList<RdpSetting> settings, IReadOnlyList<string> unreadable)
        {
            Settings = settings;
            UnreadableLines = unreadable;
        }

        public static RdpFile Load(string path)
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (stream.Length > MaxFileBytes)
                throw new InvalidDataException("This file is too large to be a normal RDP file.");
            using var reader = new StreamReader(stream, new UTF8Encoding(false), detectEncodingFromByteOrderMarks: true);
            return Parse(reader.ReadToEnd());
        }

        public static RdpFile Parse(string text)
        {
            var settings = new List<RdpSetting>();
            var unreadable = new List<string>();
            var body = text.TrimEnd('\0');
            if (body.IndexOf('\0') >= 0)
                throw new InvalidDataException("This file has an unusual text format, so it can't be checked reliably.");
            var lines = body.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            foreach (var line in lines.Where(l => l.Trim().Length > 0))
            {
                var parts = line.Split(new[] { ':' }, 3);
                if (parts.Length == 3 && parts[0].Trim().Length > 0 && parts[1].Trim().Length == 1)
                    settings.Add(new RdpSetting(parts[0].Trim(), char.ToLowerInvariant(parts[1].Trim()[0]), parts[2]));
                else
                    unreadable.Add(line);
            }
            if (settings.Count == 0)
                throw new InvalidDataException("No Remote Desktop settings were found in this file.");
            return new RdpFile(settings, unreadable);
        }

        public RdpSetting? Find(string name) => Settings.FirstOrDefault(s => s.Is(name));

        public string Value(string name) => Find(name)?.Value.Trim() ?? "";

        public IEnumerable<string> Values(string name) => Settings.Where(s => s.Is(name)).Select(s => s.Value.Trim());

        public bool IsZero(string name) => int.TryParse(Value(name), out var number) && number == 0;

        public IReadOnlyList<string> RepeatedNames =>
            Settings.GroupBy(s => s.Name, StringComparer.OrdinalIgnoreCase)
                .Where(g => g.Count() > 1).Select(g => g.Key).ToList();

        public RdpFile Without(params string[] names) =>
            new(Settings.Where(s => !names.Any(s.Is)).ToList(), UnreadableLines);

        public RdpFile With(string name, char type, string value) =>
            new(Without(name).Settings.Concat(new[] { new RdpSetting(name, type, value) }).ToList(), UnreadableLines);

        /// <summary>Writes the readable settings as UTF-16, the format Remote Desktop itself uses.</summary>
        public void SaveNew(string path)
        {
            using var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            using var writer = new StreamWriter(stream, Encoding.Unicode);
            foreach (var setting in Settings)
                writer.Write(setting.Line + "\r\n");
        }
    }
}
