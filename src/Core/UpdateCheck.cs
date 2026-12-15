using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace RdpSafetyHelper.Core
{
    public sealed record AppRelease(Version Version, bool IsPrerelease)
    {
        // Built from the checked version number, so an altered answer can't point somewhere else.
        public string Page => $"{UpdateCheck.ReleasesPage}/tag/v{Version}";

        public bool IsNewerThan(Version current) => Version > current;
    }

    /// <summary>
    /// Asks GitHub which versions exist. It runs only when the user asks, and never downloads or
    /// replaces the program.
    /// </summary>
    public static class UpdateCheck
    {
        public const string ProjectPage = "https://github.com/kbaker827/rdp-safety-helper";
        public const string ReleasesPage = ProjectPage + "/releases";

        // GitHub's "latest" address leaves out pre-releases, so the whole list is read.
        private const string ReleasesApi = "https://api.github.com/repos/kbaker827/rdp-safety-helper/releases";
        private const int MaxAnswerBytes = 2 * 1024 * 1024;
        private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(15);
        private static readonly Regex Tag = new(@"\Av([0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5})\z", RegexOptions.CultureInvariant);

        public static Version CurrentVersion
        {
            get
            {
                var version = typeof(UpdateCheck).Assembly.GetName().Version;
                return new Version(version.Major, version.Minor, version.Build);
            }
        }

        public static Task<AppRelease> GetNewestAsync() =>
            GetNewestAsync(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false });

        internal static async Task<AppRelease> GetNewestAsync(HttpMessageHandler handler)
        {
            using var client = new HttpClient(handler) { Timeout = Timeout, MaxResponseContentBufferSize = MaxAnswerBytes };
            // GitHub refuses requests that don't name a program.
            client.DefaultRequestHeaders.UserAgent.ParseAdd("RdpSafetyHelper");
            using var response = await client.GetAsync(ReleasesApi).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
            return FindNewest(await response.Content.ReadAsStringAsync().ConfigureAwait(false));
        }

        public static AppRelease FindNewest(string answer) =>
            Read(answer).Where(r => !r.IsDraft)
                .Select(r => (Match: Tag.Match(r.TagName ?? ""), r.IsPrerelease))
                .Where(r => r.Match.Success)
                .Select(r => new AppRelease(Version.Parse(r.Match.Groups[1].Value), r.IsPrerelease))
                .OrderByDescending(r => r.Version)
                .FirstOrDefault() ?? throw new InvalidDataException("No versions were found in the answer.");

        private static IReadOnlyList<ReleaseData> Read(string answer)
        {
            try
            {
                using var stream = new MemoryStream(Encoding.UTF8.GetBytes(answer));
                return (ReleaseData[]?)new DataContractJsonSerializer(typeof(ReleaseData[])).ReadObject(stream) ?? new ReleaseData[0];
            }
            catch (SerializationException ex)
            {
                throw new InvalidDataException("The answer was not a list of versions.", ex);
            }
        }

        [DataContract]
        private sealed class ReleaseData
        {
            [DataMember(Name = "tag_name")]
            public string? TagName { get; set; }

            [DataMember(Name = "draft")]
            public bool IsDraft { get; set; }

            [DataMember(Name = "prerelease")]
            public bool IsPrerelease { get; set; }
        }
    }
}
