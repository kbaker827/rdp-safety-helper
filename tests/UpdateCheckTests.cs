using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using RdpSafetyHelper.Core;
using Xunit;

namespace RdpSafetyHelper.Tests
{
    public class UpdateCheckTests
    {
        private static string Release(string tag, bool draft = false, bool prerelease = false) =>
            $"{{\"tag_name\":\"{tag}\",\"draft\":{(draft ? "true" : "false")},\"prerelease\":{(prerelease ? "true" : "false")},\"html_url\":\"https://evil.example/\"}}";

        private static string List(params string[] releases) => "[" + string.Join(",", releases) + "]";

        [Fact]
        public void Newest_ComparesNumbersAndIncludesPrereleases()
        {
            var newest = UpdateCheck.FindNewest(List(Release("v1.0.9"), Release("v1.0.10", prerelease: true), Release("v1.0.2")));
            Assert.Equal(new Version(1, 0, 10), newest.Version);
            Assert.True(newest.IsPrerelease);
        }

        [Fact]
        public void Newest_SkipsDraftsAndOddTags()
        {
            var newest = UpdateCheck.FindNewest(List(Release("v9.0.0", draft: true), Release("v8.0.0/../../evil"), Release("nightly"), Release("v1.0.2")));
            Assert.Equal(new Version(1, 0, 2), newest.Version);
        }

        [Fact]
        public void DownloadPage_IsAlwaysThisProject() =>
            Assert.Equal("https://github.com/kbaker827/rdp-safety-helper/releases/tag/v1.0.2", UpdateCheck.FindNewest(List(Release("v1.0.2"))).Page);

        [Theory]
        [InlineData("1.0.1", true)]
        [InlineData("1.0.2", false)]
        [InlineData("1.1.0", false)]
        public void OnlyHigherVersions_AreUpdates(string current, bool expected) =>
            Assert.Equal(expected, UpdateCheck.FindNewest(List(Release("v1.0.2"))).IsNewerThan(Version.Parse(current)));

        [Theory]
        [InlineData("[]")]
        [InlineData("<html>Sign in to the network</html>")]
        [InlineData("{\"message\":\"Not Found\"}")]
        [InlineData("")]
        public void UnusableAnswers_AreReportedAsInvalid(string answer) =>
            Assert.Throws<InvalidDataException>(() => UpdateCheck.FindNewest(answer));

        [Fact]
        public void CurrentVersion_HasThreeParts() => Assert.Equal(3, UpdateCheck.CurrentVersion.ToString().Split('.').Length);

        [Fact]
        public async Task Request_SendsNothingAboutThisPc()
        {
            var handler = new FakeHandler(HttpStatusCode.OK, List(Release("v1.0.2")));
            await UpdateCheck.GetNewestAsync(handler);
            Assert.Equal("https://api.github.com/repos/kbaker827/rdp-safety-helper/releases", handler.Request!.RequestUri.AbsoluteUri);
            Assert.Equal("RdpSafetyHelper", handler.Request.Headers.UserAgent.ToString());
        }

        [Fact]
        public async Task ErrorStatus_IsReported() =>
            await Assert.ThrowsAsync<HttpRequestException>(() => UpdateCheck.GetNewestAsync(new FakeHandler(HttpStatusCode.Forbidden, "[]")));

        [Fact]
        public async Task HugeAnswers_AreRejected() =>
            await Assert.ThrowsAsync<HttpRequestException>(() => UpdateCheck.GetNewestAsync(new FakeHandler(HttpStatusCode.OK, new string(' ', 3_000_000))));

        private sealed class FakeHandler : HttpMessageHandler
        {
            private readonly HttpStatusCode _status;
            private readonly string _answer;

            public FakeHandler(HttpStatusCode status, string answer) => (_status, _answer) = (status, answer);

            public HttpRequestMessage? Request { get; private set; }

            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                Request = request;
                return Task.FromResult(new HttpResponseMessage(_status) { Content = new StringContent(_answer) });
            }
        }
    }
}
