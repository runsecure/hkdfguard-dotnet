using System.Net;
using System.Security.Authentication;
using HkdfGuard.Integration.HashiCorpVault.Test.TestHelpers;

namespace HkdfGuard.Integration.HashiCorpVault.Test;

/// <summary>
/// The rules HashiCorpVaultSecretCache, HashiCorpVaultSecretPipelineWriter and VaultClient share, and the
/// token types that moved here with them. Those packages' own suites test how they use them.
/// </summary>
public class VaultHttpTests
{
    [Theory]
    [InlineData("https://vault.example.com:8200", "https://vault.example.com:8200/v1/")]
    [InlineData("https://vault.example.com:8200/", "https://vault.example.com:8200/v1/")]
    [InlineData("https://vault.example.com/proxy/vault/", "https://vault.example.com/proxy/vault/v1/")]
    [InlineData("http://127.0.0.1:8200", "http://127.0.0.1:8200/v1/")]
    [InlineData("http://localhost:8200", "http://localhost:8200/v1/")]
    public void ApiBase_IsV1UnderTheAddress_KeepingAPrefix(string address, string expected)
        => Assert.Equal(new Uri(expected), VaultHttp.ApiBase(new Uri(address)));

    [Theory]
    [InlineData("http://vault.example.com:8200")]
    [InlineData("ftp://vault.example.com")]
    [InlineData("unix:///var/run/vault.sock")]
    [InlineData("https://user:pass@vault.example.com")]
    [InlineData("https://vault.example.com/?q=1")]
    [InlineData("https://vault.example.com/#f")]
    public void ApiBase_RefusesAnAddressThatWouldExposeTheToken(string address)
        => Assert.Throws<ArgumentException>("address", () => VaultHttp.ApiBase(new Uri(address)));

    [Fact]
    public void ApiBase_RefusesARelativeOrMissingAddress()
    {
        Assert.Throws<ArgumentException>("address", () => VaultHttp.ApiBase(new Uri("/v1", UriKind.Relative)));
        Assert.Throws<ArgumentNullException>("address", () => VaultHttp.ApiBase(null!));
    }

    [Theory]
    [InlineData("secret", true)]
    [InlineData("team-a/my_app/db.v2", true)]
    [InlineData("...x/x..", true)]
    [InlineData("", false)]
    [InlineData("a//b", false)]
    [InlineData("/a", false)]
    [InlineData("a/", false)]
    [InlineData("a/./b", false)]
    [InlineData("a/../b", false)]
    [InlineData("a b", false)]
    [InlineData("a#b", false)]
    [InlineData("café", false)]
    public void IsValidPath_AcceptsOnlyPathsThatStayWhereTheyrePut(string path, bool expected)
        => Assert.Equal(expected, VaultHttp.IsValidPath(path));

    [Theory]
    [InlineData("myapp-kek", true)]
    [InlineData("a/b", false)]
    [InlineData(".", false)]
    [InlineData("..", false)]
    [InlineData("", false)]
    public void IsValidPathSegment_AcceptsOneSegment(string segment, bool expected)
        => Assert.Equal(expected, VaultHttp.IsValidPathSegment(segment));

    [Theory]
    [InlineData("hvs.CAESI", true)]
    [InlineData("!~", true)]
    [InlineData("", false)]
    [InlineData("hvs.with space", false)]
    [InlineData("hvs.line\nbreak", false)]
    [InlineData("café", false)]
    public void IsValidToken_AcceptsWhatCanGoInAHeader(string token, bool expected)
        => Assert.Equal(expected, VaultHttp.IsValidToken(token));

    [Fact]
    public void CreateHandler_FollowsNoRedirects_AndAsksForTls12OrLater()
    {
        using var handler = VaultHttp.CreateHandler();

        Assert.False(handler.AllowAutoRedirect);
        Assert.False(handler.UseCookies);
        Assert.Equal(TimeSpan.FromMinutes(5), handler.PooledConnectionLifetime);
        Assert.Equal(SslProtocols.Tls12 | SslProtocols.Tls13, handler.SslOptions.EnabledSslProtocols);
        Assert.False(VaultHttp.FollowsRedirects(handler));
        // Its own way of connecting, which keeps plain http on this machine.
        Assert.NotNull(handler.ConnectCallback);
        Assert.False(VaultHttp.HasOwnConnectCallback(handler));
    }

    [Fact]
    public void FollowsRedirects_LooksUnderDelegatingHandlers_AndCountsWhatItCantTellAsFollowing()
    {
        using var sockets = new SocketsHttpHandler();
        using var client = new HttpClientHandler();
        using var chained = new PassThrough { InnerHandler = new PassThrough { InnerHandler = new SocketsHttpHandler() } };
        using var unchained = new PassThrough();
        using var custom = new FakeVault();

        Assert.True(VaultHttp.FollowsRedirects(sockets));
        Assert.True(VaultHttp.FollowsRedirects(client));
        Assert.True(VaultHttp.FollowsRedirects(chained));
        Assert.True(VaultHttp.FollowsRedirects(unchained)); // no handler to ask: assume the worst
        Assert.False(VaultHttp.FollowsRedirects(custom)); // says so through its AllowAutoRedirect
        Assert.Throws<ArgumentNullException>(() => VaultHttp.FollowsRedirects(null!));
    }

    [Fact]
    public async Task SendWithTokenAsync_SendsTheToken_ThenTakesItOffAndZeroesIt()
    {
        var vault = new FakeVault();
        using var http = new HttpClient(vault);
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(FakeVault.Address, "/v1/a"));

        using var response = await VaultHttp.SendWithTokenAsync(http, request, FakeVault.Token.ToCharArray(), default);

        var sent = vault.Single();
        Assert.Equal(FakeVault.Token, sent.Header("X-Vault-Token"));
        Assert.All(sent.TokenHeader!, c => Assert.Equal('\0', c));
        Assert.False(request.Headers.Contains("X-Vault-Token"));
    }

    [Fact]
    public async Task SendWithTokenAsync_ZeroesTheToken_WhenTheSendFails()
    {
        var vault = new FakeVault().ThenThrow(new HttpRequestException("refused"));
        using var http = new HttpClient(vault);
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(FakeVault.Address, "/v1/a"));

        await Assert.ThrowsAsync<HttpRequestException>(() => VaultHttp.SendWithTokenAsync(http, request, FakeVault.Token.ToCharArray(), default));

        Assert.All(vault.Single().TokenHeader!, c => Assert.Equal('\0', c));
        Assert.False(request.Headers.Contains("X-Vault-Token"));
    }

    [Fact]
    public async Task SendWithTokenAsync_RefusesWhatIsntAToken_SendingNothing()
    {
        var vault = new FakeVault();
        using var http = new HttpClient(vault);
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(FakeVault.Address, "/v1/a"));

        await Assert.ThrowsAsync<ArgumentException>("token", () => VaultHttp.SendWithTokenAsync(http, request, "not a token".ToCharArray(), default));
        await Assert.ThrowsAsync<ArgumentNullException>(() => VaultHttp.SendWithTokenAsync(null!, request, FakeVault.Token.ToCharArray(), default));
        await Assert.ThrowsAsync<ArgumentNullException>(() => VaultHttp.SendWithTokenAsync(http, null!, FakeVault.Token.ToCharArray(), default));
        Assert.Empty(vault.Requests);
    }

    [Fact]
    public async Task DecryptToken_RevealsAProtectedToken_AndRefusesAnythingElse()
    {
        using var t = await TestClient.CreateAsync();
        var other = (await TestRing.CreateAsync()).CreateProtector(VaultClient.TokenPurpose);

        var token = VaultHttp.DecryptToken(t.Protector, t.Protector.Encrypt(FakeVault.Token), out var length);

        Assert.Equal(FakeVault.Token, new string(token, 0, length));
        Assert.Throws<InvalidOperationException>(() => VaultHttp.DecryptToken(t.Protector, null, out _));
        Assert.Throws<InvalidOperationException>(() => VaultHttp.DecryptToken(t.Protector, "", out _));
        Assert.Throws<InvalidOperationException>(() => VaultHttp.DecryptToken(t.Protector, FakeVault.Token, out _));
        Assert.Throws<InvalidOperationException>(() => VaultHttp.DecryptToken(t.Protector, other.Encrypt(FakeVault.Token), out _));
        Assert.Throws<InvalidOperationException>(() => VaultHttp.DecryptToken(t.Protector, t.Protector.Encrypt("not a token"), out _));
        Assert.Throws<ArgumentNullException>(() => VaultHttp.DecryptToken(null!, "x", out _));
    }

    [Theory]
    [InlineData(200, 0, 0, 200)]
    [InlineData(200, 1, 0, 400)]
    [InlineData(200, 2, 0, 800)]
    [InlineData(200, 2, 50, 850)]
    [InlineData(200, 5, 0, 6400)]
    [InlineData(200, 6, 0, 10_000)]
    [InlineData(200, 20, 0, 10_000)]
    [InlineData(200, 0, 100, 300)]
    [InlineData(200, 9, 100, 10_100)]
    [InlineData(0, 3, 37, 37)]
    [InlineData(10_000, 0, 0, 10_000)]
    public void RetryDelay_Doubles_UpToTheMaximum_PlusTheJitter(int baseMilliseconds, int retry, int jitter, int expectedMilliseconds)
        => Assert.Equal(TimeSpan.FromMilliseconds(expectedMilliseconds),
            VaultHttp.RetryDelay(TimeSpan.FromMilliseconds(baseMilliseconds), retry, jitter));

    [Fact]
    public void MaxRetryDelay_IsTenSeconds() => Assert.Equal(TimeSpan.FromSeconds(10), VaultHttp.MaxRetryDelay);

    public static TheoryData<Exception, bool> Failures => new()
    {
        { new HttpRequestException("no answer"), true },
        { new HttpRequestException("busy", null, HttpStatusCode.TooManyRequests), true },
        { new HttpRequestException("down", null, HttpStatusCode.ServiceUnavailable), true },
        { new HttpRequestException("error", null, HttpStatusCode.InternalServerError), true },
        { new HttpRequestException("not implemented", null, HttpStatusCode.NotImplemented), false },
        { new HttpRequestException("forbidden", null, HttpStatusCode.Forbidden), false },
        { new HttpRequestException("missing", null, HttpStatusCode.NotFound), false },
        { new IOException("reset"), true },
        { new TaskCanceledException("the attempt's own timeout"), true },
        { new InvalidOperationException("a bug"), false },
    };

    [Theory]
    [MemberData(nameof(Failures))]
    public void IsTransient_IsTrueForWhatAnotherAttemptMayNotMeet(Exception failure, bool expected)
        => Assert.Equal(expected, VaultHttp.IsTransient(failure, CancellationToken.None));

    [Fact]
    public void IsTransient_IsFalseForTheCallersOwnCancellation()
    {
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();

        Assert.False(VaultHttp.IsTransient(new OperationCanceledException(cancelled.Token), cancelled.Token));
    }

    [Theory]
    [InlineData("""{"errors":["permission denied","2"]}""", new[] { "permission denied", "2" })]
    [InlineData("""{"errors":[1, {"a":true}]}""", new[] { "1", """{"a":true}""" })]
    [InlineData("""{"errors":[]}""", new string[0])]
    [InlineData("""{"data":{"data":null,"metadata":{"version":3,"deletion_time":"2026-01-01T00:00:00Z"}}}""", new string[0])]
    [InlineData("""{"data":null}""", null)]
    [InlineData("""{"data":{"data":null}}""", null)]
    [InlineData("""{}""", null)]
    [InlineData("""{"message":"no Route matched with those values"}""", null)]
    [InlineData("""{"errors":"one"}""", null)]
    [InlineData("""["x"]""", null)]
    [InlineData("<html>Bad gateway</html>", null)]
    [InlineData("", null)]
    public void ReadErrors_ReadsVaultsErrorList_OrNullForAnythingElse(string body, string[]? expected)
        => Assert.Equal(expected, VaultHttp.ReadErrors(System.Text.Encoding.UTF8.GetBytes(body)));

    [Fact]
    public void QuoteErrors_ReplacesControlCharacters_AndBoundsCountAndLength()
    {
        Assert.Equal("permission denied; a\uFFFD\uFFFDb\uFFFDc", VaultHttp.QuoteErrors(["permission denied", "a\r\nb\u001bc"], "; "));

        var forged = VaultHttp.QuoteErrors(["denied\n2026-12-22 ERROR forged entry"], "; ");
        Assert.DoesNotContain('\n', forged);

        var many = Enumerable.Range(0, 20).Select(i => $"e{i}").ToArray();
        Assert.Equal(string.Join(", ", many.Take(VaultHttp.MaxQuotedErrors)) + ", (and 12 more)", VaultHttp.QuoteErrors(many, ", "));

        var huge = VaultHttp.QuoteErrors([new string('x', 5 * 1024 * 1024)], "; ");
        Assert.Equal(VaultHttp.MaxQuotedErrorLength + 3, huge.Length);
    }

    // Y9: line breaks a log viewer honours, and characters that disguise what follows.
    [Theory]
    [InlineData("a\u0085b")]  // NEL
    [InlineData("a\u2028b")]  // line separator
    [InlineData("a\u2029b")]  // paragraph separator
    [InlineData("a\u202Eb")]  // right-to-left override
    [InlineData("a\u200Bb")]  // zero-width space
    [InlineData("a\u0000b")]
    public void QuoteErrors_ReplacesSeparatorsAndFormatCharacters(string error)
        => Assert.Equal("a\uFFFDb", VaultHttp.QuoteErrors([error], "; "));

    [Fact]
    public void AReasonPhrase_IsQuotedSafely_AndCutShort()
    {
        using var response = new HttpResponseMessage(HttpStatusCode.Forbidden)
        {
            ReasonPhrase = "Forbidden\u001b[2J\u0085\u2028 forged " + new string('x', 70 * 1024),
        };

        var e = VaultResponseException.Create(response, [], HttpMethod.Get, new Uri("https://vault.test:8200/v1/a"));

        Assert.StartsWith("403 Forbidden\uFFFD[2J\uFFFD\uFFFD forged ", e.Message, StringComparison.Ordinal);
        Assert.True(e.Message.Length < 100, e.Message);
        Assert.DoesNotContain(e.Message, c => char.IsControl(c) || c == '\u2028');
    }

    [Theory]
    [InlineData("https://admin:1234?x@vault.example.com")]
    [InlineData("https://admin:1234#x@vault.example.com")]
    [InlineData("https://admin:hunter2@vault.example.com")]
    public void AnAddressHoldingAnAt_IsNeverQuoted(string address)
    {
        var ex = Assert.Throws<ArgumentException>(() => VaultHttp.ApiBase(new Uri(address)));
        Assert.DoesNotContain("admin", ex.Message);
        Assert.DoesNotContain("1234", ex.Message);
        Assert.DoesNotContain("hunter2", ex.Message);
    }

    [Fact]
    public async Task StaticVaultTokenSource_CopiesItsToken_UntilDisposed()
    {
        var tokens = new StaticVaultTokenSource(FakeVault.Token);
        var destination = new char[VaultHttp.MaxTokenLength];

        var length = await tokens.CopyTokenAsync(destination, default);
        tokens.Dispose();
        var afterDispose = await tokens.CopyTokenAsync(destination, default);

        Assert.Equal(FakeVault.Token.Length, length);
        Assert.Equal(length, afterDispose);
        Assert.All(destination.AsSpan(0, afterDispose).ToArray(), c => Assert.Equal('\0', c));
    }

    [Theory]
    [InlineData("")]
    [InlineData("hvs.with space")]
    [InlineData("hvs.é")]
    public void StaticVaultTokenSource_RejectsATokenThatIsNotOne(string token)
        => Assert.Throws<ArgumentException>("token", () => new StaticVaultTokenSource(token));

    [Fact]
    public async Task StaticVaultTokenSource_RejectsATokenOverTheLimit_AndADestinationTooSmall()
    {
        Assert.Throws<ArgumentException>("token", () => new StaticVaultTokenSource(new string('t', VaultHttp.MaxTokenLength + 1)));
        using var longest = new StaticVaultTokenSource(new string('t', VaultHttp.MaxTokenLength));

        using var tokens = new StaticVaultTokenSource(FakeVault.Token);
        await Assert.ThrowsAsync<ArgumentException>("destination", async () => await tokens.CopyTokenAsync(new char[4], default));
    }

    [Theory]
    [InlineData("")]
    [InlineData("hvs.with space")]
    [InlineData("hvs.line\nbreak")]
    [InlineData("café")]
    public async Task StaticVaultToken_Protect_RejectsATokenThatCantBeSent(string token)
    {
        using var t = await TestClient.CreateAsync();

        Assert.Throws<ArgumentException>(() => StaticVaultToken.Protect(t.Protector, token));
        Assert.Throws<ArgumentNullException>(() => StaticVaultToken.Protect(null!, FakeVault.Token));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    public void StaticVaultToken_RejectsAnEmptyProtectedToken(string? protectedToken)
        => Assert.ThrowsAny<ArgumentException>(() => new StaticVaultToken(protectedToken!));

    [Fact]
    public async Task StaticVaultToken_Protect_HoldsOnlyTheProtectedToken()
    {
        using var t = await TestClient.CreateAsync();

        var token = StaticVaultToken.Protect(t.Protector, FakeVault.Token);
        var held = await token.GetTokenAsync(CancellationToken.None);

        Assert.DoesNotContain(FakeVault.Token, held, StringComparison.Ordinal);
        Assert.Equal(held, token.ToString());
        Assert.Equal(FakeVault.Token, t.Decrypt(token));
    }

    [Fact]
    public void CheckSettings_RefusesWhatTheCacheAndWrapperWould()
    {
        VaultHttp.CheckSettings("transit", null, TimeSpan.FromSeconds(1), VaultHttp.MinRetryCount, TimeSpan.Zero, "options");
        VaultHttp.CheckSettings("kv/team-a", "team-a/prod", TimeSpan.FromSeconds(1), VaultHttp.MaxRetryCount, VaultHttp.MaxRetryDelay, "options");

        Assert.Throws<ArgumentException>("options", () => VaultHttp.CheckSettings("../sys", null, TimeSpan.FromSeconds(1), 3, TimeSpan.Zero, "options"));
        Assert.Throws<ArgumentException>("options", () => VaultHttp.CheckSettings("transit", "a//b", TimeSpan.FromSeconds(1), 3, TimeSpan.Zero, "options"));
        Assert.Throws<ArgumentOutOfRangeException>("options", () => VaultHttp.CheckSettings("transit", null, TimeSpan.Zero, 3, TimeSpan.Zero, "options"));
        Assert.Throws<ArgumentOutOfRangeException>("options", () => VaultHttp.CheckSettings("transit", null, TimeSpan.FromSeconds(1), 2, TimeSpan.Zero, "options"));
        Assert.Throws<ArgumentOutOfRangeException>("options", () => VaultHttp.CheckSettings("transit", null, TimeSpan.FromSeconds(1), 11, TimeSpan.Zero, "options"));
        Assert.Throws<ArgumentOutOfRangeException>("options",
            () => VaultHttp.CheckSettings("transit", null, TimeSpan.FromSeconds(1), 3, VaultHttp.MaxRetryDelay + TimeSpan.FromTicks(1), "options"));
    }

    [Fact]
    public void CheckRedirects_RefusesARedirectingHandler_UnlessAllowed()
    {
        using var redirecting = new SocketsHttpHandler();
        using var direct = new SocketsHttpHandler { AllowAutoRedirect = false };

        var e = Assert.Throws<ArgumentException>("options", () => VaultHttp.CheckRedirects(redirecting, allowRedirects: false, "options"));
        Assert.Contains("AllowRedirects", e.Message, StringComparison.Ordinal);
        VaultHttp.CheckRedirects(redirecting, allowRedirects: true, "options");
        VaultHttp.CheckRedirects(direct, allowRedirects: false, "options");
        VaultHttp.CheckRedirects(null, allowRedirects: false, "options");
    }

    [Fact]
    public void CreateRequest_CarriesVaultsHeaders()
    {
        using var plain = VaultHttp.CreateRequest(HttpMethod.Get, new Uri("secret/data/a", UriKind.Relative), null);
        Assert.Equal(["true"], plain.Headers.GetValues("X-Vault-Request"));
        Assert.False(plain.Headers.Contains("X-Vault-Namespace"));

        using var namespaced = VaultHttp.CreateRequest(HttpMethod.Post, new Uri("transit/encrypt/k", UriKind.Relative), "team-a");
        Assert.Equal(HttpMethod.Post, namespaced.Method);
        Assert.Equal(["team-a"], namespaced.Headers.GetValues("X-Vault-Namespace"));
    }

    [Fact]
    public async Task WithRetriesAsync_RetriesTransientFailures_UpToTheCount_ThenLetsTheLastOneThrough()
    {
        var attempts = 0;
        Assert.Equal(7, await VaultHttp.WithRetriesAsync(3, TimeSpan.Zero, _ =>
            ++attempts < 3 ? throw new HttpRequestException("down", null, HttpStatusCode.ServiceUnavailable) : Task.FromResult(7), CancellationToken.None));
        Assert.Equal(3, attempts);

        attempts = 0;
        await Assert.ThrowsAsync<HttpRequestException>(() => VaultHttp.WithRetriesAsync(3, TimeSpan.Zero, _ =>
        {
            attempts++;
            throw new HttpRequestException("down", null, HttpStatusCode.ServiceUnavailable);
        }, CancellationToken.None));
        Assert.Equal(4, attempts);

        attempts = 0;
        await Assert.ThrowsAsync<HttpRequestException>(() => VaultHttp.WithRetriesAsync(3, TimeSpan.Zero, _ =>
        {
            attempts++;
            throw new HttpRequestException("forbidden", null, HttpStatusCode.Forbidden);
        }, CancellationToken.None));
        Assert.Equal(1, attempts);
    }

    [Fact]
    public async Task SendWithTokenAsync_DecryptsAProtectedToken_AndRefusesAnUnprotectedOne()
    {
        var protector = (await TestRing.CreateAsync()).CreateProtector(VaultClient.TokenPurpose);
        var vault = new FakeVault();
        using var http = new HttpClient(vault) { BaseAddress = FakeVault.Address };

        using (var request = VaultHttp.CreateRequest(HttpMethod.Get, new Uri("v1/secret/data/a", UriKind.Relative), null))
        using (await VaultHttp.SendWithTokenAsync(http, request, protector, protector.Encrypt(FakeVault.Token), CancellationToken.None))
        {
            // Sent decrypted; the header's own string zeroed once the request has gone.
            var received = vault.Single();
            Assert.Equal(FakeVault.Token, received.Header("X-Vault-Token"));
            Assert.Equal(new string('\0', FakeVault.Token.Length), received.TokenHeader);
        }

        using var unprotected = VaultHttp.CreateRequest(HttpMethod.Get, new Uri("v1/secret/data/a", UriKind.Relative), null);
        await Assert.ThrowsAsync<InvalidOperationException>(() => VaultHttp.SendWithTokenAsync(http, unprotected, protector, FakeVault.Token, CancellationToken.None));
    }

    [Fact]
    public void CreateHttpClient_AppliesTls_OnlyToASocketsHttpHandler()
    {
        var tls = new VaultTlsOptions { ServerName = "vault.internal" };
        var sockets = new SocketsHttpHandler { AllowAutoRedirect = false };
        using (VaultHttp.CreateHttpClient(null, new PassThrough { InnerHandler = sockets }, tls))
            Assert.NotNull(sockets.SslOptions.RemoteCertificateValidationCallback);

        using var fake = new FakeVault();
        Assert.Throws<ArgumentException>("options", () => VaultHttp.CreateHttpClient(null, fake, tls));
        using (var client = VaultHttp.CreateHttpClient(FakeVault.Address, fake, null))
        {
            Assert.Equal(FakeVault.Address, client.BaseAddress);
            Assert.Equal(Timeout.InfiniteTimeSpan, client.Timeout);
        }

        Assert.Throws<ArgumentException>(() => VaultHttp.CreateHttpClient(null, null, new VaultTlsOptions { ServerCertificatePem = "junk"u8.ToArray() }));
        using var own = VaultHttp.CreateHttpClient(null, null, tls);
    }

    private sealed class PassThrough : DelegatingHandler;

    [Fact]
    public void ApiBase_RequiringHttps_RefusesLoopbackHttp()
    {
        Assert.Throws<ArgumentException>("address", () => VaultHttp.ApiBase(new Uri("http://127.0.0.1:8200"), requireHttps: true));
        Assert.Equal("https://127.0.0.1:8200/v1/", VaultHttp.ApiBase(new Uri("https://127.0.0.1:8200"), requireHttps: true).ToString());
    }

    [Theory]
    [InlineData("localhost", new[] { "127.0.0.1", "::1" }, true)]
    [InlineData("[::1]", new string[0], true)] // an address is never looked up
    [InlineData("localhost", new[] { "127.0.0.1", "192.0.2.1" }, false)]
    [InlineData("localhost", new[] { "192.0.2.1" }, false)]
    [InlineData("localhost", new string[0], false)]
    public async Task PlainHttp_ConnectsOnlyToLoopbackAddresses_WhateverTheNameResolvesToNow(string host, string[] resolved, bool allowed)
    {
        Task<IPAddress[]> Lookup() => VaultHttp.LoopbackAddressesAsync(host, (_, _) => Task.FromResult(resolved.Select(IPAddress.Parse).ToArray()), default);

        if (allowed)
            Assert.All(await Lookup(), a => Assert.True(IPAddress.IsLoopback(a)));
        else
            Assert.Contains("isn't sent", (await Assert.ThrowsAsync<IOException>(Lookup)).Message);
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("localhost")]
    public async Task ARequest_ReachesALoopbackServer_AndNoTracingSeesIt(string host)
    {
        using var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var server = Task.Run(async () =>
        {
            using var connection = await listener.AcceptTcpClientAsync();
            var stream = connection.GetStream();
            await stream.ReadAtLeastAsync(new byte[1024], 20);
            await stream.WriteAsync("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"u8.ToArray());
        });
        var path = $"/v1/secret/{Guid.NewGuid():N}";
        var seen = new System.Collections.Concurrent.ConcurrentQueue<string>();
        using var activities = new System.Diagnostics.ActivityListener
        {
            ShouldListenTo = source => source.Name == "System.Net.Http",
            Sample = (ref System.Diagnostics.ActivityCreationOptions<System.Diagnostics.ActivityContext> _) => System.Diagnostics.ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = a => seen.Enqueue(string.Join(' ', a.TagObjects.Select(t => t.Value))),
        };
        System.Diagnostics.ActivitySource.AddActivityListener(activities);
        using var events = System.Diagnostics.DiagnosticListener.AllListeners.Subscribe(new Observer<System.Diagnostics.DiagnosticListener>(source =>
        {
            if (source.Name == "HttpHandlerDiagnosticListener")
                source.Subscribe(new Observer<KeyValuePair<string, object?>>(e => seen.Enqueue($"{e.Value}")));
        }));

        using var client = new HttpClient(VaultHttp.CreateHandler());
        using var response = await client.GetAsync(new Uri($"http://{host}:{((IPEndPoint)listener.LocalEndpoint).Port}{path}"));
        await server;

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.DoesNotContain(seen, s => s.Contains(path, StringComparison.Ordinal));
    }

    private sealed class Observer<T>(Action<T> onNext) : IObserver<T>
    {
        public void OnCompleted()
        {
        }

        public void OnError(Exception error)
        {
        }

        public void OnNext(T value) => onNext(value);
    }

    [Theory]
    [InlineData("secret", false, true)]
    [InlineData("kv/system/authors", false, true)]
    [InlineData("sys", false, false)]
    [InlineData("/SYS/", true, false)] // never a secrets engine's, allowed or not
    [InlineData("auth/token", true, false)]
    [InlineData("identity/x", true, false)]
    [InlineData("admin/sys", false, false)]
    [InlineData("admin/team/Auth/token", false, false)]
    [InlineData("admin/sys", true, true)]
    public void CheckSecretsMountPath_RefusesVaultsOwnApis(string mountPath, bool allowNested, bool accepted)
    {
        var e = Record.Exception(() => VaultHttp.CheckSecretsMountPath(mountPath, allowNested, "options"));

        if (accepted)
            Assert.Null(e);
        else
            Assert.Equal("options", Assert.IsType<ArgumentException>(e).ParamName);
    }

    [Theory]
    [InlineData("team/app", false, true)]
    [InlineData("system/app", false, true)]
    [InlineData("sys/policies/acl/x", false, false)]
    [InlineData("team/sys/policies/acl/x", false, false)]
    [InlineData("team/app/Identity", false, false)]
    [InlineData("team/sys/x", true, true)]
    public void ASecretPathStraightAfterTheMount_MayNotReachVaultsOwnApis(string path, bool allowNested, bool accepted)
        => Assert.Equal(accepted, VaultHttp.IsAllowedSecretPathAfterMount(path, allowNested));

    [Fact]
    public async Task TheSecretsMethods_RefuseAPathThatReachesVaultsOwnApis_SendingNothing()
    {
        using var t = await TestClient.CreateAsync();

        await Assert.ThrowsAsync<ArgumentException>(() => t.Client.Secrets.KvV1ReadAsync("x", new VaultRequestOptions { MountPath = "admin/sys" }));
        await Assert.ThrowsAsync<ArgumentException>(() => t.Client.Secrets.KvV1ReadAsync("team/sys/policies/acl/x", new VaultRequestOptions { MountPath = "admin" }));
        await Assert.ThrowsAsync<ArgumentException>(() => t.Client.Secrets.KvV2ReadAsync("x", options: new VaultRequestOptions { MountPath = "auth" }));
        Assert.Empty(t.Vault.Requests);

        await t.Client.Secrets.KvV1ReadAsync("team/sys/x", new VaultRequestOptions { MountPath = "admin/sys", AllowReservedMountSegments = true });
        Assert.Single(t.Vault.Requests);
    }
}
