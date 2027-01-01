using System.Net;
using System.Text;
using System.Text.Json;
using HkdfGuard.Integration.HashiCorpVault.Test.TestHelpers;

namespace HkdfGuard.Integration.HashiCorpVault.Test;

/// <summary>
/// Where a request may go and what comes back from it: no proxy on loopback, no credentials quoted
/// from a refused address, paths and names that stay on the endpoint they were written for, redirect
/// statuses that are never a success, replication states that are states, and a looked-up token
/// that doesn't come back as plain data.
/// </summary>
public class VaultRequestSafetyTests
{
    private static readonly Uri Proxy = new("http://proxy.test:3128/");

    [Theory]
    [InlineData("http://127.0.0.1:8200/v1/secret")]
    [InlineData("http://localhost:8200/v1/secret")]
    [InlineData("http://[::1]:8200/v1/secret")]
    [InlineData("https://127.0.0.1:8200/v1/secret")]
    public void ALoopbackAddress_IsNeverSentThroughAProxy(string address)
    {
        var proxy = new LoopbackDirectProxy(() => new WebProxy(Proxy));

        Assert.True(proxy.IsBypassed(new Uri(address)));
        Assert.Null(proxy.GetProxy(new Uri(address)));
    }

    [Fact]
    public void AnyOtherAddress_UsesTheProxyItWouldHave()
    {
        var inner = new WebProxy(Proxy) { BypassList = ["direct\\.test"] };
        var proxy = new LoopbackDirectProxy(() => inner);

        Assert.False(proxy.IsBypassed(new Uri("https://vault.test:8200/v1/a")));
        Assert.Equal(Proxy, proxy.GetProxy(new Uri("https://vault.test:8200/v1/a")));
        Assert.True(proxy.IsBypassed(new Uri("https://direct.test/v1/a")));

        var credentials = new NetworkCredential("user", "password");
        proxy.Credentials = credentials;
        Assert.Same(credentials, inner.Credentials);
        Assert.Same(credentials, proxy.Credentials);
    }

    [Fact]
    public void WithNoProxyConfigured_EveryAddressIsDirect()
    {
        var proxy = new LoopbackDirectProxy(() => null);

        Assert.True(proxy.IsBypassed(new Uri("https://vault.test:8200/v1/a")));
        Assert.Null(proxy.GetProxy(new Uri("https://vault.test:8200/v1/a")));
        proxy.Credentials = new NetworkCredential("user", "password");
        Assert.Null(proxy.Credentials);
    }

    [Fact]
    public void CreateHandler_SendsLoopbackDirect()
    {
        using var handler = VaultHttp.CreateHandler();

        Assert.True(handler.UseProxy);
        var proxy = Assert.IsType<LoopbackDirectProxy>(handler.Proxy);
        Assert.True(proxy.IsBypassed(new Uri("http://127.0.0.1:8200/v1/a")));
    }

    // Over real sockets: a "Vault" and a "proxy" both listening on loopback. The request must
    // arrive at Vault itself, and nothing at the proxy the handler was told to use.
    [Fact]
    public async Task ARequestToLoopback_GoesStraightToVault_NotToTheConfiguredProxy()
    {
        using var vault = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        using var proxyListener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        vault.Start();
        proxyListener.Start();
        var proxyUri = new Uri($"http://127.0.0.1:{((IPEndPoint)proxyListener.LocalEndpoint).Port}/");

        var serving = Task.Run(async () =>
        {
            using var connection = await vault.AcceptTcpClientAsync();
            var stream = connection.GetStream();
            var request = new StringBuilder();
            var buffer = new byte[4096];
            while (!request.ToString().Contains("\r\n\r\n", StringComparison.Ordinal))
            {
                var read = await stream.ReadAsync(buffer);
                if (read == 0)
                    break;
                request.Append(Encoding.ASCII.GetString(buffer, 0, read));
            }

            await stream.WriteAsync("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"u8.ToArray());
            return request.ToString();
        });

        using var handler = VaultHttp.CreateHandler();
        handler.Proxy = new LoopbackDirectProxy(() => new WebProxy(proxyUri));
        using var http = new HttpClient(handler);
        using var response = await http.GetAsync($"http://127.0.0.1:{((IPEndPoint)vault.LocalEndpoint).Port}/v1/sys/health");
        var received = await serving.WaitAsync(TimeSpan.FromSeconds(30));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        // Origin form, as sent to a server; a proxy would have been sent the absolute URI.
        Assert.StartsWith("GET /v1/sys/health HTTP/1.1", received, StringComparison.Ordinal);
        Assert.False(proxyListener.Pending());
    }

    [Theory]
    [InlineData("https://admin:hunter2@vault.example.com:8200/prefix")]
    [InlineData("https://vault.example.com:8200/prefix?token=hunter2")]
    [InlineData("https://vault.example.com:8200/prefix#hunter2")]
    [InlineData("http://admin:hunter2@vault.example.com:8200/prefix")]
    public async Task ARefusedAddress_IsQuotedWithoutItsCredentialsQueryOrFragment(string address)
    {
        var shared = Assert.Throws<ArgumentException>(() => VaultHttp.ApiBase(new Uri(address)));
        var client = await Assert.ThrowsAsync<ArgumentException>(() => TestClient.CreateAsync(o => o.Address = new Uri(address)));

        foreach (var message in new[] { shared.Message, client.Message })
        {
            Assert.DoesNotContain("hunter2", message, StringComparison.Ordinal);
            Assert.DoesNotContain("admin", message, StringComparison.Ordinal);
            // With an '@' anywhere the address isn't quoted at all: what precedes it may be credentials
            // the parser read as a host and port ("https://admin:1234?x@host").
            Assert.Contains(address.Contains('@') ? "(not shown: it holds an '@'" : "://vault.example.com:8200/prefix'", message, StringComparison.Ordinal);
        }
    }

    // "admin:hunter2@host" reads as an absolute address with the scheme "admin".
    [Theory]
    [InlineData("hunter2@vault.example.com/x", UriKind.Relative)]
    [InlineData("admin:hunter2@vault.example.com", UriKind.Absolute)]
    [InlineData("ftp://admin:hunter2@vault.example.com/hunter2", UriKind.Absolute)]
    public async Task AnAddressThatIsNotHttp_IsNotQuoted(string text, UriKind kind)
    {
        var address = new Uri(text, kind);

        var shared = Assert.Throws<ArgumentException>(() => VaultHttp.ApiBase(address));
        var client = await Assert.ThrowsAsync<ArgumentException>(() => TestClient.CreateAsync(o => o.Address = address));

        Assert.DoesNotContain("hunter2", shared.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("hunter2", client.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("secret/data/.. ")]
    [InlineData("secret/data/..\t")]
    [InlineData("secret/data/.. ")]
    [InlineData("secret/data/. ")]
    [InlineData("secret/ .. /sys")]
    [InlineData("secret/data/foo ")]
    [InlineData(" secret/data/foo")]
    [InlineData("secret/data/foo /")]
    public async Task GenericMethods_RefuseWhiteSpaceThatUriWouldTrim_AndSendNothing(string path)
    {
        using var t = await TestClient.CreateAsync();

        Assert.False(VaultClient.IsValidGenericPath(path));
        await Assert.ThrowsAsync<ArgumentException>(() => t.Client.ReadAsync(path));
        await Assert.ThrowsAsync<ArgumentException>(() => t.Client.DeleteAsync(path));

        Assert.Empty(t.Vault.Requests);
    }

    // Breaks no rule the client checks itself; caught by asking System.Uri what it would send. An
    // unpaired surrogate goes out as U+FFFD - another name.
    [Fact]
    public async Task GenericMethods_RefuseAPathUriWouldNotSendAsWritten_AndSendNothing()
    {
        using var t = await TestClient.CreateAsync();
        var unpairedSurrogate = "secret/data/a\uD800b";

        Assert.True(VaultClient.IsValidGenericPath(unpairedSurrogate));
        await Assert.ThrowsAsync<ArgumentException>(() => t.Client.ReadAsync(unpairedSurrogate));
        await Assert.ThrowsAsync<ArgumentException>(() => t.Client.WriteAsync(unpairedSurrogate, new Dictionary<string, object?>()));

        Assert.Empty(t.Vault.Requests);
    }

    [Theory]
    [InlineData("secret/data/my app/db one", "/v1/secret/data/my%20app/db%20one")]
    [InlineData("secret/data/café", "/v1/secret/data/caf%C3%A9")]
    [InlineData("secret/data/a+b=c&d", "/v1/secret/data/a+b=c&d")]
    public async Task GenericMethods_StillSendSpacesAndOtherCharactersInsideAPath(string path, string expected)
    {
        using var t = await TestClient.CreateAsync();

        await t.Client.ReadAsync(path);

        Assert.Equal(expected, t.Vault.Single().Uri.AbsolutePath);
    }

    [Theory]
    [InlineData("victim/rotate")]
    [InlineData("victim/config")]
    [InlineData("/victim")]
    [InlineData("victim\\rotate")]
    [InlineData(".")]
    [InlineData("..")]
    public async Task TypedMethods_RefuseANameThatIsMoreThanOneSegment_AndSendNothing(string name)
    {
        using var t = await TestClient.CreateAsync();

        var e = await Assert.ThrowsAsync<ArgumentException>(() => t.Client.Secrets.TransitBackUpKeyAsync(name));
        await Assert.ThrowsAsync<ArgumentException>(() => t.Client.Secrets.TransitExportKeyAsync("key", name));

        Assert.Equal("name", e.ParamName);
        Assert.Empty(t.Vault.Requests);
    }

    [Fact]
    public async Task TypedMethods_SendAnOrdinaryName_Escaped()
    {
        using var t = await TestClient.CreateAsync();

        await t.Client.Secrets.TransitBackUpKeyAsync("my key.v2");

        Assert.Equal("/v1/transit/backup/my%20key.v2", t.Vault.Single().Uri.AbsolutePath);
    }

    [Theory]
    [InlineData("../x")]
    [InlineData("a/../b")]
    [InlineData("a/.")]
    [InlineData("./a")]
    public async Task TypedMethods_RefuseADotSegmentInsideASecretsPath_AndSendNothing(string path)
    {
        using var t = await TestClient.CreateAsync();

        var e = await Assert.ThrowsAsync<ArgumentException>(() => t.Client.Secrets.KvV2ReadAsync(path));
        await Assert.ThrowsAsync<ArgumentException>(() => t.Client.Secrets.KvV2ReadAsync("x", new VaultRequestOptions { MountPath = path }));

        Assert.Equal("path", e.ParamName);
        Assert.Empty(t.Vault.Requests);
    }

    // "" would read kv-v2/data/ - the mount itself - and an empty segment a path Vault
    // normalizes into another secret's.
    [Theory]
    [InlineData("")]
    [InlineData("a//b")]
    [InlineData("a/")]
    [InlineData("/a")]
    public async Task TypedMethods_RefuseAnEmptySecretPathOrSegment_AndSendNothing(string path)
    {
        using var t = await TestClient.CreateAsync();

        var e = await Assert.ThrowsAsync<ArgumentException>(() => t.Client.Secrets.KvV2ReadAsync(path));
        if (path.Contains("//"))
            await Assert.ThrowsAsync<ArgumentException>(() => t.Client.Secrets.KvV2ReadAsync("x", new VaultRequestOptions { MountPath = path }));

        Assert.Equal("path", e.ParamName);
        Assert.Empty(t.Vault.Requests);
    }

    [Fact]
    public async Task TypedMethods_RefuseAnEmptyName_AndSendNothing()
    {
        using var t = await TestClient.CreateAsync();

        var e = await Assert.ThrowsAsync<ArgumentException>(() => t.Client.Secrets.TransitBackUpKeyAsync(""));
        await Assert.ThrowsAsync<ArgumentException>(() => t.Client.Secrets.TransitExportKeyAsync("key", ""));

        Assert.Equal("name", e.ParamName);
        Assert.Empty(t.Vault.Requests);
    }

    [Theory]
    [InlineData(HttpStatusCode.MultipleChoices, false)]
    [InlineData(HttpStatusCode.SeeOther, false)]
    [InlineData(HttpStatusCode.SeeOther, true)]
    [InlineData(HttpStatusCode.UseProxy, true)]
    [InlineData(HttpStatusCode.PermanentRedirect, false)]
    public async Task ARedirectThatIsNotFollowed_IsNeverASuccess(HttpStatusCode status, bool followRedirects)
    {
        using var t = await TestClient.CreateAsync(o => o.FollowRedirects = followRedirects);
        t.Vault.Then(status, null, ("Location", "https://elsewhere.test:8200/v1/a"));

        var e = await Assert.ThrowsAsync<VaultRedirectException>(() => t.Client.WriteAsync("a", new Dictionary<string, object?> { ["k"] = "v" }));

        Assert.Equal(status, e.StatusCode);
        Assert.Equal(new Uri("https://elsewhere.test:8200/v1/a"), e.RedirectLocation);
        Assert.Single(t.Vault.Requests);
    }

    [Fact]
    public async Task ARedirectStatusThatIsNeverFollowed_NeedsNoLocation()
    {
        using var t = await TestClient.CreateAsync(o => o.FollowRedirects = true);
        t.Vault.Then(HttpStatusCode.SeeOther);

        var e = await Assert.ThrowsAsync<VaultRedirectException>(() => t.Client.ReadRawAsync("a"));

        Assert.Null(e.RedirectLocation);
        Assert.Contains("not followed", e.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A308_IsFollowedLikeA307_WithTheSameMethodAndBody()
    {
        using var t = await TestClient.CreateAsync(o =>
        {
            o.FollowRedirects = true;
            o.RedirectHosts = ["active.test:8200"];
        });
        t.Vault.Then(HttpStatusCode.PermanentRedirect, null, ("Location", "https://active.test:8200/v1/a"))
            .Then(HttpStatusCode.OK, """{"data":{"done":true}}""");

        var response = await t.Client.WriteFromBytesAsync("a", "body"u8.ToArray());

        Assert.True(response!.Data!["done"].GetBoolean());
        var followed = t.Vault.Requests.Last();
        Assert.Equal(HttpMethod.Post, followed.Method);
        Assert.Equal("body", followed.BodyText);
        Assert.Equal("active.test", followed.Uri.Host);
    }

    public static TheoryData<string> BadStates => new()
    {
        "c3RhdGU=",                                                               // base64 of "state": no fields
        "not base64 at all!",
        Convert.ToBase64String(Encoding.UTF8.GetBytes("v2:cid:9:9:")),             // unknown version
        Convert.ToBase64String(Encoding.UTF8.GetBytes("v1:cid:nine:0:")),          // an index that isn't a number
        Convert.ToBase64String(Encoding.UTF8.GetBytes("v1:" + new string('c', 600) + ":9:9:")), // far longer than Vault's
        "café",                                                              // can't be sent in a header
    };

    [Theory]
    [MemberData(nameof(BadStates))]
    public async Task ReadYourWrites_IgnoresAHeaderThatIsNotAReplicationState(string bad)
    {
        var good = Convert.ToBase64String(Encoding.UTF8.GetBytes("v1:cid:1:0:"));
        using var t = await TestClient.CreateAsync(o => o.EnforceReadYourWritesConsistency = true);
        t.Vault.Then(HttpStatusCode.OK, "{}", ("X-Vault-Index", good))
            .Then(HttpStatusCode.OK, "{}", ("X-Vault-Index", bad));

        await t.Client.WriteAsync("a", new Dictionary<string, object?>());
        await t.Client.ReadAsync("b");
        await t.Client.ReadAsync("c");

        // The bad one neither replaced the good state nor went out with it.
        Assert.Equal([good], t.Vault.Requests.Last().Headers["X-Vault-Index"]);
    }

    [Theory]
    [InlineData("auth/token/lookup-self", false)]
    [InlineData("auth/token/lookup", true)]
    [InlineData("team-a/auth/token/lookup-self", false)]
    public async Task ATokenLookup_DoesNotReturnTheTokenAsPlainData(string path, bool write)
    {
        using var t = await TestClient.CreateAsync();
        t.Vault.Respond = _ => FakeVault.Json(HttpStatusCode.OK,
            """{"request_id":"r1","data":{"accessor":"acc-1","id":"hvs.CAESIFakeTokenForTests","policies":["default"],"meta":{"id":"kept"}}}""");

        var response = write
            ? await t.Client.WriteAsync(path, new Dictionary<string, object?> { ["token"] = "x" })
            : await t.Client.ReadAsync(path);

        var data = response!.Data!;
        Assert.Equal(new string('*', FakeVault.Token.Length), data["id"].GetString());
        Assert.Equal("acc-1", data["accessor"].GetString());
        Assert.Equal("default", data["policies"][0].GetString());
        Assert.Equal("kept", data["meta"].GetProperty("id").GetString());
        Assert.Equal("r1", response.RequestId);
    }

    [Fact]
    public async Task TheTypedTokenLookups_DoNotReturnTheTokenEither()
    {
        using var t = await TestClient.CreateAsync();
        t.Vault.Respond = _ => FakeVault.Json(HttpStatusCode.OK, """{"data":{"id":"hvs.CAESIFakeTokenForTests","ttl":60}}""");

        var self = await t.Client.Auth.TokenLookUpSelfAsync();
        var other = await t.Client.Auth.TokenLookUpAsync(new Schema.TokenLookUpRequest());

        Assert.DoesNotContain("hvs.", self!.Data!["id"].GetString(), StringComparison.Ordinal);
        Assert.DoesNotContain("hvs.", other!.Data!["id"].GetString(), StringComparison.Ordinal);
        Assert.Equal(60, self.Data["ttl"].GetInt32());
    }

    [Fact]
    public async Task AnIdAnywhereElse_IsLeftAlone()
    {
        using var t = await TestClient.CreateAsync();
        t.Vault.Respond = _ => FakeVault.Json(HttpStatusCode.OK, """{"data":{"id":"entity-1"}}""");

        var entity = await t.Client.ReadAsync("identity/entity/name/app");
        var accessor = await t.Client.WriteAsync("auth/token/lookup-accessor", new Dictionary<string, object?>());

        Assert.Equal("entity-1", entity!.Data!["id"].GetString());
        Assert.Equal("entity-1", accessor!.Data!["id"].GetString());
    }

    [Theory]
    [InlineData("""{"data":{"id":"abc"}}""", """{"data":{"id":"***"}}""")]
    [InlineData("""{"data":{"id":"a\"b"},"id":"top"}""", """{"data":{"id":"****"},"id":"top"}""")]
    [InlineData("""{"data":{"id":"abc","id":"de"}}""", """{"data":{"id":"***","id":"**"}}""")]
    [InlineData("""{"auth":{"id":"abc"},"data":{"x":{"id":"abc"},"id":7}}""", """{"auth":{"id":"abc"},"data":{"x":{"id":"abc"},"id":7}}""")]
    [InlineData("""{"data":null,"warnings":["w"]}""", """{"data":null,"warnings":["w"]}""")]
    [InlineData("""["data",{"id":"abc"}]""", """["data",{"id":"abc"}]""")]
    [InlineData("""{"data":{"id":"abc"}""", null)] // cut short: whatever it holds is refused by the parser next
    [InlineData("<html>not json</html>", "<html>not json</html>")]
    [InlineData("", "")]
    public void RedactLookedUpToken_OverwritesOnlyDataId(string body, string? expected)
    {
        var bytes = Encoding.UTF8.GetBytes(body);

        VaultClient.RedactLookedUpToken(bytes);

        if (expected is not null)
            Assert.Equal(expected, Encoding.UTF8.GetString(bytes));
        Assert.Equal(body.Length, bytes.Length);
    }

    // Y8: Vault unescapes a path segment, so these reach the lookup endpoints too.
    [Theory]
    [InlineData("https://vault.test:8200/v1/auth/token/lookup-self", true)]
    [InlineData("https://vault.test:8200/v1/auth%2Ftoken/lookup-self", true)]
    [InlineData("https://vault.test:8200/v1/auth%2Ftoken%2Flookup", true)]
    [InlineData("https://vault.test:8200/v1/auth/token/lookup-self/", true)]
    [InlineData("https://vault.test:8200/v1/team-a%2Fauth/token/lookup?x=1", true)]
    [InlineData("https://vault.test:8200/v1/auth/token/lookup-accessor", false)]
    [InlineData("https://vault.test:8200/v1/secret/data/lookup-self", false)]
    public void IsTokenLookup_GoesByTheUnescapedPath(string uri, bool expected)
        => Assert.Equal(expected, VaultClient.IsTokenLookup(new Uri(uri)));

    private const string TokenAsData = """{"data":{"id":"hvs.CAESIFakeTokenForTests","ttl":60}}""";

    [Fact]
    public async Task ALookupReachedThroughAnEscapedMountPath_DoesNotReturnTheToken()
    {
        using var t = await TestClient.CreateAsync();
        t.Vault.Respond = _ => FakeVault.Json(HttpStatusCode.OK, TokenAsData);

        var response = await t.Client.Secrets.KvV1ReadAsync("lookup-self", new VaultRequestOptions { MountPath = "team/auth/token", AllowReservedMountSegments = true });

        Assert.Contains("team%2Fauth%2Ftoken", t.Vault.Single().Uri.AbsoluteUri, StringComparison.Ordinal);
        Assert.Equal(new string('*', FakeVault.Token.Length), response!.Data!["id"].GetString());
    }

    [Theory]
    [InlineData(TokenAsData)]
    [InlineData("""{"data":{"id":"hvs.CAESI\u0046akeTokenForTests"}}""")] // escaped
    public async Task TheClientsTokenAsDataId_AnywhereElse_IsOverwritten(string body)
    {
        using var t = await TestClient.CreateAsync();
        t.Vault.Respond = _ => FakeVault.Json(HttpStatusCode.OK, body);

        var response = await t.Client.ReadAsync("secret/app");

        Assert.DoesNotContain("hvs.", response!.Data!["id"].GetString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task AnUnwrappedLookup_DoesNotReturnTheClientsToken()
    {
        using var t = await TestClient.CreateAsync();
        t.Vault.Respond = _ => FakeVault.Json(HttpStatusCode.OK, TokenAsData);
        var wrapping = t.Client.ProtectToken("hvs.wrapping-token");

        var response = await t.Client.UnwrapAsync<Dictionary<string, JsonElement>>(wrapping);

        Assert.Equal("hvs.wrapping-token", t.Vault.Single().Header("X-Vault-Token"));
        Assert.Equal(new string('*', FakeVault.Token.Length), response!.Data!["id"].GetString());
    }

    [Fact]
    public async Task ARequestTokensOwnValue_IsOverwritten_WhenItIsntTheClients()
    {
        using var t = await TestClient.CreateAsync();
        t.Vault.Respond = _ => FakeVault.Json(HttpStatusCode.OK, """{"data":{"id":"hvs.per-request"}}""");

        var response = await t.Client.ReadAsync("secret/app", new VaultRequestOptions { Token = t.Client.ProtectToken("hvs.per-request") });

        Assert.Equal(new string('*', "hvs.per-request".Length), response!.Data!["id"].GetString());
    }

    [Fact]
    public async Task ALookupReachedByARedirect_DoesNotReturnTheToken()
    {
        using var t = await TestClient.CreateAsync(o => o.FollowRedirects = true);
        t.Vault.Then(HttpStatusCode.TemporaryRedirect, null, ("Location", "/v1/auth/token/lookup-self"))
            .Then(HttpStatusCode.OK, """{"data":{"id":"hvs.some-other-token"}}""");

        var response = await t.Client.ReadAsync("secret/app");

        Assert.Equal(new string('*', "hvs.some-other-token".Length), response!.Data!["id"].GetString());
    }

    [Fact]
    public async Task AnIdThatIsntAToken_IsKept_EvenWithAnEscape()
    {
        using var t = await TestClient.CreateAsync();
        t.Vault.Respond = _ => FakeVault.Json(HttpStatusCode.OK, """{"data":{"id":"entity\u002D1"}}""");

        var response = await t.Client.ReadAsync("identity/entity/name/app");

        Assert.Equal("entity-1", response!.Data!["id"].GetString());
    }

    // Vault has carried the request out by the time its answer is checked for tokens to blank.
    [Fact]
    public async Task ACompletedRequest_IsNotReportedFailed_ByAskingForTheTokenAgain()
    {
        var protector = (await TestRing.CreateAsync()).CreateProtector(VaultClient.TokenPurpose);
        var provider = new OnceProvider(protector.Encrypt(FakeVault.Token));
        var vault = new FakeVault { Respond = _ => FakeVault.Json(HttpStatusCode.OK, TokenAsData) };
        using var client = new VaultClient(protector, new VaultClientOptions { Address = FakeVault.Address, HttpMessageHandler = vault, Token = provider });

        var written = await client.WriteAsync("secret/app", new Dictionary<string, object?> { ["a"] = "b" });

        Assert.Equal(new string('*', FakeVault.Token.Length), written!.Data!["id"].GetString());
        Assert.Equal(1, provider.Calls);

        // Sent with the request's own token: the client's is asked for only to blank it, and failing is no failure.
        var other = await client.WriteAsync("secret/app", new Dictionary<string, object?> { ["a"] = "b" },
            new VaultRequestOptions { Token = client.ProtectToken("hvs.request-token") });
        Assert.NotNull(other);
        Assert.Equal(2, provider.Calls);
    }

    private sealed class OnceProvider(string token) : IVaultTokenProvider
    {
        public int Calls { get; private set; }

        public ValueTask<string> GetTokenAsync(CancellationToken cancellationToken)
            => ++Calls == 1 ? ValueTask.FromResult(token) : throw new InvalidOperationException("The token provider is down.");
    }
}
