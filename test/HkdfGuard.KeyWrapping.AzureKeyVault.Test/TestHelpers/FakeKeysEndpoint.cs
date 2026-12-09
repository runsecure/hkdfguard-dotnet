using System.Net;
using System.Text;
using Azure.Core;
using Azure.Core.Pipeline;
using Azure.Security.KeyVault.Keys.Cryptography;

namespace HkdfGuard.KeyWrapping.AzureKeyVault.Test.TestHelpers;

/// <summary>
/// Key Vault's Get Key over HTTP, behind a real KeyClient: a request without a bearer token gets Key
/// Vault's 401 challenge, and an authorized one is answered with an EC P-256 key version whose
/// attributes are <see cref="Attributes"/>, or with a failure. Nothing reaches the network.
/// </summary>
internal sealed class FakeKeysEndpoint : HttpMessageHandler
{
    public const string Version = "0123456789abcdef0123456789abcdef";

    public static Uri KeyVersionId => new($"{FakeKeyVault.SigningKeyId}/{Version}");

    /// <summary>The key version's attributes object, as JSON.</summary>
    public string Attributes { get; set; } = """{"enabled":true}""";

    /// <summary>When set, every authorized request is answered with this status and an error body.</summary>
    public HttpStatusCode? FailWith { get; set; }

    /// <summary>When set, the next authorized request alone is answered with this status.</summary>
    public HttpStatusCode? FailOnceWith { get; set; }

    /// <summary>Every authorized request, as "METHOD path".</summary>
    public List<string> AuthorizedRequests { get; } = [];

    /// <summary>The User-Agent of every authorized request.</summary>
    public List<string> UserAgents { get; } = [];

    /// <summary>Cryptography client options sending every request here, without retries.</summary>
    public CryptographyClientOptions Options()
    {
        var options = new CryptographyClientOptions { Transport = new HttpClientTransport(new HttpClient(this)) };
        options.Retry.MaxRetries = 0;
        return options;
    }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (request.Headers.Authorization is null)
        {
            var challenge = new HttpResponseMessage(HttpStatusCode.Unauthorized) { Content = new StringContent("") };
            challenge.Headers.Add("WWW-Authenticate",
                "Bearer authorization=\"https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000\", resource=\"https://vault.azure.net\"");
            return Task.FromResult(challenge);
        }

        AuthorizedRequests.Add($"{request.Method} {request.RequestUri!.AbsolutePath}");
        UserAgents.Add(request.Headers.UserAgent.ToString());

        var failure = FailOnceWith ?? FailWith;
        FailOnceWith = null;
        if (failure is { } status)
            return Task.FromResult(Json(status, """{"error":{"code":"Refused","message":"Refused in a test."}}"""));

        // A real P-256 public key, so KeyClient deserializes a key it would accept.
        using var ec = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        var point = ec.ExportParameters(includePrivateParameters: false).Q;
        return Task.FromResult(Json(HttpStatusCode.OK,
            $$"""{"key":{"kid":"{{KeyVersionId}}","kty":"EC","crv":"P-256","key_ops":["sign","verify"],"x":"{{Base64Url(point.X!)}}","y":"{{Base64Url(point.Y!)}}"},"attributes":{{Attributes}}}"""));
    }

    private static string Base64Url(byte[] value) => Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static HttpResponseMessage Json(HttpStatusCode status, string body)
        => new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
}

/// <summary>A credential that always has a token.</summary>
internal sealed class FakeCredential : TokenCredential
{
    public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken)
        => new("fake-token", DateTimeOffset.UtcNow.AddHours(1));

    public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken)
        => ValueTask.FromResult(GetToken(requestContext, cancellationToken));
}
