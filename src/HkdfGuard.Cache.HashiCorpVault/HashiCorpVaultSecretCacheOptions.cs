using HkdfGuard.Integration.HashiCorpVault;

namespace HkdfGuard.Cache.HashiCorpVault;

/// <summary>The version of a KV secrets engine, which decides its read path and response shape.</summary>
public enum VaultKvVersion
{
    /// <summary>KV version 1: one unversioned value per path, read at {mount}/{path}.</summary>
    V1 = 1,

    /// <summary>KV version 2: versioned secrets, read at {mount}/data/{path}; the latest version is read.</summary>
    V2 = 2,
}

/// <summary>Which KV secrets engine a <see cref="HashiCorpVaultSecretCache"/> reads, and how it connects.</summary>
public sealed class HashiCorpVaultSecretCacheOptions
{
    /// <summary>Where the KV secrets engine is mounted, e.g. "secret" (the default) or "kv/team-a".</summary>
    public string MountPath { get; init; } = "secret";

    /// <summary>
    /// Allows sys, auth and identity as a segment of <see cref="MountPath"/> after its first and, with
    /// KV version 1, anywhere in a secret's path. Those are Vault's own APIs under a namespace given as
    /// a path prefix, so they are refused unless a secrets engine really is mounted there (see
    /// <see cref="VaultHttp.CheckSecretsMountPath"/>). A mount path whose first segment is one of them is
    /// refused regardless. Default false.
    /// </summary>
    public bool AllowReservedMountSegments { get; init; }

    /// <summary>
    /// Refuses an http address even on loopback: another local user can listen there while the
    /// Vault Agent is down, and would be sent the token. Default false.
    /// </summary>
    public bool RequireHttps { get; init; }

    /// <summary>The engine's version. Default <see cref="VaultKvVersion.V2"/>.</summary>
    public VaultKvVersion KvVersion { get; init; } = VaultKvVersion.V2;

    /// <summary>
    /// The key read from a secret looked up without one: "myapp/db" reads this key of the secret at
    /// myapp/db, while "myapp/db#password" reads its password key. Default "value".
    /// </summary>
    public string DefaultKey { get; init; } = "value";

    /// <summary>The Vault Enterprise namespace every read is made in, e.g. "team-a/prod"; null for
    /// the root namespace. Sent as X-Vault-Namespace, as VAULT_NAMESPACE is.</summary>
    public string? Namespace { get; init; }

    /// <summary>The fewest retries <see cref="RetryCount"/> allows.</summary>
    public const int MinRetryCount = VaultHttp.MinRetryCount;

    /// <summary>The most retries <see cref="RetryCount"/> allows.</summary>
    public const int MaxRetryCount = VaultHttp.MaxRetryCount;

    /// <summary>The longest wait between retries, before the random 0-100 ms each adds.</summary>
    public static readonly TimeSpan MaxRetryDelay = VaultHttp.MaxRetryDelay;

    /// <summary>
    /// How long one attempt may take: getting the token, or one request and Vault's whole response.
    /// Default 30 seconds. A fetch that keeps failing transiently makes up to
    /// <see cref="RetryCount"/> + 1 attempts, with the waits between them.
    /// </summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// How many times a request that failed transiently is retried: one that got no answer
    /// (connection refused or reset, DNS), lost its connection mid-response, timed out, or was
    /// answered 429 or a 5xx other than 501 (Vault answers 503 while sealed or electing a leader).
    /// Anything else - 403, a 404 naming an error, a token provider's failure, the caller's
    /// cancellation - isn't retried. <see cref="MinRetryCount"/>-<see cref="MaxRetryCount"/>; default 3.
    /// </summary>
    public int RetryCount { get; init; } = MinRetryCount;

    /// <summary>
    /// The wait before the first retry, doubling before each retry after it, up to
    /// <see cref="MaxRetryDelay"/>. Every wait also adds a random 0-100 ms, so many clients
    /// reconnecting at once - after a network outage, say - don't all retry together. Zero to
    /// <see cref="MaxRetryDelay"/>; default 200 ms.
    /// </summary>
    public TimeSpan RetryDelay { get; init; } = TimeSpan.FromMilliseconds(200);

    /// <summary>
    /// Sends every request, e.g. a SocketsHttpHandler trusting a private CA, or a proxy. It must not
    /// log response content. Not disposed by the cache. Null for the cache's own handler, which
    /// follows no redirects and trusts the operating system's certificate store.
    /// <para>
    /// A handler that follows redirects is refused unless <see cref="AllowRedirects"/> is set: when
    /// .NET follows a redirect it drops only the Authorization header, so X-Vault-Token would go
    /// wherever the redirect points. Set AllowAutoRedirect to false on a SocketsHttpHandler or
    /// HttpClientHandler - both default to true. The handler at the bottom of a chain of
    /// DelegatingHandlers is the one checked. One of another type is asked through a public bool
    /// AllowAutoRedirect or AutomaticRedirection property (WinHttpHandler's, say); one with neither
    /// can't be told, so is refused too unless AllowRedirects is set.
    /// </para>
    /// </summary>
    public HttpMessageHandler? HttpMessageHandler { get; init; }

    /// <summary>
    /// Accepts an <see cref="HttpMessageHandler"/> that follows redirects, sending the Vault token
    /// along to every redirect target. Set it only when every address a redirect could lead to may
    /// see the token. Default false.
    /// </summary>
    public bool AllowRedirects { get; init; }

    /// <summary>
    /// Which CA certificates Vault's certificate must chain to, and which client certificate is
    /// presented to a Vault requiring mutual TLS: PEM, or password-protected PKCS#12 key stores whose
    /// passwords are protected by a protector on the key ring (see <see cref="VaultTlsOptions"/>). Read
    /// when the cache is created, and applied to its own handler, or to a supplied
    /// <see cref="HttpMessageHandler"/> whose innermost handler is a SocketsHttpHandler. Null (the
    /// default) for the operating system's trust store and no client certificate.
    /// </summary>
    public VaultTlsOptions? Tls { get; init; }
}
