using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Security.Cryptography.X509Certificates;
using HkdfGuard.Abstractions;
using HkdfGuard.SecureFile;
using Microsoft.Extensions.Logging;

namespace HkdfGuard.Integration.HashiCorpVault;

/// <summary>
/// A HashiCorp Vault client: a port of vault-client-go. Generic <see cref="ReadAsync"/>,
/// <see cref="WriteAsync"/>, <see cref="ListAsync"/> and <see cref="DeleteAsync"/> reach any path,
/// refusing one that System.Uri would send somewhere else (a "." or ".." segment, '?', '#', '%' or
/// '\'), so a name the application didn't choose can't move a request off the path it was put in; the
/// methods generated from Vault's OpenAPI spec reach every known endpoint, typed, grouped as
/// <see cref="Auth"/>, <see cref="Identity"/>, <see cref="Secrets"/> and <see cref="System"/>.
/// <para>
/// Tokens are held only protected - encrypted by the client's token protector, a protector on a key
/// ring (keyRing.CreateProtector(<see cref="TokenPurpose"/>)) - and supplied by an
/// <see cref="IVaultTokenProvider"/>. A token is decrypted only as a request is sent, into stack or
/// pinned memory and from there into the one string its header needs, which is zeroed as soon as the
/// request has gone. A token Vault returns (a login's, a wrapping token) is protected as the response
/// is read, so never becomes a string either; the token a lookup (auth/token/lookup, lookup-self)
/// repeats back as data is overwritten with '*' before the response is parsed. Request and response bodies are held in pinned memory
/// that is zeroed after use; what a generated model holds, though, is ordinary strings.
/// </para>
/// <para>
/// Defaults are stricter than vault-client-go's: Vault's address must be https except on loopback (or
/// a unix socket), and redirects - which would carry the token wherever they point - fail with
/// <see cref="VaultRedirectException"/> unless <see cref="VaultClientOptions.FollowRedirects"/> is set.
/// Failures are retried as vault-client-go retries them (<see cref="VaultRetryOptions"/>). Vault's
/// refusals fail with <see cref="VaultResponseException"/>; a request that outlives
/// <see cref="VaultClientOptions.RequestTimeout"/> fails with TimeoutException.
/// </para>
/// <para>
/// Thread-safe. Settings changed with the Set and Clear methods apply to requests started afterwards.
/// Dispose the client to release its connections.
/// </para>
/// </summary>
public sealed partial class VaultClient : IDisposable
{
    /// <summary>
    /// The purpose to create the token protector with - keyRing.CreateProtector(TokenPurpose) - so a
    /// token protected for the client can't be decrypted as anything else, nor anything else as it.
    /// </summary>
    public const string TokenPurpose = "HkdfGuard.Integration.HashiCorpVault.Token";

    private readonly VaultClientOptions _options;
    private readonly IDataProtector _tokenProtector;
    private readonly ILogger? _logger;
    private readonly HttpClient _http;

    // The client certificate the TLS options made, disposed with the client; a clone's is null.
    private readonly X509Certificate2? _clientCertificate;
    private readonly bool _ownsHttp;
    private readonly string _baseAddress;
    private readonly (string Host, int Port)[] _redirectServers;
    private readonly Func<HttpResponseMessage?, Exception?, bool> _checkRetry;
    private readonly Func<TimeSpan, TimeSpan, int, HttpResponseMessage?, TimeSpan> _backoff;
    private readonly ReplicationStateCache? _replicationStates;
    private readonly Lock _modifiersLock = new();
    private RequestModifiers _modifiers;

    /// <param name="tokenProtector">Protects and decrypts tokens: a protector on the key ring,
    /// keyRing.CreateProtector(<see cref="TokenPurpose"/>). Every token the client is given must be
    /// protected by it.</param>
    /// <param name="options">How to reach Vault; null for the defaults (https://127.0.0.1:8200).
    /// Copied: changing them afterwards changes nothing.</param>
    /// <param name="logger">Optional: retries and followed redirects are logged.</param>
    /// <exception cref="ArgumentNullException">tokenProtector is null</exception>
    /// <exception cref="ArgumentException">The address isn't https (or http on loopback, or unix), or
    /// holds credentials, a query or a fragment; the namespace can't be sent; the HttpMessageHandler
    /// follows redirects, or isn't a SocketsHttpHandler when TLS options or a unix address need one; or
    /// a certificate can't be read</exception>
    /// <exception cref="ArgumentOutOfRangeException">The request timeout or a retry wait is negative, or
    /// MaxResponseBytes isn't positive</exception>
    public VaultClient(IDataProtector tokenProtector, VaultClientOptions? options = null, ILogger<VaultClient>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(tokenProtector);
        options = (options ?? new VaultClientOptions()).Clone();
        _baseAddress = BaseAddress(options);
        _redirectServers = RedirectServers(options, new Uri(_baseAddress));
        if (options.RequestTimeout < TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(options), options.RequestTimeout, "The request timeout must not be negative.");
        if (options.MaxResponseBytes < 1)
            throw new ArgumentOutOfRangeException(nameof(options), options.MaxResponseBytes, "MaxResponseBytes must be positive.");
        if (options.Retry.RetryWaitMin < TimeSpan.Zero || options.Retry.RetryWaitMax < TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(options), "The retry waits must not be negative.");
        if (!string.IsNullOrEmpty(options.Namespace) && !IsValidNamespace(options.Namespace))
            throw new ArgumentException($"The namespace '{options.Namespace}' contains non-printable characters.", nameof(options));
        if (options.HttpMessageHandler is { } supplied && VaultHttp.FollowsRedirects(supplied))
            throw new ArgumentException(
                "The HttpMessageHandler follows redirects, which would send the Vault token wherever they point. Set its AllowAutoRedirect to false: the client follows redirects itself when FollowRedirects is set.",
                nameof(options));

        var handler = options.HttpMessageHandler ?? VaultHttp.CreateHandler();
        try
        {
            _clientCertificate = Configure(handler, options, supplied: options.HttpMessageHandler is not null, logger);
        }
        catch when (options.HttpMessageHandler is null)
        {
            handler.Dispose();
            throw;
        }

        _options = options;
        _tokenProtector = tokenProtector;
        _logger = logger;
        _checkRetry = options.Retry.CheckRetry ?? VaultRetryOptions.DefaultRetryPolicy;
        _backoff = options.Retry.Backoff ?? VaultRetryOptions.LinearJitterBackoff;
        _http = new HttpClient(handler, disposeHandler: options.HttpMessageHandler is null)
        {
            // The client's own timeout covers the token, retries and redirect as well as the request.
            Timeout = Timeout.InfiniteTimeSpan,
        };
        _ownsHttp = true;
        _replicationStates = options.EnforceReadYourWritesConsistency ? new ReplicationStateCache() : null;
        _modifiers = new RequestModifiers
        {
            UserAgent = VaultUserAgent.Value,
            Token = options.Token,
            Namespace = string.IsNullOrEmpty(options.Namespace) ? null : options.Namespace,
        };
    }

    // A clone: the same connections, a copy of the settings and replication states.
    private VaultClient(VaultClient original)
    {
        _options = original._options;
        _tokenProtector = original._tokenProtector;
        _logger = original._logger;
        _http = original._http;
        _ownsHttp = false;
        _baseAddress = original._baseAddress;
        _redirectServers = original._redirectServers;
        _checkRetry = original._checkRetry;
        _backoff = original._backoff;
        _replicationStates = original._replicationStates?.Clone();
        _modifiers = Volatile.Read(ref original._modifiers);
    }

    /// <summary>A copy of the options the client was created with.</summary>
    public VaultClientOptions Options => _options.Clone();

    /// <summary>
    /// A client with this one's options, settings (token, namespace, headers, callbacks...) and
    /// replication states, which then change independently. It shares this client's connections:
    /// disposing it does nothing, and it can't be used once this client is disposed.
    /// </summary>
    public VaultClient Clone() => new(this);

    /// <summary>
    /// Releases the client's connections, its HTTP handler unless the options supplied it, and the
    /// client certificate it presents, if any. A clone's does nothing.
    /// </summary>
    public void Dispose()
    {
        if (!_ownsHttp)
            return;

        _http.Dispose();
        // Its key's temporary key container (Windows) or keychain file (macOS) goes with it: nothing
        // else deletes those, not even process exit.
        _clientCertificate?.Dispose();
    }

    /// <summary>
    /// token, protected by the client's token protector: for <see cref="SetToken(IVaultTokenProvider)"/>
    /// or <see cref="VaultRequestOptions.Token"/>. token is read-only, so it isn't zeroed: clear it once
    /// this returns. It is protected once, under the ring's current key: with a ring that retires keys,
    /// call <see cref="StaticVaultToken.KeepCurrent"/> on the result, or it stops decrypting when that
    /// key retires.
    /// </summary>
    /// <exception cref="ArgumentException">token is empty, or isn't printable ASCII without spaces</exception>
    public StaticVaultToken ProtectToken(ReadOnlySpan<char> token) => StaticVaultToken.Protect(_tokenProtector, token);

    /// <summary>Makes every later request with token, unless the request sets its own; see https://developer.hashicorp.com/vault/docs/concepts/tokens.</summary>
    public void SetToken(IVaultTokenProvider token)
    {
        ArgumentNullException.ThrowIfNull(token);
        Update(m => m with { Token = token });
    }

    /// <summary>Protects token and makes every later request with it; see <see cref="ProtectToken"/>.</summary>
    /// <exception cref="ArgumentException">token is empty, or isn't printable ASCII without spaces</exception>
    public void SetToken(ReadOnlySpan<char> token) => SetToken(ProtectToken(token));

    /// <summary>Makes later requests without a token, unless they set their own.</summary>
    public void ClearToken() => Update(m => m with { Token = null });

    /// <summary>Makes every later request in ns, unless the request sets its own; empty for none. See https://developer.hashicorp.com/vault/docs/enterprise/namespaces.</summary>
    /// <exception cref="ArgumentException">ns contains non-printable characters</exception>
    public void SetNamespace(string ns)
    {
        ArgumentNullException.ThrowIfNull(ns);
        if (ns.Length > 0 && !IsValidNamespace(ns))
            throw new ArgumentException($"The namespace '{ns}' contains non-printable characters.", nameof(ns));
        Update(m => m with { Namespace = ns.Length > 0 ? ns : null });
    }

    /// <summary>Makes later requests in no namespace, unless they set their own.</summary>
    public void ClearNamespace() => Update(m => m with { Namespace = null });

    /// <summary>Sends credentials (X-Vault-MFA) with every later request; see https://developer.hashicorp.com/vault/docs/auth/login-mfa.</summary>
    /// <exception cref="ArgumentException">A credential is empty or not printable ASCII</exception>
    public void SetMfaCredentials(params string[] credentials)
    {
        ArgumentNullException.ThrowIfNull(credentials);
        string[] copy = [.. credentials];
        RequestModifiers.ValidateMfaCredentials(copy);
        Update(m => m with { MfaCredentials = copy });
    }

    /// <summary>Stops sending MFA credentials.</summary>
    public void ClearMfaCredentials() => Update(m => m with { MfaCredentials = [] });

    /// <summary>
    /// Asks Vault to wrap every later response for ttl (X-Vault-Wrap-TTL); zero to stop. See
    /// https://developer.hashicorp.com/vault/docs/concepts/response-wrapping.
    /// </summary>
    public void SetResponseWrapping(TimeSpan ttl)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(ttl, TimeSpan.Zero);
        Update(m => m with { ResponseWrappingTtl = ttl });
    }

    /// <summary>Stops asking Vault to wrap responses.</summary>
    public void ClearResponseWrapping() => Update(m => m with { ResponseWrappingTtl = TimeSpan.Zero });

    /// <summary>Adds headers to every later request, replacing those set before; names starting X-Vault- are refused.</summary>
    /// <exception cref="ArgumentException">A header has no name or an invalid one, is named X-Vault-*, or
    /// has a value holding a CR, LF or other character that isn't printable ASCII, space or tab</exception>
    public void SetCustomHeaders(IReadOnlyDictionary<string, IReadOnlyList<string>> headers)
    {
        ArgumentNullException.ThrowIfNull(headers);
        RequestModifiers.ValidateCustomHeaders(headers);
        var copy = headers.ToDictionary(h => h.Key, IReadOnlyList<string> (h) => [.. h.Value], StringComparer.OrdinalIgnoreCase);
        Update(m => m with { CustomHeaders = copy });
    }

    /// <summary>Stops adding custom headers.</summary>
    public void ClearCustomHeaders() => Update(m => m with { CustomHeaders = new Dictionary<string, IReadOnlyList<string>>() });

    /// <summary>Calls callbacks with each attempt's request before it's sent (without its token), replacing those set before.</summary>
    public void SetRequestCallbacks(params Action<HttpRequestMessage>[] callbacks)
    {
        ArgumentNullException.ThrowIfNull(callbacks);
        Action<HttpRequestMessage>[] copy = [.. callbacks];
        Update(m => m with { RequestCallbacks = copy });
    }

    /// <summary>Stops calling request callbacks.</summary>
    public void ClearRequestCallbacks() => Update(m => m with { RequestCallbacks = [] });

    /// <summary>Calls callbacks with each request and its response once Vault has answered, replacing those set before.</summary>
    public void SetResponseCallbacks(params Action<HttpRequestMessage, HttpResponseMessage>[] callbacks)
    {
        ArgumentNullException.ThrowIfNull(callbacks);
        Action<HttpRequestMessage, HttpResponseMessage>[] copy = [.. callbacks];
        Update(m => m with { ResponseCallbacks = copy });
    }

    /// <summary>Stops calling response callbacks.</summary>
    public void ClearResponseCallbacks() => Update(m => m with { ResponseCallbacks = [] });

    /// <summary>
    /// Sends a forwarding header with every later request (Vault Enterprise): X-Vault-Forward for
    /// Always, X-Vault-Inconsistent for Inconsistent, none for None. See
    /// https://developer.hashicorp.com/vault/docs/enterprise/consistency#vault-1-7-mitigations.
    /// </summary>
    public void SetReplicationForwardingMode(ReplicationForwardingMode mode)
    {
        if (!Enum.IsDefined(mode))
            throw new ArgumentOutOfRangeException(nameof(mode), mode, "Not a forwarding mode.");
        Update(m => m with { ReplicationForwardingMode = mode });
    }

    /// <summary>Stops sending a forwarding header.</summary>
    public void ClearReplicationForwardingMode() => Update(m => m with { ReplicationForwardingMode = ReplicationForwardingMode.None });

    /// <summary>
    /// Whether exception - or the first <see cref="VaultResponseException"/> or
    /// <see cref="VaultRedirectException"/> among its inner exceptions - is Vault answering with status.
    /// </summary>
    public static bool IsErrorStatus(Exception? exception, HttpStatusCode status)
    {
        for (var e = exception; e is not null; e = e.InnerException)
        {
            if (e is VaultResponseException or VaultRedirectException)
                return ((HttpRequestException)e).StatusCode == status;
        }

        return false;
    }

    /// <summary>Whether value can go in a header: printable ASCII, spaces allowed.</summary>
    internal static bool IsValidNamespace(ReadOnlySpan<char> value)
        => !value.ContainsAnyExceptInRange(' ', '~');

    // For the generated methods: options' mount path, or the endpoint's default.
    internal static string MountPathOr(VaultRequestOptions? options, string defaultMountPath)
        => options?.MountPath?.Trim('/') is { Length: > 0 } mountPath ? mountPath : defaultMountPath;

    // MountPathOr, for a secrets engine: a mount path that would reach Vault's own APIs is refused.
    internal static string SecretsMountPathOr(VaultRequestOptions? options, string defaultMountPath)
    {
        var mountPath = MountPathOr(options, defaultMountPath);
        VaultHttp.CheckSecretsMountPath(mountPath, options?.AllowReservedMountSegments ?? false, nameof(options));
        return mountPath;
    }

    // EscapePathSegment, for a secret's path that goes straight after its engine's mount path.
    internal static string EscapePathAfterMount(string value, VaultRequestOptions? options, [CallerArgumentExpression(nameof(value))] string? paramName = null)
        => VaultHttp.IsAllowedSecretPathAfterMount(value, options?.AllowReservedMountSegments ?? false)
            ? EscapePathSegment(value, paramName)
            : throw new ArgumentException(
                "The path has a segment that is Vault's own API (sys, auth or identity), which it calls if the mount path before it is a namespace; set AllowReservedMountSegments if the mount path really is a secrets engine.",
                paramName);

    // For the generated methods: a mount path or a secret's path, which may be several segments -
    // sent as one, its '/' escaped, which Vault decodes (as vault-client-go's url.PathEscape). A "."
    // or ".." segment anywhere in it is refused. Alone, escaping leaves it as it is and System.Uri
    // would resolve it, so KvV2ReadAsync("..") would read the mount's parent; after a '/' it reaches
    // Vault as "../x" once decoded, and what happens next would be up to Vault and any proxy before it.
    internal static string EscapePathSegment(string value, [CallerArgumentExpression(nameof(value))] string? paramName = null)
    {
        foreach (var range in value.AsSpan().Split('/'))
        {
            if (value.AsSpan(range) is "." or "..")
                throw new ArgumentException($"A path parameter can't hold a '.' or '..' segment: it would be resolved as a relative path.", paramName);
            // "" would send kv-v2/data/ - the mount's list or root - and "a//b" a path Vault
            // normalizes, neither the secret named.
            if (range.Start.Equals(range.End))
                throw new ArgumentException("A path parameter can't be empty, or hold an empty segment ('//', or a leading or trailing '/').", paramName);
        }

        return Uri.EscapeDataString(value);
    }

    // For the generated methods: a parameter that names one thing - a key, a role, a user - so is one
    // segment. A '/' is refused: Vault decodes an escaped one, so the name "victim/rotate" given to a
    // method that reads a transit key would reach keys/victim/rotate, another endpoint, with the client's token.
    // '\' is refused with it, since some proxies in front of Vault read it as '/'.
    internal static string EscapeNameSegment(string value, [CallerArgumentExpression(nameof(value))] string? paramName = null)
    {
        if (value.AsSpan().ContainsAny('/', '\\'))
            throw new ArgumentException(
                "This parameter names one path segment, so can't hold '/' or '\\': Vault would read what follows as more of the path, and the request would reach another endpoint. " +
                "Validate names that come from outside the application; for a path Vault itself allows a '/' in, use the generic Read, Write, List and Delete methods.",
                paramName);
        if (value is "." or "..")
            throw new ArgumentException($"'{value}' can't be a path parameter: it would be resolved as a relative path segment.", paramName);
        // "" would send transit/keys//rotate or keys/ - another endpoint than the one named.
        if (value.Length == 0)
            throw new ArgumentException("A path parameter can't be empty: the request would reach another endpoint.", paramName);
        return Uri.EscapeDataString(value);
    }

    // For the generated methods: options' query parameters, to add the endpoint's own to.
    internal static List<KeyValuePair<string, string>> QueryParameters(VaultRequestOptions? options)
        => options?.QueryParameters is { } parameters ? [.. parameters] : [];

    internal static string FormatQueryValue(string value) => value;

    internal static string FormatQueryValue(bool value) => value ? "true" : "false";

    internal static string FormatQueryValue(int value) => value.ToString(CultureInfo.InvariantCulture);

    internal static string FormatQueryValue(long value) => value.ToString(CultureInfo.InvariantCulture);

    private void Update(Func<RequestModifiers, RequestModifiers> change)
    {
        lock (_modifiersLock)
            _modifiers = change(_modifiers);
    }

    // The servers a followed redirect may lead to: the address's own, then each of RedirectHosts,
    // as (host, port). An entry must be a bare host or host:port - nothing that could be read as
    // more, since it decides where the token goes.
    private static (string Host, int Port)[] RedirectServers(VaultClientOptions options, Uri baseAddress)
    {
        var hosts = options.RedirectHosts ?? [];
        var servers = new (string Host, int Port)[hosts.Count + 1];
        servers[0] = (baseAddress.IdnHost, baseAddress.Port);
        for (var i = 0; i < hosts.Count; i++)
        {
            var entry = hosts[i];
            // "host:" parses, as the scheme's default port; refused, since it reads as the address's port.
            if (string.IsNullOrWhiteSpace(entry) || entry.AsSpan().ContainsAny("/\\@?#") || entry.Any(char.IsWhiteSpace) || entry.EndsWith(':')
                || !Uri.TryCreate(baseAddress.Scheme + "://" + entry, UriKind.Absolute, out var parsed) || parsed.AbsolutePath != "/")
                throw new ArgumentException($"RedirectHosts[{i}] must be a host or host:port, e.g. vault-2.example.com:8200.", nameof(options));
            // It parsed, so a ':' outside an IPv6 literal's brackets is the port's.
            var hasPort = entry.LastIndexOf(':') > entry.LastIndexOf(']');
            servers[i + 1] = (parsed.IdnHost, hasPort ? parsed.Port : baseAddress.Port);
        }
        return servers;
    }

    private bool IsRedirectServer(Uri location)
    {
        foreach (var (host, port) in _redirectServers)
        {
            if (location.Port == port && string.Equals(location.IdnHost, host, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    // scheme://host[:port][/prefix] with no trailing '/', to put /v1/... after; http://localhost for a
    // unix socket. Refuses an address that would send tokens in the clear (http anywhere but loopback,
    // unless allowed) or that carries credentials, a query or a fragment.
    private static string BaseAddress(VaultClientOptions options)
    {
        var address = options.Address ?? throw new ArgumentException("Vault's address is required.", nameof(options));
        if (options.RequireHttps && options.AllowUnencryptedHttp)
            throw new ArgumentException("RequireHttps and AllowUnencryptedHttp can't both be set.", nameof(options));
        if (!address.IsAbsoluteUri)
            throw new ArgumentException($"Vault's address {VaultHttp.Redacted(address)} isn't absolute, e.g. https://vault.example.com:8200.", nameof(options));

        if (address.Scheme == "unix")
        {
            if (UnixSocketPath(address).Trim('/').Length == 0)
                throw new ArgumentException($"Vault's address {VaultHttp.Redacted(address)} names no socket, e.g. unix:///var/run/vault.sock.", nameof(options));
            return "http://localhost";
        }

        if (options.RequireHttps && address.Scheme != Uri.UriSchemeHttps)
            throw new ArgumentException($"Vault's address {VaultHttp.Redacted(address)} must be https: RequireHttps is set.", nameof(options));
        if (address.Scheme != Uri.UriSchemeHttps
            && !(address.Scheme == Uri.UriSchemeHttp && (options.AllowUnencryptedHttp || VaultHttp.IsLoopback(address))))
            throw new ArgumentException(
                $"Vault's address {VaultHttp.Redacted(address)} must be https; http is allowed only on a loopback address (a local Vault Agent or dev server), or with AllowUnencryptedHttp, since every request carries a token.",
                nameof(options));
        if (address.UserInfo.Length > 0 || address.Query.Length > 0 || address.Fragment.Length > 0)
            throw new ArgumentException($"Vault's address {VaultHttp.Redacted(address)} must not hold credentials, a query or a fragment.", nameof(options));

        return address.GetLeftPart(UriPartial.Path).TrimEnd('/');
    }

    private static string UnixSocketPath(Uri address) => Uri.UnescapeDataString(address.AbsolutePath);

    // A unix address and TLS options configure the SocketsHttpHandler at the bottom of handler's chain
    // - a supplied one only where it has nothing set already (see VaultTlsOptions.ApplyTo).
    // Returns the client certificate the TLS options made, for the client to dispose.
    private static X509Certificate2? Configure(HttpMessageHandler handler, VaultClientOptions options, bool supplied, ILogger? logger)
    {
        var unix = options.Address.Scheme == "unix";
        if (!unix && options.Tls.IsEmpty)
            return null;

        var sockets = VaultHttp.SocketsHandler(handler, unix ? "a unix socket address" : "TLS options");
        VaultTlsOptions.RequireUnstarted(sockets);
        if (unix && supplied && VaultHttp.HasOwnConnectCallback(sockets))
            throw VaultTlsOptions.Occupied("a connect callback");

        if (unix)
        {
            var socketPath = UnixSocketPath(options.Address);
            _ = new UnixDomainSocketEndPoint(socketPath); // refuses a path too long for a socket's now, not at the first request
            var trust = options.SocketTrust ?? KeyFileTrust.AdministratorsOnly;
            sockets.ConnectCallback = async (_, cancellationToken) =>
            {
                var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                try
                {
                    // Whoever listens there is sent the token. Checked by path and then connected to by
                    // path: with every folder above it only trusted principals can change, nobody
                    // else can put another socket there in between.
                    var endPoint = new UnixDomainSocketEndPoint(TrustedFile.VerifySocket(socketPath, trust));
                    await socket.ConnectAsync(endPoint, cancellationToken).ConfigureAwait(false);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            };
        }

        return options.Tls.IsEmpty ? null : options.Tls.ApplyTo(sockets, supplied, logger);
    }
}
