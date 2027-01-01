using System.Buffers;
using System.Globalization;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text.Json;
using HkdfGuard.Abstractions;

namespace HkdfGuard.Integration.HashiCorpVault;

/// <summary>
/// The rules every HkdfGuard request to Vault follows, for code that makes its own requests rather
/// than going through <see cref="VaultClient"/> - HashiCorpVaultSecretCache and
/// HashiCorpVaultSecretPipelineWriter, which read secrets into pinned memory themselves:
/// where requests may go, which tokens and paths can be sent, how a token is put on a request and
/// wiped once it has gone, which failures are worth retrying and how long to wait, and what Vault's
/// error responses say.
/// </summary>
public static class VaultHttp
{
    /// <summary>The longest token a fixed-size token buffer holds, in characters: what an <see cref="IVaultTokenSource"/> may supply.</summary>
    public const int MaxTokenLength = 2048;

    /// <summary>The longest wait <see cref="RetryDelay"/> returns, jitter aside.</summary>
    public static readonly TimeSpan MaxRetryDelay = TimeSpan.FromSeconds(10);

    /// <summary>The fewest retries the secret cache and the pipeline writer allow.</summary>
    public const int MinRetryCount = 3;

    /// <summary>The most retries the secret cache and the pipeline writer allow.</summary>
    public const int MaxRetryCount = 10;

    private const string TokenHeader = "X-Vault-Token";

    private static readonly SearchValues<char> SegmentCharacters =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.");

    /// <summary>Whether token can go in a header: non-empty printable ASCII, with no spaces.</summary>
    public static bool IsValidToken(ReadOnlySpan<char> token)
        => !token.IsEmpty && !token.ContainsAnyExceptInRange('!', '~');

    /// <summary>Whether path is '/'-separated segments, each one <see cref="IsValidPathSegment"/>: a path that stays where it's put.</summary>
    public static bool IsValidPath(ReadOnlySpan<char> path)
    {
        foreach (var range in path.Split('/'))
        {
            if (!IsValidPathSegment(path[range]))
                return false;
        }

        return true;
    }

    /// <summary>Whether segment is ASCII letters, digits, '-', '_' and '.', and not empty, "." or "..".</summary>
    public static bool IsValidPathSegment(ReadOnlySpan<char> segment)
        => !segment.IsEmpty && segment is not "." and not ".." && !segment.ContainsAnyExcept(SegmentCharacters);

    /// <summary>
    /// /v1/ under Vault's address - the base every API path goes after - refusing an address that
    /// would send tokens in the clear or that carries credentials, a query or a fragment. A path in
    /// the address is kept as a prefix (Vault behind a reverse proxy).
    /// </summary>
    /// <param name="address">Vault's address, e.g. https://vault.example.com:8200 - the same value
    /// as VAULT_ADDR. Must be https, except on a loopback address (a local Vault Agent or dev server).</param>
    /// <param name="requireHttps">Refuses http on a loopback address too: another local user can
    /// listen there while the agent is down, and would be sent the token.</param>
    /// <exception cref="ArgumentNullException">address is null</exception>
    /// <exception cref="ArgumentException">address isn't absolute, isn't https (or http on loopback,
    /// without requireHttps), or holds credentials, a query or a fragment</exception>
    public static Uri ApiBase(Uri address, bool requireHttps = false)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (!address.IsAbsoluteUri)
            throw new ArgumentException($"Vault's address {Redacted(address)} isn't absolute, e.g. https://vault.example.com:8200.", nameof(address));
        if (requireHttps && address.Scheme != Uri.UriSchemeHttps)
            throw new ArgumentException($"Vault's address {Redacted(address)} must be https: RequireHttps is set.", nameof(address));
        if (address.Scheme != Uri.UriSchemeHttps && !(address.Scheme == Uri.UriSchemeHttp && IsLoopback(address)))
            throw new ArgumentException(
                $"Vault's address {Redacted(address)} must be https; http is allowed only on a loopback address (a local Vault Agent or dev server), since every request carries a token.",
                nameof(address));
        if (address.UserInfo.Length > 0 || address.Query.Length > 0 || address.Fragment.Length > 0)
            throw new ArgumentException($"Vault's address {Redacted(address)} must not hold credentials, a query or a fragment.", nameof(address));

        return new Uri(address.GetLeftPart(UriPartial.Path).TrimEnd('/') + "/v1/");
    }

    // address as an exception message may quote it: scheme, host, port and path only. Credentials, a
    // query and a fragment can each hold a secret, and exception messages get logged; an address that
    // isn't absolute can't be taken apart, so isn't quoted at all - and nor is one with any other
    // scheme, whose path can be anything: "admin:password@host" reads as the scheme "admin".
    internal static string Redacted(Uri address)
    {
        // (See WithoutQuery for the URIs exceptions keep.)
        if (!address.IsAbsoluteUri)
            return "(not shown: it can't be read as scheme://host)";
        if (address.Scheme != Uri.UriSchemeHttps && address.Scheme != Uri.UriSchemeHttp && address.Scheme != "unix")
            return $"(not shown beyond its scheme, '{address.Scheme}')";
        // "https://admin:1234?x@host" parses as host "admin", port 1234 and a query: the user name and
        // the start of the password would be quoted as the server. Anything with an '@' may be that.
        if (address.OriginalString.Contains('@'))
            return "(not shown: it holds an '@', so part of it may be credentials)";
        return $"'{address.GetComponents(UriComponents.SchemeAndServer | UriComponents.Path, UriFormat.UriEscaped)}'";
    }

    /// <summary>The most of Vault's errors an exception message quotes; the rest stay on the exception's list.</summary>
    public const int MaxQuotedErrors = 8;

    /// <summary>The most characters of each error an exception message quotes.</summary>
    public const int MaxQuotedErrorLength = 512;

    /// <summary>
    /// Vault's errors as an exception message quotes them, joined by separator: at most
    /// <see cref="MaxQuotedErrors"/>, each cut to <see cref="MaxQuotedErrorLength"/> characters and
    /// made safe to log (<see cref="QuoteServerText"/>).
    /// </summary>
    public static string QuoteErrors(IReadOnlyCollection<string> errors, string separator)
    {
        ArgumentNullException.ThrowIfNull(errors);
        var quoted = errors.Take(MaxQuotedErrors).Select(e => QuoteServerText(e, MaxQuotedErrorLength));
        var joined = string.Join(separator, quoted);
        return errors.Count > MaxQuotedErrors ? $"{joined}{separator}(and {errors.Count - MaxQuotedErrors} more)" : joined;
    }

    /// <summary>
    /// Text a server sent, as a message may quote it: cut to maxLength characters, and every
    /// character that could forge or disguise a log entry replaced with U+FFFD - control characters
    /// (line breaks, escape sequences, NEL), the line and paragraph separators, and format
    /// characters (bidi overrides such as U+202E, zero-width characters).
    /// </summary>
    internal static string QuoteServerText(string text, int maxLength)
    {
        ArgumentNullException.ThrowIfNull(text);
        var cut = text.Length > maxLength ? text[..maxLength] + "..." : text;
        return string.Create(cut.Length, cut, static (span, source) =>
        {
            for (var i = 0; i < source.Length; i++)
                span[i] = IsUnsafeToLog(source[i]) ? '\uFFFD' : source[i];
        });
    }

    private static bool IsUnsafeToLog(char c)
        => char.IsControl(c) || char.GetUnicodeCategory(c) is UnicodeCategory.LineSeparator
            or UnicodeCategory.ParagraphSeparator or UnicodeCategory.Format;

    /// <summary>uri without its user info, query or fragment, any of which can hold a secret: for the URIs exceptions keep.</summary>
    internal static Uri WithoutQuery(Uri uri)
        => uri.IsAbsoluteUri && (uri.UserInfo.Length > 0 || uri.Query.Length > 0 || uri.Fragment.Length > 0)
            ? new Uri(uri.GetComponents(UriComponents.SchemeAndServer | UriComponents.Path, UriFormat.UriEscaped))
            : uri;

    /// <summary>
    /// Whether address is on this machine, so plain http may carry a token to it: a loopback IP
    /// address (127.0.0.0/8, ::1), or a name Uri counts as loopback ("localhost"; Uri reads
    /// "loopback" as it) that resolves only to loopback addresses. Uri.IsLoopback goes by the name
    /// alone, and a resolver - a hosts file entry, or DNS where the name isn't in it - could send it
    /// anywhere. Only those names, so that LoopbackDirectProxy, which goes by Uri.IsLoopback, keeps
    /// every such request off a proxy.
    /// </summary>
    /// <param name="address">The address to check.</param>
    /// <param name="resolve">Resolves a host name; Dns.GetHostAddresses, but for tests.</param>
    internal static bool IsLoopback(Uri address, Func<string, IPAddress[]>? resolve = null)
    {
        if (!address.IsAbsoluteUri || !address.IsLoopback)
            return false;
        var host = address.IdnHost.Trim('[', ']');
        if (IPAddress.TryParse(host, out var literal))
            return IPAddress.IsLoopback(literal);

        try
        {
            var resolved = (resolve ?? Dns.GetHostAddresses)(host);
            return resolved.Length > 0 && resolved.All(IPAddress.IsLoopback);
        }
        catch (System.Net.Sockets.SocketException)
        {
            return false;
        }
    }

    /// <summary>
    /// The handler to send requests to Vault through when the caller supplies none: TLS 1.2 or
    /// later, no automatic redirects, no cookies, connections recycled every 5 minutes, no proxy
    /// for a loopback address, and no request tracing. A plain http request to "localhost" is sent
    /// only to a loopback address, whatever the name resolves to as the connection is made.
    /// </summary>
    public static SocketsHttpHandler CreateHandler() => new()
    {
        // A loopback address is the one place plain http is allowed, and HTTP_PROXY or a system proxy
        // would be handed that request whole - token, secrets and all. HttpClient.DefaultProxy is
        // asked on each request, so one set later still applies to every other address.
        Proxy = new LoopbackDirectProxy(static () => HttpClient.DefaultProxy),
        // A redirect would carry X-Vault-Token to wherever it points: HttpClient drops only the
        // Authorization header when following one. Vault's standbys forward requests to the active
        // node themselves, so a redirect is answered as an error unless the caller decides otherwise.
        AllowAutoRedirect = false,
        UseCookies = false,
        // Picks up a changed DNS record (a failover) without restarting.
        PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        ConnectTimeout = TimeSpan.FromSeconds(30),
        SslOptions = { EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13 },
        // Without a propagator the handler reports no activity or DiagnosticSource event for its
        // requests: either would hand the application's tracing the request itself, with the token
        // still in its header, and a path that names the secret.
        ActivityHeadersPropagator = null,
        ConnectCallback = ConnectAsync,
    };

    /// <summary>
    /// Whether handler has a connect callback that isn't <see cref="CreateHandler"/>'s, which a unix
    /// socket's can replace: it only keeps plain http on this machine, where a socket always is.
    /// </summary>
    internal static bool HasOwnConnectCallback(SocketsHttpHandler handler)
        => handler.ConnectCallback is { } callback && callback != ConnectAsync;

    // SocketsHttpHandler's own connect, except that a plain http request to a loopback name is
    // connected only to loopback addresses. IsLoopback resolved the name when the address was
    // checked, and what it resolves to can have changed since.
    private static async ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext context, CancellationToken cancellationToken)
    {
        var uri = context.InitialRequestMessage.RequestUri!;
        var socket = new System.Net.Sockets.Socket(System.Net.Sockets.SocketType.Stream, System.Net.Sockets.ProtocolType.Tcp) { NoDelay = true };
        try
        {
            if (uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback)
            {
                var addresses = await LoopbackAddressesAsync(context.DnsEndPoint.Host, Dns.GetHostAddressesAsync, cancellationToken).ConfigureAwait(false);
                await socket.ConnectAsync(addresses, context.DnsEndPoint.Port, cancellationToken).ConfigureAwait(false);
            }
            else
            {
                await socket.ConnectAsync(context.DnsEndPoint, cancellationToken).ConfigureAwait(false);
            }

            return new System.Net.Sockets.NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    /// <summary>What host resolves to now, refused unless every address is a loopback one.</summary>
    /// <param name="host">The host a plain http request is about to connect to.</param>
    /// <param name="resolve">Resolves a host name; Dns.GetHostAddressesAsync, but for tests.</param>
    /// <param name="cancellationToken">Cancels the lookup.</param>
    /// <exception cref="IOException">host has an address that isn't loopback, or none</exception>
    internal static async Task<IPAddress[]> LoopbackAddressesAsync(string host, Func<string, CancellationToken, Task<IPAddress[]>> resolve,
        CancellationToken cancellationToken)
    {
        host = host.Trim('[', ']');
        var addresses = IPAddress.TryParse(host, out var literal) ? [literal] : await resolve(host, cancellationToken).ConfigureAwait(false);
        return addresses.Length > 0 && addresses.All(IPAddress.IsLoopback)
            ? addresses
            : throw new IOException($"'{host}' doesn't resolve to this machine's loopback addresses alone, so the Vault token isn't sent there over plain http.");
    }

    /// <summary>
    /// The HttpClient to send requests to Vault through: over supplied, which it doesn't dispose, or
    /// over a handler of <see cref="CreateHandler"/>'s, which it does. TLS options that set anything
    /// configure the SocketsHttpHandler at the bottom of the handler's DelegatingHandler chain. Its
    /// Timeout is infinite: each caller bounds its own attempts.
    /// </summary>
    /// <param name="baseAddress">What relative request URIs resolve against: <see cref="ApiBase"/>'s, say; null for none.</param>
    /// <param name="tls">Null, or empty, for the operating system's trust store and no client certificate.</param>
    /// <param name="logger">Warned when tls turns certificate verification off; optional.</param>
    /// <exception cref="ArgumentException">tls sets something but supplied's innermost handler isn't a
    /// SocketsHttpHandler, already has a callback tls would replace, or is asked to skip verification;
    /// or a certificate, key or key store can't be read</exception>
    public static HttpClient CreateHttpClient(Uri? baseAddress, HttpMessageHandler? supplied, VaultTlsOptions? tls,
        Microsoft.Extensions.Logging.ILogger? logger = null)
    {
        var handler = supplied ?? CreateHandler();
        System.Security.Cryptography.X509Certificates.X509Certificate2? clientCertificate;
        try
        {
            clientCertificate = tls is { IsEmpty: false } ? tls.ApplyTo(SocketsHandler(handler, "TLS options"), supplied is not null, logger) : null;
        }
        catch when (supplied is null)
        {
            handler.Dispose();
            throw;
        }

        // A client certificate is disposed with the HttpClient: on Windows and macOS its key is held
        // in a temporary key container or keychain file that nothing else deletes.
        HttpMessageHandler outer = clientCertificate is null ? handler : new CertificateOwner(handler, clientCertificate, ownsInner: supplied is null);
        return new HttpClient(outer, disposeHandler: supplied is null || clientCertificate is not null)
        {
            BaseAddress = baseAddress,
            Timeout = System.Threading.Timeout.InfiniteTimeSpan,
        };
    }

    /// <summary>
    /// Passes requests to its inner handler, and disposes the client certificate that handler
    /// presents when it is disposed - and the inner handler too, unless the caller supplied it.
    /// </summary>
    internal sealed class CertificateOwner(HttpMessageHandler inner, System.Security.Cryptography.X509Certificates.X509Certificate2 certificate, bool ownsInner)
        : DelegatingHandler(inner)
    {
        protected override void Dispose(bool disposing)
        {
            if (disposing)
                certificate.Dispose();
            // DelegatingHandler's Dispose disposes the inner handler, which a supplied one must outlive.
            if (ownsInner)
                base.Dispose(disposing);
        }
    }

    /// <summary>The SocketsHttpHandler at the bottom of handler's DelegatingHandler chain, which what needs.</summary>
    /// <exception cref="ArgumentException">It is a handler of another type</exception>
    internal static SocketsHttpHandler SocketsHandler(HttpMessageHandler handler, string what)
    {
        var innermost = handler;
        while (innermost is DelegatingHandler { InnerHandler: { } inner })
            innermost = inner;

        return innermost as SocketsHttpHandler
               ?? throw new ArgumentException($"The HttpMessageHandler ({innermost.GetType()}) isn't a SocketsHttpHandler, so can't be given {what}.", "options");
    }

    /// <summary>
    /// Checks the settings the secret cache and the pipeline writer share: where the engine is
    /// mounted, the namespace, each attempt's timeout, and how often and how soon to retry.
    /// </summary>
    /// <param name="paramName">The options' parameter name, which the exceptions carry.</param>
    /// <exception cref="ArgumentException">The mount path, or the namespace (which may be null), isn't a Vault path</exception>
    /// <exception cref="ArgumentOutOfRangeException">The timeout isn't positive, the retry count isn't
    /// <see cref="MinRetryCount"/>-<see cref="MaxRetryCount"/>, or the retry delay isn't zero to <see cref="MaxRetryDelay"/></exception>
    public static void CheckSettings(string mountPath, string? @namespace, TimeSpan timeout, int retryCount, TimeSpan retryDelay, string paramName)
    {
        if (!IsValidPath(mountPath))
            throw new ArgumentException($"The mount path '{mountPath}' isn't a Vault path.", paramName);
        if (@namespace is not null && !IsValidPath(@namespace))
            throw new ArgumentException($"The namespace '{@namespace}' isn't a Vault path.", paramName);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(timeout, TimeSpan.Zero, paramName);
        if (retryCount is < MinRetryCount or > MaxRetryCount)
            throw new ArgumentOutOfRangeException(paramName, retryCount, $"RetryCount must be {MinRetryCount}-{MaxRetryCount}.");
        if (retryDelay < TimeSpan.Zero || retryDelay > MaxRetryDelay)
            throw new ArgumentOutOfRangeException(paramName, retryDelay, $"RetryDelay must be zero to {MaxRetryDelay}.");
    }

    private static readonly string[] ReservedMountSegments = ["sys", "auth", "identity"];

    /// <summary>
    /// Refuses a secrets engine's mount path that holds sys, auth or identity as one of its
    /// '/'-separated segments, ignoring ASCII case. Those are Vault's own APIs - at the top level, and
    /// under every namespace, since Vault Enterprise and HCP Vault take a namespace as a path prefix: a
    /// KV read with the mount path "admin/sys" calls namespace admin's sys API. A mount path often
    /// comes from configuration; this keeps what it can reach to secrets engines.
    /// </summary>
    /// <param name="mountPath">The mount path; leading and trailing '/' are ignored.</param>
    /// <param name="allowReservedMountSegments">Allows them after the first segment, for an
    /// engine that really is mounted at such a path; the first is refused regardless.</param>
    /// <param name="paramName">The parameter's name, which the exception carries.</param>
    /// <exception cref="ArgumentException">The mount path holds one of them where it may not</exception>
    public static void CheckSecretsMountPath(string mountPath, bool allowReservedMountSegments, string paramName)
    {
        ArgumentNullException.ThrowIfNull(mountPath);
        var segments = mountPath.Split('/', StringSplitOptions.RemoveEmptyEntries);
        for (var i = 0; i < segments.Length; i++)
        {
            if (IsReserved(segments[i]) && (i == 0 || !allowReservedMountSegments))
                throw new ArgumentException(
                    $"The mount path '{QuoteServerText(mountPath, 256)}' has the segment '{segments[i]}', which is Vault's own API and never where a secrets engine is mounted"
                    + (i == 0 ? "." : "; set AllowReservedMountSegments if an engine really is mounted there."), paramName);
        }
    }

    /// <summary>
    /// Whether path - a secret's path that goes straight after a secrets engine's mount path, as a KV
    /// version 1 path does - may be sent: not if any of its segments is sys, auth or identity,
    /// ignoring ASCII case. When the mount path is really a namespace, the mount path "admin" and
    /// the path "team/sys/policies/acl/x" call namespace admin/team's sys API. Vault decodes an escaped
    /// '/' first, so escaping the path doesn't help.
    /// </summary>
    /// <param name="path">The secret's path.</param>
    /// <param name="allowReservedMountSegments">The mount path really is a secrets engine, whose
    /// secrets may be named sys/..., auth/... or identity/...</param>
    public static bool IsAllowedSecretPathAfterMount(string path, bool allowReservedMountSegments)
    {
        ArgumentNullException.ThrowIfNull(path);
        return allowReservedMountSegments || !Array.Exists(path.Split('/'), IsReserved);
    }

    private static bool IsReserved(string segment) => ReservedMountSegments.Contains(segment, StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Refuses a supplied handler that follows redirects (<see cref="FollowsRedirects"/>) unless
    /// allowRedirects says every redirect target may see the token.
    /// </summary>
    /// <param name="supplied">The caller's handler; null for one of <see cref="CreateHandler"/>'s, which never does.</param>
    /// <param name="paramName">The options' parameter name, which the exception carries.</param>
    /// <exception cref="ArgumentException">supplied follows redirects without allowRedirects</exception>
    public static void CheckRedirects(HttpMessageHandler? supplied, bool allowRedirects, string paramName)
    {
        if (supplied is not null && !allowRedirects && FollowsRedirects(supplied))
            throw new ArgumentException(
                "The HttpMessageHandler follows redirects, which would send the Vault token wherever they point. Set its AllowAutoRedirect to false, or set AllowRedirects if every redirect target may see the token.",
                paramName);
    }

    /// <summary>
    /// A request carrying the headers every HkdfGuard request to Vault does: X-Vault-Request, which a
    /// Vault Agent or proxy configured with require_request_header requires, and X-Vault-Namespace
    /// unless @namespace is null. The body and the token are the caller's; each attempt's timeout is
    /// its cancellation.
    /// </summary>
    public static HttpRequestMessage CreateRequest(HttpMethod method, Uri uri, string? @namespace)
    {
        var request = new HttpRequestMessage(method, uri);
        request.Headers.TryAddWithoutValidation("X-Vault-Request", "true");
        if (@namespace is not null)
            request.Headers.TryAddWithoutValidation("X-Vault-Namespace", @namespace);
        return request;
    }

    /// <summary>
    /// Makes attempt, and makes it again after a wait each time it fails transiently
    /// (<see cref="IsTransient"/>), at most retryCount more times: <see cref="RetryDelay"/> from
    /// retryDelay, plus a random 0-100 ms. The last failure, or one that isn't transient, propagates
    /// as it is.
    /// </summary>
    /// <param name="cancellationToken">The caller's own cancellation, passed to every attempt and wait, and never retried.</param>
    public static async Task<T> WithRetriesAsync<T>(int retryCount, TimeSpan retryDelay, Func<CancellationToken, Task<T>> attempt,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(attempt);
        for (var retry = 0; ; retry++)
        {
            try
            {
                return await attempt(cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (retry < retryCount && IsTransient(e, cancellationToken))
            {
                await Task.Delay(RetryDelay(retryDelay, retry, Random.Shared.Next(0, 101)), cancellationToken).ConfigureAwait(false);
            }
        }
    }

    /// <inheritdoc cref="WithRetriesAsync{T}"/>
    public static Task WithRetriesAsync(int retryCount, TimeSpan retryDelay, Func<CancellationToken, Task> attempt, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(attempt);
        return WithRetriesAsync(retryCount, retryDelay, async token =>
        {
            await attempt(token).ConfigureAwait(false);
            return true;
        }, cancellationToken);
    }

    /// <summary>
    /// Whether the handler at the bottom of handler's DelegatingHandler chain follows redirects
    /// itself, which would send the token wherever they point. A handler of another type than
    /// SocketsHttpHandler or HttpClientHandler is asked through a public bool AllowAutoRedirect or
    /// AutomaticRedirection property (WinHttpHandler's, say); one with neither can't be told, so
    /// counts as following them - most handlers do by default, and assuming otherwise would let one
    /// carry the token off.
    /// </summary>
    public static bool FollowsRedirects(HttpMessageHandler handler)
    {
        ArgumentNullException.ThrowIfNull(handler);
        while (handler is DelegatingHandler { InnerHandler: { } inner })
            handler = inner;

        return handler switch
        {
            SocketsHttpHandler sockets => sockets.AllowAutoRedirect,
            HttpClientHandler client => client.AllowAutoRedirect,
            _ => RedirectSetting(handler) ?? true,
        };
    }

    // An unknown handler's own redirect switch, if it has one by a conventional name.
    [System.Diagnostics.CodeAnalysis.UnconditionalSuppressMessage("Trimming", "IL2075",
        Justification = "Reading an optional public property; a trimmed one reads as absent, which counts as following redirects.")]
    private static bool? RedirectSetting(HttpMessageHandler handler)
    {
        foreach (var name in (ReadOnlySpan<string>)["AllowAutoRedirect", "AutomaticRedirection"])
        {
            if (handler.GetType().GetProperty(name, System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Instance) is { PropertyType: var type } property
                && type == typeof(bool) && property.CanRead)
                return (bool)property.GetValue(handler)!;
        }

        return null;
    }

    /// <summary>
    /// Sends request with token in its X-Vault-Token header, unbuffered (HttpClient would otherwise
    /// copy the response body into a pooled buffer it returns uncleared), then takes the header off
    /// and zeroes it - the only copy of the token this makes - once the request has been sent or has
    /// failed.
    /// </summary>
    /// <param name="token">The token, already checked with <see cref="IsValidToken"/>: added without
    /// the copies header validation could make.</param>
    /// <exception cref="ArgumentException">token isn't one</exception>
    public static async Task<HttpResponseMessage> SendWithTokenAsync(HttpClient http, HttpRequestMessage request, ReadOnlyMemory<char> token,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(http);
        ArgumentNullException.ThrowIfNull(request);
        if (!IsValidToken(token.Span))
            throw new ArgumentException("A Vault token is printable ASCII, with no spaces.", nameof(token));

        // Made by new string from the token's chars, so it is no literal or interned string anything
        // else could share, and can be zeroed.
        var header = new string(token.Span);
        try
        {
            request.Headers.TryAddWithoutValidation(TokenHeader, header);
            return await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            // Removed first, so nothing that sees the request afterwards sees the zeroed header.
            request.Headers.Remove(TokenHeader);
            ArrayUtility.ZeroMemory(MemoryMarshal.AsMemory(header.AsMemory()).Span);
        }
    }

    /// <summary>
    /// Sends request with the token protectedToken holds: decrypted into a pinned array
    /// (<see cref="DecryptToken"/>), sent as <see cref="SendWithTokenAsync(HttpClient, HttpRequestMessage, ReadOnlyMemory{char}, CancellationToken)"/>
    /// sends it, and the array zeroed once the request has been sent or has failed.
    /// </summary>
    /// <exception cref="InvalidOperationException">As <see cref="DecryptToken"/></exception>
    public static async Task<HttpResponseMessage> SendWithTokenAsync(HttpClient http, HttpRequestMessage request, IDataProtector tokenProtector,
        string? protectedToken, CancellationToken cancellationToken)
    {
        var token = DecryptToken(tokenProtector, protectedToken, out var length);
        try
        {
            return await SendWithTokenAsync(http, request, token.AsMemory(0, length), cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            ArrayUtility.ZeroMemory(token.AsSpan());
        }
    }

    /// <summary>
    /// The token protectedToken holds, decrypted with tokenProtector into a pinned array the caller
    /// zeroes once used; its first length characters are the token. Refused unless it is protected by
    /// tokenProtector - it parses, its key version is on the ring, and it authenticates under the
    /// protector's purpose - and is a token. The protector's exceptions aren't chained: a parser handed
    /// an unprotected token could quote it.
    /// </summary>
    /// <exception cref="InvalidOperationException">protectedToken is empty, isn't protected by
    /// tokenProtector, or doesn't hold a token</exception>
    public static char[] DecryptToken(IDataProtector tokenProtector, string? protectedToken, out int length)
    {
        ArgumentNullException.ThrowIfNull(tokenProtector);
        if (string.IsNullOrEmpty(protectedToken))
            throw new InvalidOperationException("The Vault token provider returned no token.");

        int maxLength;
        try
        {
            maxLength = tokenProtector.GetMaxDecryptedLength(protectedToken);
        }
        catch (FormatException)
        {
            throw NotProtected();
        }

        var chars = ArrayUtility.AllocatePinned<char>(maxLength);
        try
        {
            try
            {
                length = tokenProtector.Decrypt(protectedToken, chars);
            }
            catch (KeyNotFoundException)
            {
                throw KeyRetired();
            }
            catch (Exception e) when (e is FormatException or CryptographicException)
            {
                throw NotProtected();
            }

            if (!IsValidToken(chars.AsSpan(0, length)))
                throw new InvalidOperationException("The protected Vault token isn't a token: printable ASCII, with no spaces.");

            return chars;
        }
        catch
        {
            ArrayUtility.ZeroMemory(chars.AsSpan());
            throw;
        }
    }

    /// <summary>
    /// The wait before retry number retry (0 for the first): baseDelay, doubled for each retry before
    /// it, at most <see cref="MaxRetryDelay"/> - plus jitterMilliseconds, so clients retrying together
    /// spread out.
    /// </summary>
    public static TimeSpan RetryDelay(TimeSpan baseDelay, int retry, int jitterMilliseconds)
    {
        var backoff = baseDelay * Math.Pow(2, retry);
        return (backoff < MaxRetryDelay ? backoff : MaxRetryDelay) + TimeSpan.FromMilliseconds(jitterMilliseconds);
    }

    /// <summary>
    /// Whether another attempt may not meet the failure exception: no answer at all (connection
    /// refused or reset, DNS), a connection lost mid-response, the attempt's own timeout (a
    /// cancellation that isn't cancellationToken's), or Vault busy or briefly unable to answer - an
    /// HttpRequestException carrying 429, or a 5xx other than 501.
    /// </summary>
    /// <param name="cancellationToken">The caller's own cancellation, which is never retried.</param>
    public static bool IsTransient(Exception exception, CancellationToken cancellationToken) => exception switch
    {
        HttpRequestException http => http.StatusCode is not { } status
                                     || status == HttpStatusCode.TooManyRequests
                                     || ((int)status >= 500 && status != HttpStatusCode.NotImplemented),
        IOException => true,
        OperationCanceledException => !cancellationToken.IsCancellationRequested,
        _ => false,
    };

    /// <summary>The most bytes <see cref="ReadErrorsAsync"/> reads of an error body; Vault's own are far smaller.</summary>
    public const int MaxErrorBodyBytes = 64 * 1024;

    /// <summary>
    /// <see cref="ReadErrors"/> over an error response body read from stream, reading at most
    /// <see cref="MaxErrorBodyBytes"/> + 1 bytes: a longer body isn't Vault's, so it gives null without
    /// being read whole.
    /// </summary>
    public static async Task<string[]?> ReadErrorsAsync(Stream body, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(body);
        var buffer = new byte[MaxErrorBodyBytes + 1];
        var length = 0;
        while (length < buffer.Length)
        {
            var read = await body.ReadAsync(buffer.AsMemory(length), cancellationToken).ConfigureAwait(false);
            if (read == 0)
                break;
            length += read;
        }

        return length > MaxErrorBodyBytes ? null : ReadErrors(buffer.AsSpan(0, length));
    }

    /// <summary>
    /// The errors Vault listed in an error response body: its "errors" array, each as text; empty if
    /// the array is, or if there is none and the body is a KV version 2 answer for a deleted version
    /// (a "data" object holding "metadata"); null for anything else - a proxy's page or its JSON
    /// (<c>{}</c>, <c>{"message":"no route"}</c>), which must not read as Vault's "nothing here".
    /// </summary>
    public static string[]? ReadErrors(ReadOnlySpan<byte> body)
    {
        try
        {
            var reader = new Utf8JsonReader(body);
            using var json = JsonDocument.ParseValue(ref reader);
            var root = json.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                return null;
            if (!root.TryGetProperty("errors", out var errors))
                return IsKvV2Version(root) ? [] : null;

            return errors.ValueKind == JsonValueKind.Array ? errors.EnumerateArray().Select(e => e.ToString()).ToArray() : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    // KV version 2's answer for a deleted or destroyed latest version: {"data":{"data":null,"metadata":{...}}}.
    private static bool IsKvV2Version(JsonElement root)
        => root.TryGetProperty("data", out var data) && data.ValueKind == JsonValueKind.Object
           && data.TryGetProperty("metadata", out var metadata) && metadata.ValueKind == JsonValueKind.Object;

    // Usually a token protected once, under a key the ring has since retired; it can also be a key
    // version from another ring. Like NotProtected, it never quotes the token.
    private static InvalidOperationException KeyRetired()
        => new("The Vault token provider returned a token protected under a key version the key ring no longer holds: retired since the token was protected, or from another ring. Protect it with StaticVaultToken.Protect(tokenProtector, keyRing, token), or call KeepCurrent, so it is encrypted again as the ring rotates.");

    private static InvalidOperationException NotProtected()
        => new("The Vault token provider returned a token that isn't protected by the token protector it was given: hand over tokenProtector.Encrypt(token), never the token itself.");
}
