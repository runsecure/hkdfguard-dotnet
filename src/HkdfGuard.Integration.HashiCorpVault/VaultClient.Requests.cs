using System.Net;
using System.Text.Json;
using HkdfGuard.Abstractions;
using HkdfGuard.Diagnostics;

namespace HkdfGuard.Integration.HashiCorpVault;

public sealed partial class VaultClient
{
    private const string HealthPath = "/v1/sys/health";

    /// <summary>Reads the value at path (GET /v1/path); null if Vault answers with no body.</summary>
    /// <param name="path">The path under /v1/, with or without that prefix.</param>
    /// <param name="options">Settings for this request.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <exception cref="VaultResponseException">Vault refused the request</exception>
    public Task<VaultResponse<Dictionary<string, JsonElement>>?> ReadAsync(string path, VaultRequestOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(path);
        return SendAsync<Dictionary<string, JsonElement>>(HttpMethod.Get, GenericPath(path), null, QueryParameters(options), options, cancellationToken);
    }

    /// <summary>
    /// Reads path (GET /v1/path) and returns Vault's response as it is: not parsed, not checked for an
    /// error status, and not bound by <see cref="VaultClientOptions.RequestTimeout"/> - for a large or
    /// streamed body. Dispose the response.
    /// </summary>
    public async Task<HttpResponseMessage> ReadRawAsync(string path, VaultRequestOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(path);
        var (response, _, _) = await SendCoreAsync(HttpMethod.Get, GenericPath(path), null, QueryParameters(options), options, cancellationToken)
            .ConfigureAwait(false);
        return response;
    }

    /// <summary>Writes body, as a JSON object, to path (POST /v1/path).</summary>
    /// <exception cref="VaultResponseException">Vault refused the request</exception>
    public Task<VaultResponse<Dictionary<string, JsonElement>>?> WriteAsync(string path, IReadOnlyDictionary<string, object?> body,
        VaultRequestOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(body);
        return SendAsync<Dictionary<string, JsonElement>>(HttpMethod.Post, GenericPath(path), body, QueryParameters(options), options, cancellationToken);
    }

    /// <summary>Writes body as it is to path (POST /v1/path).</summary>
    /// <exception cref="VaultResponseException">Vault refused the request</exception>
    public Task<VaultResponse<Dictionary<string, JsonElement>>?> WriteFromBytesAsync(string path, ReadOnlyMemory<byte> body,
        VaultRequestOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(path);
        return SendBytesAsync<Dictionary<string, JsonElement>>(HttpMethod.Post, GenericPath(path), body, QueryParameters(options), options, cancellationToken);
    }

    /// <summary>
    /// Writes what body holds to path (POST /v1/path). It's read whole first - into pinned memory,
    /// zeroed afterwards - so a retry can send it again.
    /// </summary>
    /// <exception cref="VaultResponseException">Vault refused the request</exception>
    public async Task<VaultResponse<Dictionary<string, JsonElement>>?> WriteFromStreamAsync(string path, Stream body,
        VaultRequestOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(body);
        using var buffer = new SecureBufferWriter(body.CanSeek ? body.Length - body.Position : null);
        await buffer.ReadFromAsync(body, cancellationToken).ConfigureAwait(false);
        return await WriteFromBytesAsync(path, buffer.WrittenMemory, options, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Lists the keys at path (GET /v1/path?list=true).</summary>
    /// <exception cref="VaultResponseException">Vault refused the request</exception>
    public Task<VaultResponse<Dictionary<string, JsonElement>>?> ListAsync(string path, VaultRequestOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(path);
        var query = QueryParameters(options);
        query.Add(new("list", "true"));
        return SendAsync<Dictionary<string, JsonElement>>(HttpMethod.Get, GenericPath(path), null, query, options, cancellationToken);
    }

    /// <summary>Deletes the value at path (DELETE /v1/path).</summary>
    /// <exception cref="VaultResponseException">Vault refused the request</exception>
    public Task<VaultResponse<Dictionary<string, JsonElement>>?> DeleteAsync(string path, VaultRequestOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(path);
        return SendAsync<Dictionary<string, JsonElement>>(HttpMethod.Delete, GenericPath(path), null, QueryParameters(options), options, cancellationToken);
    }

    /// <summary>
    /// The response wrappingToken wraps (PUT /v1/sys/wrapping/unwrap, made with that token); see
    /// https://developer.hashicorp.com/vault/docs/concepts/response-wrapping.
    /// </summary>
    /// <typeparam name="T">What the wrapped response's data holds, as the method that was wrapped returns it.</typeparam>
    /// <param name="wrappingToken">The wrapping token - <see cref="VaultResponseWrapInfo.Token"/>, or one protected with <see cref="ProtectToken"/>.</param>
    /// <exception cref="VaultResponseException">Vault refused the token: unknown, expired or already used</exception>
    public Task<VaultResponse<T>?> UnwrapAsync<T>(IVaultTokenProvider wrappingToken, VaultRequestOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(wrappingToken);
        return SendAsync<T>(HttpMethod.Put, "/v1/sys/wrapping/unwrap", null, null, (options ?? new VaultRequestOptions()) with { Token = wrappingToken },
            cancellationToken);
    }

    /// <summary>
    /// Sends a request - body, if any, as JSON - and reads Vault's response into a
    /// <see cref="VaultResponse{T}"/>; null if it has no body. The generated methods all come here.
    /// </summary>
    internal async Task<VaultResponse<T>?> SendAsync<T>(HttpMethod method, string path, object? body,
        List<KeyValuePair<string, string>>? query, VaultRequestOptions? options, CancellationToken cancellationToken)
    {
        if (body is null)
            return await SendBytesAsync<T>(method, path, null, query, options, cancellationToken).ConfigureAwait(false);

        using var json = new SecureBufferWriter();
        VaultJson.Serialize(json, body);
        return await SendBytesAsync<T>(method, path, json.WrittenMemory, query, options, cancellationToken).ConfigureAwait(false);
    }

    private async Task<VaultResponse<T>?> SendBytesAsync<T>(HttpMethod method, string path, ReadOnlyMemory<byte>? body,
        List<KeyValuePair<string, string>>? query, VaultRequestOptions? options, CancellationToken cancellationToken)
    {
        using var timeout = _options.RequestTimeout > TimeSpan.Zero ? CancellationTokenSource.CreateLinkedTokenSource(cancellationToken) : null;
        timeout?.CancelAfter(_options.RequestTimeout);
        var token = timeout?.Token ?? cancellationToken;
        try
        {
            var (response, request, sentToken) = await SendCoreAsync(method, path, body, query, options, token).ConfigureAwait(false);
            using (request)
            using (response)
            {
                // Bounded: a misrouted proxy or an impostor could otherwise send a body of any size
                // into pinned memory. A Content-Length over the limit is refused before reading.
                var maxLength = _options.MaxResponseBytes;
                if (response.Content.Headers.ContentLength > maxLength)
                    throw new InvalidDataException(
                        $"Vault's response to {method} {path} is {response.Content.Headers.ContentLength} bytes, over MaxResponseBytes ({maxLength}).");

                // Unbuffered by HttpClient, whose pooled buffer would be returned uncleared: read into
                // pinned memory, zeroed once parsed.
                using var content = new SecureBufferWriter(response.Content.Headers.ContentLength);
                var stream = await response.Content.ReadAsStreamAsync(token).ConfigureAwait(false);
                await using (stream.ConfigureAwait(false))
                {
                    try
                    {
                        await content.ReadFromAsync(stream, maxLength, token).ConfigureAwait(false);
                    }
                    catch (InvalidDataException e)
                    {
                        throw new InvalidDataException($"Vault's response to {method} {path} is over MaxResponseBytes ({maxLength}).", e);
                    }
                }

                // sys/health answers 429, 472, 473, 501 and 503 with the health status itself.
                if (!IsSuccess(response.StatusCode) && path != HealthPath)
                    throw VaultResponseException.Create(response, content.WrittenSpan, request.Method, request.RequestUri!);

                await RedactTokensAsync(content.WrittenWritableMemory, request.RequestUri!, sentToken, options?.Token is not null, token).ConfigureAwait(false);

                return Parse<T>(content.WrittenSpan);
            }
        }
        catch (OperationCanceledException e) when (timeout?.IsCancellationRequested == true && !cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException($"Vault didn't answer {method} {path} within {_options.RequestTimeout}.", e);
        }
    }

    // auth/token/lookup and lookup-self, under any namespace prefix: the two endpoints that answer
    // with the token itself, as data.id. Judged by the path the request was finally sent to (after
    // any redirect), unescaped as Vault unescapes it: a mount or path segment sent as one escaped
    // segment ("auth%2Ftoken") reaches the same endpoint.
    internal static bool IsTokenLookup(Uri requestUri)
    {
        var path = Uri.UnescapeDataString(requestUri.AbsolutePath).TrimEnd('/');
        return path.EndsWith("/auth/token/lookup", StringComparison.Ordinal) || path.EndsWith("/auth/token/lookup-self", StringComparison.Ordinal);
    }

    // Overwrites with '*', in the pinned buffer and before it is parsed, every data.id string in a
    // token lookup's response, and in any other response every data.id string equal to the token
    // the request was sent with or the client's own token (an unwrapped lookup's response, or a
    // lookup reached by a path IsTokenLookup doesn't recognise). Every other token a response
    // carries is protected as it's read; this one comes back as plain data, which would leave a
    // token the caller only holds protected as an ordinary string on the heap.
    private async ValueTask RedactTokensAsync(Memory<byte> body, Uri requestUri, string? sentToken, bool overridden, CancellationToken cancellationToken)
    {
        var ids = FindDataIds(body.Span);
        if (ids.Count == 0)
            return;
        if (IsTokenLookup(requestUri))
        {
            foreach (var (start, length, _) in ids)
                body.Span.Slice(start, length).Fill((byte)'*');
            return;
        }

        // The token sent is the one captured as the request was made. Only a request sent with
        // another token than the client's asks the client's provider, and its failure is no reason to
        // report a request Vault has already carried out as failed.
        var ownToken = overridden && Volatile.Read(ref _modifiers).Token is { } provider
            ? await TryGetTokenAsync(provider, cancellationToken).ConfigureAwait(false)
            : null;
        foreach (var candidate in (string?[])[sentToken, ownToken == sentToken ? null : ownToken])
        {
            if (candidate is not null)
                RedactIdsEqualTo(body.Span, ids, candidate);
        }
    }

    private static async ValueTask<string?> TryGetTokenAsync(IVaultTokenProvider provider, CancellationToken cancellationToken)
    {
        try
        {
            return await provider.GetTokenAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception)
        {
            return null;
        }
    }

    // Decrypts protectedToken into pinned memory and overwrites each id equal to it; a token that
    // doesn't decrypt is no token this client could have sent, so is skipped.
    private void RedactIdsEqualTo(Span<byte> body, List<(int Start, int Length, bool Escaped)> ids, string protectedToken)
    {
        char[] chars;
        int length;
        try
        {
            chars = VaultHttp.DecryptToken(_tokenProtector, protectedToken, out length);
        }
        catch (InvalidOperationException)
        {
            return;
        }

        // A token is printable ASCII, so its UTF-8 is one byte a character.
        var token = ArrayUtility.AllocatePinned<byte>(length);
        try
        {
            for (var i = 0; i < length; i++)
                token[i] = (byte)chars[i];
            foreach (var (start, idLength, escaped) in ids)
            {
                if (IdEquals(body, start, idLength, escaped, token))
                    body.Slice(start, idLength).Fill((byte)'*');
            }
        }
        finally
        {
            ArrayUtility.ZeroMemory(chars.AsSpan());
            ArrayUtility.ZeroMemory(token.AsSpan());
        }
    }

    // Whether the JSON string whose raw value is body[start..start+length] is token. An escaped one
    // is unescaped into pinned memory, zeroed after.
    private static bool IdEquals(ReadOnlySpan<byte> body, int start, int length, bool escaped, ReadOnlySpan<byte> token)
    {
        if (!escaped)
            return body.Slice(start, length).SequenceEqual(token);

        var reader = new Utf8JsonReader(body.Slice(start - 1, length + 2));
        reader.Read();
        var value = ArrayUtility.AllocatePinned<byte>(length);
        try
        {
            var written = reader.CopyString(value);
            return value.AsSpan(0, written).SequenceEqual(token);
        }
        finally
        {
            ArrayUtility.ZeroMemory(value.AsSpan());
        }
    }

    /// <summary>Overwrites every data.id string in body with '*', keeping its length (a token lookup's response).</summary>
    internal static void RedactLookedUpToken(Span<byte> body)
    {
        foreach (var (start, length, _) in FindDataIds(body))
            body.Slice(start, length).Fill((byte)'*');
    }

    // Where each data.id string's raw value sits in body: a top-level "data" object's "id" members
    // that are strings, nothing nested deeper. Overwriting one keeps its length, so the JSON stays as
    // it was. A body that isn't JSON has none; Parse refuses it next.
    internal static List<(int Start, int Length, bool Escaped)> FindDataIds(ReadOnlySpan<byte> body)
    {
        List<(int, int, bool)> ids = [];
        try
        {
            // Malformed JSON throws rather than ending early: the reader is given the whole body.
            var reader = new Utf8JsonReader(body);
            reader.Read();
            if (reader.TokenType != JsonTokenType.StartObject)
                return ids;

            for (reader.Read(); reader.TokenType == JsonTokenType.PropertyName; reader.Read())
            {
                var isData = reader.ValueTextEquals("data"u8);
                reader.Read();
                if (!isData || reader.TokenType != JsonTokenType.StartObject)
                {
                    reader.Skip();
                    continue;
                }

                for (reader.Read(); reader.TokenType == JsonTokenType.PropertyName; reader.Read())
                {
                    var isId = reader.ValueTextEquals("id"u8);
                    reader.Read();
                    if (isId && reader.TokenType == JsonTokenType.String)
                        ids.Add(((int)reader.TokenStartIndex + 1, reader.ValueSpan.Length, reader.ValueIsEscaped));
                    else
                        reader.Skip();
                }
            }
        }
        catch (JsonException)
        {
            // Malformed: what was found before the fault is still overwritten.
        }

        return ids;
    }

    // body as a VaultResponse<T>: the standard envelope when it has a "data" member (as
    // vault-client-go decides) - or "auth" or "wrap_info", so a token is never mistaken for data -
    // otherwise body whole as its Data (sys/health, sys/leader, sys/seal-status...).
    private VaultResponse<T>? Parse<T>(ReadOnlySpan<byte> body)
    {
        if (body.IsEmpty)
            return null;

        try
        {
            return IsEnvelope(body)
                ? VaultJson.Deserialize<VaultResponse<T>>(body, _tokenProtector)
                : new VaultResponse<T> { Data = VaultJson.Deserialize<T>(body, _tokenProtector) };
        }
        catch (JsonException e)
        {
            // Not chained, and only the position quoted: the reader's and the converters' messages
            // quote the response's own content, which can be a secret, and exceptions get logged.
            throw new InvalidDataException(
                $"Vault's response isn't the JSON expected (at byte {e.BytePositionInLine} of line {e.LineNumber}).");
        }
    }

    private static bool IsEnvelope(ReadOnlySpan<byte> body)
    {
        try
        {
            // Malformed JSON throws rather than ending early: the reader is given the whole body.
            var reader = new Utf8JsonReader(body);
            reader.Read();
            if (reader.TokenType != JsonTokenType.StartObject)
                return false;

            for (reader.Read(); reader.TokenType == JsonTokenType.PropertyName; reader.Read())
            {
                if (reader.ValueTextEquals("data"u8) || reader.ValueTextEquals("auth"u8) || reader.ValueTextEquals("wrap_info"u8))
                    return true;
                reader.Read();
                reader.Skip();
            }

            return false;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    // Sends the request, retrying and following a redirect as configured, and calls the response
    // callbacks. The caller disposes the response and request; neither carries the token any more.
    private async Task<(HttpResponseMessage Response, HttpRequestMessage Request, string? ProtectedToken)> SendCoreAsync(HttpMethod method, string path,
        ReadOnlyMemory<byte>? body, List<KeyValuePair<string, string>>? query, VaultRequestOptions? options, CancellationToken cancellationToken)
    {
        var modifiers = Volatile.Read(ref _modifiers).Merge(options);
        var uri = new Uri(_baseAddress + path + QueryString(query), UriKind.Absolute);

        if (_options.RateLimiter is { } limiter)
            await limiter.WaitAsync(cancellationToken).ConfigureAwait(false);

        var states = _replicationStates?.Snapshot() ?? [];

        // Asked for once per request; a provider's failure is its own to retry, so isn't retried here.
        var protectedToken = modifiers.Token is { } provider ? await provider.GetTokenAsync(cancellationToken).ConfigureAwait(false) : null;

        var redirects = 1;
        while (true)
        {
            var (response, request) = await SendWithRetriesAsync(method, uri, path, body, modifiers, states, protectedToken, cancellationToken)
                .ConfigureAwait(false);
            try
            {
                if (RedirectTarget(response, request, ref redirects) is not { } target)
                {
                    foreach (var callback in modifiers.ResponseCallbacks)
                        callback(request, response);
                    _replicationStates?.Record(response);
                    return (response, request, protectedToken);
                }

                // Without user info, as well as the query: either can hold a secret. The target's path names
                // the secret as the request's does, so only the server is logged with sensitive logging off.
                if (_logger is not null)
                    Log.FollowingRedirect(_logger, method, LoggedPath(path), VaultHttp.WithoutQuery(target)
                        .GetLeftPart(HkdfGuardTelemetry.Root.EnableSensitiveLogging ? UriPartial.Path : UriPartial.Authority));
                uri = target;
            }
            catch
            {
                response.Dispose();
                request.Dispose();
                throw;
            }

            response.Dispose();
            request.Dispose();
        }
    }

    // Where a redirect response says to go, if following it is allowed; null if response isn't one.
    private Uri? RedirectTarget(HttpResponseMessage response, HttpRequestMessage request, ref int redirects)
    {
        var status = response.StatusCode;
        if ((int)status is < 300 or > 399 || status == HttpStatusCode.NotModified) // 304 points nowhere
            return null;

        var from = request.RequestUri!;
        var location = response.Headers.Location;
        if (location is { IsAbsoluteUri: false })
            location = new Uri(from, location);

        // Any other 3xx - 303, which would turn a write into a GET, among them - is never followed,
        // and is never a success either: nothing was read or written.
        if (status is not (HttpStatusCode.MovedPermanently or HttpStatusCode.Found or HttpStatusCode.TemporaryRedirect
            or HttpStatusCode.PermanentRedirect))
            throw new VaultRedirectException(status, "this redirect status is not followed", location, request.Method, from);
        if (location is null)
            throw new VaultRedirectException(status, "could not read the redirect location", null, request.Method, from);

        if (!_options.FollowRedirects)
            throw new VaultRedirectException(status, "redirects are disabled", location, request.Method, from);
        if (redirects <= 0)
            throw new VaultRedirectException(status, "at most one redirect is allowed", location, request.Method, from);
        redirects--;

        if (from.Scheme == Uri.UriSchemeHttps && location.Scheme != Uri.UriSchemeHttps)
            throw new VaultRedirectException(status, "the redirect would cause a protocol downgrade", location, request.Method, from);
        if (location.Scheme != Uri.UriSchemeHttps
            && !(location.Scheme == Uri.UriSchemeHttp && (_options.AllowUnencryptedHttp || VaultHttp.IsLoopback(location))
                 && !(_options.RequireHttps && _options.Address.Scheme != "unix")))
            throw new VaultRedirectException(status, "the redirect would send the token over unencrypted http", location, request.Method, from);
        if (!IsRedirectServer(location))
            throw new VaultRedirectException(status, "the redirect leads to a server that is neither Vault's address nor one of RedirectHosts", location, request.Method, from);

        return location;
    }

    // path as a log entry may show it: a KV path ends in the secret's name, and a secret's name is logged
    // only while sensitive logging is on.
    private static string LoggedPath(string path)
        => HkdfGuardTelemetry.Root.EnableSensitiveLogging ? path : ComponentTelemetry.RedactedName;

    // failure's message as a log entry may show it: a handler of the application's may quote the request.
    private static string? LoggedFailure(Exception? failure, string path)
        => failure is null ? null : HkdfGuardTelemetry.Root.LoggedException(failure, path, path.StartsWith("/v1/", StringComparison.Ordinal) ? path[4..] : null).Message;

    // Whether path (under /v1/) uses up the token it is sent with - sys/wrapping/unwrap or rewrap - as
    // Vault reads it: percent-decoded, with empty segments ignored, under any namespace given in it.
    private static bool IsSingleUse(string path)
        => Uri.UnescapeDataString(path).Split('/', StringSplitOptions.RemoveEmptyEntries) is ["v1", .., "sys", "wrapping", "unwrap" or "rewrap"];

    // One request, sent until it succeeds, fails in a way not worth retrying, or runs out of retries. A
    // write is sent again only when Vault can't have acted on it, unless VaultRetryOptions.ReplayWrites.
    // Each attempt is a new HttpRequestMessage: one can't be sent twice.
    private async Task<(HttpResponseMessage Response, HttpRequestMessage Request)> SendWithRetriesAsync(HttpMethod method, Uri uri, string path,
        ReadOnlyMemory<byte>? body, RequestModifiers modifiers, string[] states, string? protectedToken, CancellationToken cancellationToken)
    {
        var retry = _options.Retry;
        var replayable = method != HttpMethod.Post && method != HttpMethod.Put && method != HttpMethod.Patch
                         || (retry.ReplayWrites && !IsSingleUse(path));
        for (var attempt = 0; ; attempt++)
        {
            var request = CreateRequest(method, uri, body, modifiers, states);
            HttpResponseMessage? response = null;
            Exception? failure = null;
            try
            {
                foreach (var callback in modifiers.RequestCallbacks)
                    callback(request);
                response = await SendOnceAsync(request, protectedToken, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (e is HttpRequestException or IOException && !cancellationToken.IsCancellationRequested
                                      && attempt < retry.RetryMax
                                      && (replayable || VaultRetryOptions.NeverSent(e)) && _checkRetry(null, e))
            {
                failure = e;
            }
            catch
            {
                // Not worth retrying, or out of retries: the exception is the request's.
                request.Dispose();
                throw;
            }

            if (failure is not null || (attempt < retry.RetryMax && (replayable || VaultRetryOptions.NotTakenUp(response!)) && _checkRetry(response, null)))
            {
                var delay = _backoff(retry.RetryWaitMin, retry.RetryWaitMax, attempt, response);
                if (delay < TimeSpan.Zero)
                    delay = TimeSpan.Zero;
                if (_logger is not null)
                    Log.Retrying(_logger, method, LoggedPath(path), LoggedFailure(failure, path) ?? $"{(int)response!.StatusCode} {response.StatusCode}",
                        attempt + 1, retry.RetryMax, delay);

                response?.Dispose();
                request.Dispose();
                await Task.Delay(delay, cancellationToken).ConfigureAwait(false);
                continue;
            }

            return (response!, request);
        }
    }

    // Sends request with the token, if any, in its header, and takes it out again - zeroed - once
    // sent (VaultHttp.SendWithTokenAsync).
    private Task<HttpResponseMessage> SendOnceAsync(HttpRequestMessage request, string? protectedToken, CancellationToken cancellationToken)
        => protectedToken is null
            ? _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            : VaultHttp.SendWithTokenAsync(_http, request, _tokenProtector, protectedToken, cancellationToken);

    // A request carrying the client's headers, as vault-client-go's newRequest builds it; the token is
    // added only as it's sent.
    private static HttpRequestMessage CreateRequest(HttpMethod method, Uri uri, ReadOnlyMemory<byte>? body, RequestModifiers modifiers, string[] states)
    {
        var request = VaultHttp.CreateRequest(method, uri, modifiers.Namespace);
        if (body is { } content)
            request.Content = new ReadOnlyMemoryContent(content);

        foreach (var (name, values) in modifiers.CustomHeaders)
        {
            if (!request.Headers.TryAddWithoutValidation(name, values))
                request.Content?.Headers.TryAddWithoutValidation(name, values);
        }

        if (modifiers.UserAgent is { } userAgent)
            request.Headers.TryAddWithoutValidation("User-Agent", userAgent);

        foreach (var credential in modifiers.MfaCredentials)
            request.Headers.TryAddWithoutValidation("X-Vault-MFA", credential);

        if (modifiers.ResponseWrappingTtl > TimeSpan.Zero)
            request.Headers.TryAddWithoutValidation("X-Vault-Wrap-TTL", GoDuration.Format(modifiers.ResponseWrappingTtl));

        switch (modifiers.ReplicationForwardingMode)
        {
            case ReplicationForwardingMode.Always:
                request.Headers.TryAddWithoutValidation("X-Vault-Forward", "active-node");
                break;
            case ReplicationForwardingMode.Inconsistent:
                request.Headers.TryAddWithoutValidation("X-Vault-Inconsistent", "forward-active-node");
                break;
        }

        foreach (var state in states)
            request.Headers.TryAddWithoutValidation(VaultReplication.IndexHeader, state);

        return request;
    }

    // 2xx, or 304 (a conditional read's "not modified"). No other 3xx gets here: RedirectTarget
    // follows it or throws.
    private static bool IsSuccess(HttpStatusCode status) => (int)status is >= 200 and <= 299 || status == HttpStatusCode.NotModified;

    // query, sorted by name (values of one name keep their order) as Go's url.Values.Encode sorts it.
    private static string QueryString(List<KeyValuePair<string, string>>? query)
    {
        if (query is not { Count: > 0 })
            return "";

        return "?" + string.Join('&', query
            .OrderBy(p => p.Key, StringComparer.Ordinal)
            .Select(p => Uri.EscapeDataString(p.Key) + "=" + Uri.EscapeDataString(p.Value)));
    }

    // A caller's path for the generic methods, under /v1/ - refused if System.Uri would send it
    // anywhere but where it reads. Uri resolves "." and ".." segments ("secret/data/../../sys/..."
    // leaves the mount), ends the path at '?' or '#' ("foo?list=true" turns a read into a list),
    // decodes some %-escapes before resolving them, and treats '\' as '/'. A path built from
    // anything the caller doesn't control would otherwise reach paths other than the one intended,
    // with the client's token.
    internal static string GenericPath(string path)
    {
        if (!IsValidGenericPath(path))
            throw new ArgumentException(
                "The path must be '/'-separated segments with none empty, '.' or '..' (with or without spaces around it), no space at " +
                "either end, and no '?', '#', '%', '\\' or control character; " +
                "escape or validate names that come from outside the application before putting them in a path.", nameof(path));

        // The rules above are what System.Uri is known to rewrite. This asks it directly: built
        // against a stand-in host, the path it would send must decode to the path given, so anything
        // else it trims, resolves or folds is refused too, not sent somewhere the caller didn't name.
        var v1 = V1Path(path);
        var sent = new Uri("https://vault.invalid" + v1, UriKind.Absolute).AbsolutePath;
        if (!string.Equals(Uri.UnescapeDataString(sent), v1, StringComparison.Ordinal))
            throw new ArgumentException("The path isn't one System.Uri sends as it is written, so it could reach a path other than the one intended.", nameof(path));
        return v1;
    }

    /// <summary>
    /// Whether path is safe for the generic methods: one optional leading and one optional trailing
    /// '/', between them non-empty segments other than "." and "..", and no '?', '#', '%', '\' or
    /// control character. Any other character, non-ASCII included, is sent percent-encoded as itself.
    /// White space isn't allowed at either end of the path, or around a "." or ".." segment:
    /// System.Uri trims a trailing space, so "a/b/.. " would be sent as "a/".
    /// </summary>
    internal static bool IsValidGenericPath(ReadOnlySpan<char> path)
    {
        if (path.StartsWith('/'))
            path = path[1..];
        if (path.EndsWith('/'))
            path = path[..^1];
        if (path.IsEmpty || char.IsWhiteSpace(path[0]) || char.IsWhiteSpace(path[^1]))
            return false;

        foreach (var c in path)
        {
            if (c is '?' or '#' or '%' or '\\' || char.IsControl(c))
                return false;
        }

        foreach (var range in path.Split('/'))
        {
            var segment = path[range];
            if (segment.IsEmpty || segment.Trim() is "." or "..")
                return false;
        }

        return true;
    }

    // path under /v1/, whether or not it starts with "/", "v1/" or "/v1/" already.
    internal static string V1Path(string path)
    {
        if (path.StartsWith("/v1/", StringComparison.Ordinal))
            return path;
        if (path.StartsWith("v1/", StringComparison.Ordinal))
            return "/" + path;
        if (path.StartsWith('/'))
            return "/v1" + path;
        return "/v1/" + path;
    }
}
