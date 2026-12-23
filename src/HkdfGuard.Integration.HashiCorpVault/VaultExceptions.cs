using System.Net;
using System.Text;
using System.Text.Json;

namespace HkdfGuard.Integration.HashiCorpVault;

/// <summary>
/// Vault answered with a status outside 200-399 (vault-client-go's ResponseError). A request that
/// gets no answer - Vault unreachable, say - fails with the HttpRequestException HttpClient threw.
/// </summary>
public sealed class VaultResponseException : HttpRequestException
{
    internal VaultResponseException(string message, HttpStatusCode statusCode, IReadOnlyList<string> errors, byte[]? rawResponseBytes,
        HttpMethod requestMethod, Uri requestUri)
        : base(message, null, statusCode)
    {
        Errors = errors;
        RawResponseBytes = rawResponseBytes;
        RequestMethod = requestMethod;
        RequestUri = VaultHttp.WithoutQuery(requestUri);
    }

    /// <summary>The errors Vault listed in its response; empty if it listed none.</summary>
    public IReadOnlyList<string> Errors { get; }

    /// <summary>
    /// The response body, when it held no errors to list. Never quoted in the message, which gets
    /// logged: a body that isn't Vault's (a proxy's page, say) may echo the request.
    /// </summary>
    public byte[]? RawResponseBytes { get; }

    /// <summary>The method of the request Vault refused.</summary>
    public HttpMethod RequestMethod { get; }

    /// <summary>The URI of the request Vault refused, without its query or fragment, which can hold secrets.</summary>
    public Uri RequestUri { get; }

    // HTTP's own reason phrases are at most 31 characters ("HTTP Version Not Supported").
    private const int MaxReasonLength = 64;

    // The errors body lists, as {"errors":[...]} or {"error":"..."}; failing those, the body itself.
    internal static VaultResponseException Create(HttpResponseMessage response, ReadOnlySpan<byte> body, HttpMethod method, Uri uri)
    {
        var status = response.StatusCode;
        // The server's own words, which reach logs: cut short and made safe to log, as its errors are.
        var reason = string.IsNullOrEmpty(response.ReasonPhrase) ? status.ToString() : VaultHttp.QuoteServerText(response.ReasonPhrase, MaxReasonLength);
        var errors = ReadErrors(body);
        if (errors is { Count: > 0 })
            return new VaultResponseException($"{(int)status} {reason}: {VaultHttp.QuoteErrors(errors, ", ")}", status, errors, null, method, uri);

        var raw = body.IsEmpty ? null : body.ToArray();
        var message = raw is null
            ? $"{(int)status} {reason}"
            : $"{(int)status} {reason}: the response isn't Vault's error list ({raw.Length} bytes, in RawResponseBytes)";
        return new VaultResponseException(message, status, [], raw, method, uri);
    }

    private static List<string>? ReadErrors(ReadOnlySpan<byte> body)
    {
        if (body.IsEmpty)
            return null;

        try
        {
            // Malformed JSON throws rather than ending early: the reader is given the whole body.
            var reader = new Utf8JsonReader(body);
            reader.Read();
            if (reader.TokenType != JsonTokenType.StartObject)
                return null;

            List<string>? errors = null;
            string? error = null;
            for (reader.Read(); reader.TokenType == JsonTokenType.PropertyName; reader.Read())
            {
                if (reader.ValueTextEquals("errors"u8))
                {
                    reader.Read();
                    errors = ReadStrings(ref reader);
                }
                else if (reader.ValueTextEquals("error"u8))
                {
                    reader.Read();
                    if (reader.TokenType == JsonTokenType.String)
                        error = reader.GetString();
                    else
                        reader.Skip();
                }
                else
                {
                    reader.Read();
                    reader.Skip();
                }
            }

            return errors is { Count: > 0 } ? errors : string.IsNullOrEmpty(error) ? null : [error];
        }
        catch (JsonException)
        {
            return null;
        }
    }

    // A JSON array of strings; null if it is anything else.
    private static List<string>? ReadStrings(ref Utf8JsonReader reader)
    {
        if (reader.TokenType != JsonTokenType.StartArray)
        {
            reader.Skip();
            return null;
        }

        var strings = new List<string>();
        var allStrings = true;
        for (reader.Read(); reader.TokenType != JsonTokenType.EndArray; reader.Read())
        {
            if (reader.TokenType == JsonTokenType.String)
                strings.Add(reader.GetString()!);
            else
            {
                allStrings = false;
                reader.Skip();
            }
        }

        return allStrings ? strings : null;
    }
}

/// <summary>
/// Vault answered with a redirect the client wouldn't follow. For a 301, 302, 307 or 308: redirects
/// are off (<see cref="VaultClientOptions.FollowRedirects"/>), it was the request's second, it would
/// go from https to http, or its location couldn't be read. Any other 3xx status (303, say) is never
/// followed. vault-client-go's RedirectError.
/// </summary>
public sealed class VaultRedirectException : HttpRequestException
{
    internal VaultRedirectException(HttpStatusCode statusCode, string reason, Uri? redirectLocation, HttpMethod requestMethod, Uri requestUri)
        : base($"{(int)statusCode}: redirect error: {reason}", null, statusCode)
    {
        Reason = reason;
        RedirectLocation = redirectLocation is null ? null : VaultHttp.WithoutQuery(redirectLocation);
        RequestMethod = requestMethod;
        RequestUri = VaultHttp.WithoutQuery(requestUri);
    }

    /// <summary>Why the redirect wasn't followed.</summary>
    public string Reason { get; }

    /// <summary>Where the redirect pointed, if that could be read, without its query or fragment.</summary>
    public Uri? RedirectLocation { get; }

    /// <summary>The method of the redirected request.</summary>
    public HttpMethod RequestMethod { get; }

    /// <summary>The URI of the redirected request, without its query or fragment, which can hold secrets.</summary>
    public Uri RequestUri { get; }
}
