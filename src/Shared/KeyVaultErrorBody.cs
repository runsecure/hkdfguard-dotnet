using System.Text;
using System.Text.Json;
using Azure;
using HkdfGuard.Abstractions;

namespace HkdfGuard.Internal;

/// <summary>
/// What SecretClient is given in place of a response other than 200 to a request for a secret.
/// SecretClient quotes such a body in its RequestFailedException's message, which is logged, so a
/// body that held a value - a 203 from an intermediary, say - would put the secret in a log. Key
/// Vault's own error body (a single top-level <c>error</c> object) is passed on as it came, for its
/// code and message; anything else is replaced with an error naming only the status. The body is
/// read into pinned memory, which is zeroed.
/// </summary>
internal static class KeyVaultErrorBody
{
    /// <summary>The most of an error body read. A larger one is not Key Vault's error and is withheld.</summary>
    internal const int MaxLength = 64 * 1024;

    /// <summary>
    /// Whether <paramref name="e"/> is Key Vault saying itself that the secret doesn't exist: a 404 whose
    /// error code is SecretNotFound. Any other 404 - a proxy's page, a gateway's error, a wrong host -
    /// says nothing about the secret.
    /// </summary>
    public static bool IsSecretNotFound(RequestFailedException e) => e is { Status: 404, ErrorCode: "SecretNotFound" };

    public static MemoryStream Read(Stream body, int status)
    {
        var buffer = ArrayUtility.AllocatePinned<byte>(MaxLength + 1);
        try
        {
            var length = 0;
            int read;
            while (length < buffer.Length && (read = body.Read(buffer, length, buffer.Length - length)) > 0)
                length += read;
            return Replacement(buffer.AsSpan(0, length), status);
        }
        finally
        {
            ArrayUtility.ZeroMemory(buffer);
        }
    }

    public static async ValueTask<MemoryStream> ReadAsync(Stream body, int status, CancellationToken cancellationToken)
    {
        var buffer = ArrayUtility.AllocatePinned<byte>(MaxLength + 1);
        try
        {
            var length = 0;
            int read;
            while (length < buffer.Length
                   && (read = await body.ReadAsync(buffer.AsMemory(length), cancellationToken).ConfigureAwait(false)) > 0)
                length += read;
            return Replacement(buffer.AsSpan(0, length), status);
        }
        finally
        {
            ArrayUtility.ZeroMemory(buffer);
        }
    }

    private static MemoryStream Replacement(ReadOnlySpan<byte> body, int status)
        => body.Length <= MaxLength && IsKeyVaultError(body)
            ? new MemoryStream(body.ToArray())
            : new MemoryStream(Encoding.UTF8.GetBytes(
                "{\"error\":{\"code\":\"ResponseWithheld\",\"message\":\"HkdfGuard withheld the body of this "
                + status.ToString(System.Globalization.CultureInfo.InvariantCulture)
                + " response to a secret request: it wasn't a Key Vault error, and could hold the secret.\"}}"));

    // Exactly one top-level property, "error", whose value is an object: Key Vault's error shape.
    private static bool IsKeyVaultError(ReadOnlySpan<byte> body)
    {
        try
        {
            var reader = new Utf8JsonReader(body);
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
                return false;
            if (!reader.Read() || reader.TokenType != JsonTokenType.PropertyName || !reader.ValueTextEquals("error"))
                return false;
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
                return false;
            reader.Skip();
            return reader.Read() && reader.TokenType == JsonTokenType.EndObject && !reader.Read();
        }
        catch (JsonException)
        {
            return false;
        }
    }
}
