using HkdfGuard.Abstractions;

namespace HkdfGuard.CryptoProvider.Managed;

/// <summary>
/// Seals into, and opens from, the value form (<see cref="AeadValue"/>) with a managed session: the
/// sealed message lives only in scratch memory - on the stack, or pinned when too large - and is
/// zeroed after each call. The base64 work that leaves the host path lives here, where the key is
/// managed anyway.
/// </summary>
internal static class AeadValueCodec
{
    /// <summary>
    /// Encrypts <paramref name="plaintext"/> into <paramref name="value"/>. Zeroes plaintext before
    /// returning or throwing, as the session does.
    /// </summary>
    /// <returns>False when the session was disposed, with plaintext untouched; otherwise true, with
    /// the value's length in <paramref name="written"/></returns>
    internal static bool TrySeal(AeadCryptoSession session, Span<byte> plaintext, ReadOnlySpan<byte> aad, Span<byte> value, out int written)
    {
        written = 0;
        int required;
        try
        {
            // Throws for a plaintext whose value would exceed the largest array (about 1.6 GB).
            required = AeadValue.GetLength(plaintext.Length);
        }
        catch
        {
            ArrayUtility.ZeroMemory(plaintext);
            throw;
        }

        if (value.Length < required)
        {
            ArrayUtility.ZeroMemory(plaintext);
            throw new ArgumentException("Value buffer too small.", nameof(value));
        }

        var sealedLength = plaintext.Length + AeadValue.Overhead;
        Span<byte> sealedMessage = sealedLength <= ArrayUtility.MaxStackBytes
            ? stackalloc byte[sealedLength]
            : ArrayUtility.AllocatePinned<byte>(sealedLength);
        try
        {
            if (!session.TryEncrypt(plaintext, aad, sealedMessage, out var sealedWritten))
                return false;

            written = AeadValue.Encode(sealedMessage[..sealedWritten], value);
            return true;
        }
        finally
        {
            ArrayUtility.ZeroMemory(sealedMessage);
        }
    }

    /// <summary>
    /// Decodes <paramref name="value"/> strictly and decrypts it into <paramref name="result"/>.
    /// </summary>
    /// <returns>False when the session was disposed, having done nothing</returns>
    /// <exception cref="ArgumentException">value isn't a canonical value, or result is too small</exception>
    internal static bool TryOpen(AeadCryptoSession session, ReadOnlySpan<byte> value, ReadOnlySpan<byte> aad, Span<byte> result, out int written)
    {
        written = 0;
        var sealedCapacity = value.Length / 4 * 3;
        Span<byte> sealedMessage = sealedCapacity <= ArrayUtility.MaxStackBytes
            ? stackalloc byte[sealedCapacity]
            : ArrayUtility.AllocatePinned<byte>(sealedCapacity);
        try
        {
            // TryDecode checks the value is canonical before writing anything; no separate pass.
            if (!AeadValue.TryDecode(value, sealedMessage, out var sealedLength))
                throw new ArgumentException("Value malformed.", nameof(value));
            return session.TryDecrypt(sealedMessage[..sealedLength], aad, result, out written);
        }
        finally
        {
            ArrayUtility.ZeroMemory(sealedMessage);
        }
    }
}
