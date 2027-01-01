using System.Text;

namespace HkdfGuard.Internal;

/// <summary>
/// Decodes decrypted UTF-8 into a caller's buffer, or encodes decrypted characters as UTF-8 into
/// one, all or nothing. Encoding.UTF8.GetChars or GetBytes into a buffer that is too small writes
/// what fits before it throws, so the caller would be left holding
/// the start of the secret alongside an exception it may not zero for. Here the size is checked
/// first, so a too-small buffer is never written. Also sizes text about to be encrypted, refusing
/// what UTF-8 can't hold. Compiled into each assembly that needs it, from this one file.
/// </summary>
internal static class Utf8Plaintext
{
    /// <summary>
    /// How many UTF-8 bytes <paramref name="plaintext"/>, about to be encrypted, encodes to. Text with
    /// half a surrogate pair is refused: Encoding.UTF8 would encode it as U+FFFD, so what was decrypted
    /// later would silently not be what was encrypted, and two different secrets could become the same.
    /// </summary>
    /// <exception cref="ArgumentException"><paramref name="plaintext"/> is not valid UTF-16; the
    /// message holds none of it.</exception>
    public static int GetPlaintextByteCount(ReadOnlySpan<char> plaintext, string paramName)
    {
        for (var rest = plaintext; rest.IndexOfAnyInRange('\uD800', '\uDFFF') is var i and >= 0; rest = rest[(i + 2)..])
        {
            if (!char.IsHighSurrogate(rest[i]) || i + 1 == rest.Length || !char.IsLowSurrogate(rest[i + 1]))
                throw new ArgumentException("The text is not valid UTF-16: it holds half a surrogate pair, which UTF-8 can't encode.", paramName);
        }

        return Encoding.UTF8.GetByteCount(plaintext);
    }

    /// <summary>The characters <paramref name="utf8"/> decodes to, written to <paramref name="result"/>.</summary>
    /// <exception cref="ArgumentException"><paramref name="result"/> is too small; nothing was written to it.</exception>
    public static int GetChars(ReadOnlySpan<byte> utf8, Span<char> result, string paramName = "result")
    {
        var count = Encoding.UTF8.GetCharCount(utf8);
        if (count > result.Length)
            throw new ArgumentException($"The decrypted value is {count} characters; the buffer holds {result.Length}. Nothing was written to it.", paramName);
        return Encoding.UTF8.GetChars(utf8, result);
    }

    /// <summary>The UTF-8 bytes <paramref name="chars"/> encodes to, written to <paramref name="result"/>.</summary>
    /// <exception cref="ArgumentException"><paramref name="result"/> is too small; nothing was written to it.</exception>
    public static int GetBytes(ReadOnlySpan<char> chars, Span<byte> result, string paramName = "result")
    {
        var count = Encoding.UTF8.GetByteCount(chars);
        if (count > result.Length)
            throw new ArgumentException($"The decrypted value is {count} bytes; the buffer holds {result.Length}. Nothing was written to it.", paramName);
        return Encoding.UTF8.GetBytes(chars, result);
    }
}
