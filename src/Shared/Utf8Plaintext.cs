using System.Text;

namespace HkdfGuard.Internal;

/// <summary>
/// Decodes decrypted UTF-8 into a caller's buffer all or nothing. Encoding.UTF8.GetChars into a
/// buffer that is too small writes what fits before it throws, so the caller would be left holding
/// the start of the secret alongside an exception it may not zero for. Here the size is checked
/// first, so a too-small buffer is never written. Compiled into each assembly that decrypts into a
/// caller's buffer, from this one file.
/// </summary>
internal static class Utf8Plaintext
{
    /// <summary>The characters <paramref name="utf8"/> decodes to, written to <paramref name="result"/>.</summary>
    /// <exception cref="ArgumentException"><paramref name="result"/> is too small; nothing was written to it.</exception>
    public static int GetChars(ReadOnlySpan<byte> utf8, Span<char> result, string paramName = "result")
    {
        var count = Encoding.UTF8.GetCharCount(utf8);
        if (count > result.Length)
            throw new ArgumentException($"The decrypted value is {count} characters; the buffer holds {result.Length}. Nothing was written to it.", paramName);
        return Encoding.UTF8.GetChars(utf8, result);
    }
}
