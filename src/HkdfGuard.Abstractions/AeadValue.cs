using System.Buffers;
using System.Buffers.Text;

namespace HkdfGuard.Abstractions;

/// <summary>
/// The value form every ICryptoProvider speaks (native §3.4): <c>base64(nonce(12) ‖ ciphertext ‖
/// tag(16))</c> in the standard alphabet, padded, canonical, as ASCII bytes with no NUL and no
/// whitespace. It is exactly the text after <c>enc::v&lt;n&gt;::</c>, the same for both algorithms,
/// so formatting and parsing a value only copy it.
/// </summary>
public static class AeadValue
{
    /// <summary>The AEAD nonce's length, in bytes.</summary>
    public const int NonceLength = 12;

    /// <summary>The AEAD tag's length, in bytes.</summary>
    public const int TagLength = 16;

    /// <summary>What sealing adds to a plaintext before it is encoded: the nonce and the tag.</summary>
    public const int Overhead = NonceLength + TagLength;

    /// <summary>The shortest value: an empty plaintext's, <see cref="GetLength"/>(0) = 40.</summary>
    public const int MinLength = 40;

    /// <summary>
    /// The value's length for <paramref name="plaintextLength"/> bytes of plaintext:
    /// <c>4 * ((n + 30) / 3)</c>.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">plaintextLength is negative, or its value would not fit an array</exception>
    public static int GetLength(int plaintextLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(plaintextLength);
        var length = 4L * ((plaintextLength + 30L) / 3);
        return length <= Array.MaxLength
            ? (int)length
            : throw new ArgumentOutOfRangeException(nameof(plaintextLength), plaintextLength, "The value would be too large.");
    }

    /// <summary>
    /// An upper bound on the plaintext in a value of <paramref name="valueLength"/> bytes or chars:
    /// <c>max(0, m / 4 * 3 − 28)</c>. Exact for a canonical value with no padding, and at most two
    /// over otherwise - always safe to size a result buffer to.
    /// </summary>
    public static int GetMaxPlaintextLength(int valueLength)
        => Math.Max(0, valueLength / 4 * 3 - Overhead);

    /// <summary>
    /// Whether <paramref name="value"/> is a canonical value, as the native library accepts one:
    /// at least <see cref="MinLength"/> characters, a multiple of 4, only the standard alphabet with
    /// '=' padding at the end alone, and zero bits after the last encoded byte. Refuses whitespace,
    /// line endings, the URL-safe alphabet and any prefix.
    /// </summary>
    /// <remarks>
    /// Not constant-time: the alphabet scan stops at the first character outside it. A value is
    /// ciphertext, not a secret, so where it fails reveals nothing an attacker didn't send.
    /// </remarks>
    public static bool IsCanonical(ReadOnlySpan<byte> value)
        => value.Length >= MinLength
           && value.Length % 4 == 0
           && !value[..^2].ContainsAnyExcept(AlphabetBytes)
           && LastTwoAreCanonical(value[^3], value[^2], value[^1]);

    /// <inheritdoc cref="IsCanonical(ReadOnlySpan{byte})"/>
    public static bool IsCanonical(ReadOnlySpan<char> value)
        => value.Length >= MinLength
           && value.Length % 4 == 0
           && !value[..^2].ContainsAnyExcept(AlphabetChars)
           && LastTwoAreCanonical((byte)value[^3], Narrow(value[^2]), Narrow(value[^1]));

    /// <summary>
    /// Encodes a sealed message, nonce ‖ ciphertext ‖ tag, into its value.
    /// </summary>
    /// <returns>The value's length</returns>
    /// <exception cref="ArgumentException">sealedMessage is shorter than <see cref="Overhead"/>, or value is too small</exception>
    public static int Encode(ReadOnlySpan<byte> sealedMessage, Span<byte> value)
    {
        if (sealedMessage.Length < Overhead)
            throw new ArgumentException("A sealed message is at least the nonce and the tag.", nameof(sealedMessage));

        var status = Base64.EncodeToUtf8(sealedMessage, value, out _, out var written);
        return status == OperationStatus.Done
            ? written
            : throw new ArgumentException("Value buffer too small.", nameof(value));
    }

    /// <summary>
    /// Decodes a canonical value into its sealed message, nonce ‖ ciphertext ‖ tag. A value that
    /// isn't canonical (<see cref="IsCanonical(ReadOnlySpan{byte})"/>) is refused before anything is written.
    /// </summary>
    /// <param name="value">The value</param>
    /// <param name="sealedMessage">At least <c>value.Length / 4 * 3</c> bytes</param>
    /// <param name="written">The sealed message's length</param>
    /// <returns>False if the value isn't canonical; destination untouched</returns>
    /// <exception cref="ArgumentException">sealedMessage is too small</exception>
    public static bool TryDecode(ReadOnlySpan<byte> value, Span<byte> sealedMessage, out int written)
    {
        written = 0;
        if (!IsCanonical(value))
            return false;

        if (sealedMessage.Length < value.Length / 4 * 3)
            throw new ArgumentException("Destination too small.", nameof(sealedMessage));

        var status = Base64.DecodeFromUtf8(value, sealedMessage, out _, out written);
        return status == OperationStatus.Done
            ? true
            : throw new InvalidOperationException("A canonical value failed to decode."); // unreachable
    }

    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    private static readonly SearchValues<byte> AlphabetBytes = SearchValues.Create(System.Text.Encoding.ASCII.GetBytes(Alphabet));
    private static readonly SearchValues<char> AlphabetChars = SearchValues.Create(Alphabet);

    // A char above 0x7F can't be in the alphabet, so map it to one that isn't.
    private static byte Narrow(char c) => c <= 0x7F ? (byte)c : (byte)' ';

    // The value's last two characters, given that everything before them, the third from last
    // included, is in the alphabet. "==" ends a value with one byte in its last block, "x=" with
    // two, "xx" with three; the bits after the last encoded byte must be zero.
    private static bool LastTwoAreCanonical(byte third, byte second, byte last)
    {
        if (last != '=')
            return Sextet(second) >= 0 && Sextet(last) >= 0;
        if (second == '=')
            return (Sextet(third) & 0x0F) == 0;     // "==": the low four bits of the character before
        var x = Sextet(second);
        return x >= 0 && (x & 0x03) == 0;           // "x=": the low two bits of x
    }

    // The character's six bits, or -1 when it isn't in the standard alphabet ('=' included).
    private static int Sextet(byte c) => c < 0x80 ? Alphabet.IndexOf((char)c) : -1;
}
