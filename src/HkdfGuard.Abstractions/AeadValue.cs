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
    /// line endings, the URL-safe alphabet and any prefix. Runs in time that depends only on the length.
    /// </summary>
    public static bool IsCanonical(ReadOnlySpan<byte> value)
    {
        if (value.Length < MinLength || value.Length % 4 != 0)
            return false;

        var bad = 0;
        var body = value.Length - 2;
        for (var i = 0; i < body; i++)
            bad |= Sextet(value[i]) >> 8;

        var lastTwo = value[^2..];
        var p1 = Sextet(lastTwo[0]);
        var p2 = Sextet(lastTwo[1]);
        var pad1 = IsPad(lastTwo[0]);
        var pad2 = IsPad(lastTwo[1]);
        // "==" ends a value with one byte in its last block, "x=" with two, "xx" with three.
        bad |= pad1 & ~pad2;                       // "=x": misplaced padding
        bad |= (p1 >> 8) & ~pad1;                  // a character outside the alphabet
        bad |= (p2 >> 8) & ~pad2;
        // Unused trailing bits: with "==", the low four bits of the character before; with "x=",
        // the low two bits of x.
        bad |= pad1 & NonZero(Sextet(value[^3]) & 0x0F);
        bad |= ~pad1 & pad2 & NonZero(p1 & 0x03);
        return (bad & 1) == 0;
    }

    /// <inheritdoc cref="IsCanonical(ReadOnlySpan{byte})"/>
    public static bool IsCanonical(ReadOnlySpan<char> value)
    {
        if (value.Length < MinLength || value.Length % 4 != 0)
            return false;

        // Narrow the text first: a char above 0x7F can't be in the alphabet, so map it to one that isn't.
        Span<byte> narrowed = value.Length <= ArrayUtility.MaxStackBytes ? stackalloc byte[value.Length] : new byte[value.Length];
        for (var i = 0; i < value.Length; i++)
            narrowed[i] = value[i] <= 0x7F ? (byte)value[i] : (byte)' ';
        return IsCanonical(narrowed);
    }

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

    // The character's six bits, or 0x100 or more when it isn't in the standard alphabet. '=' maps
    // outside it too: padding is checked separately. Branch-free on the character's value.
    private static int Sextet(byte c)
    {
        int x = c;
        var upper = Between(x, 'A', 'Z');
        var lower = Between(x, 'a', 'z');
        var digit = Between(x, '0', '9');
        var plus = Equal(x, '+');
        var slash = Equal(x, '/');
        var result = (upper & (x - 'A')) | (lower & (x - 'a' + 26)) | (digit & (x - '0' + 52))
                     | (plus & 62) | (slash & 63);
        var valid = upper | lower | digit | plus | slash;
        return result | (~valid & 0x100);
    }

    private static int IsPad(byte c) => Equal(c, '=') & 1;

    // All ones when lo <= x <= hi, else zero; x, lo, hi are small and non-negative.
    private static int Between(int x, int lo, int hi) => ((lo - 1 - x) & (x - hi - 1)) >> 31;

    private static int Equal(int x, int y) => ((x ^ y) - 1) >> 31;

    // 1 when x (small, non-negative) is non-zero, else 0.
    private static int NonZero(int x) => ((x | -x) >> 31) & 1;
}
