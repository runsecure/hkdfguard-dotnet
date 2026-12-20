namespace HkdfGuard.Abstractions;

/// <summary>
/// Writes a key version and its value (<see cref="AeadValue"/>) into the stored string, and reads
/// them back. The value is already text - <c>base64(nonce ‖ ciphertext ‖ tag)</c> as ASCII bytes -
/// so a format provider only copies it, widening or narrowing each byte.
/// </summary>
public interface IEncryptedFormatProvider
{
    /// <summary>The stored string for <paramref name="value"/>, encrypted under <paramref name="keyVersion"/>.</summary>
    /// <param name="keyVersion">The KeyRing version whose key wrote the value</param>
    /// <param name="value">The value, as ASCII bytes; providers produce only canonical values</param>
    public string Format(int keyVersion, ReadOnlySpan<byte> value);

    /// <summary>
    /// The key version and value in a stored string. <see cref="KeyTrackingValue.Value"/> is the
    /// value as ASCII bytes, not decoded.
    /// </summary>
    /// <exception cref="FormatException">encrypted isn't in this format, or its value isn't canonical</exception>
    public KeyTrackingValue Parse(ReadOnlySpan<char> encrypted);

    /// <summary>
    /// <see cref="Parse(ReadOnlySpan{char})"/> into a caller's buffer, so decrypting a stored string
    /// allocates nothing for its value. The default calls Parse and copies; a provider overrides it
    /// to skip the copy.
    /// </summary>
    /// <param name="encrypted">The formatted, encrypted string</param>
    /// <param name="value">Receives the value as ASCII bytes. <c>encrypted.Length</c> bytes is always enough.</param>
    /// <param name="keyVersion">The KeyRing version whose key wrote the value</param>
    /// <returns>The value's length</returns>
    /// <exception cref="FormatException">encrypted isn't in this format, or its value isn't canonical</exception>
    /// <exception cref="ArgumentException">value is too small</exception>
    public int Parse(ReadOnlySpan<char> encrypted, Span<byte> value, out int keyVersion)
    {
        var parsed = Parse(encrypted);
        if (value.Length < parsed.Value.Length)
            throw new ArgumentException("Value buffer too small.", nameof(value));
        parsed.Value.CopyTo(value);
        keyVersion = parsed.KeyVersion;
        return parsed.Value.Length;
    }

    /// <summary>
    /// Computes an upper bound on the decrypted plaintext's length (bytes or chars - safe for
    /// either, since UTF8-decoded char count never exceeds byte count) from the value's length
    /// alone, without decoding it (AeadValue.GetMaxPlaintextLength). The actual decrypted length is
    /// this value or less - always safe to size a result buffer to what this returns.
    /// </summary>
    /// <param name="encrypted">The formatted, encrypted string</param>
    /// <returns>An upper bound on the decrypted length</returns>
    public int GetMaxDecryptedLength(ReadOnlySpan<char> encrypted);

    /// <summary>
    /// Whether value is marked as this format's - starts the way every value <see cref="Format"/>
    /// writes does - whether or not the rest of it parses. It tells a damaged protected value, which
    /// is an error to report, from a plain one that was never protected. False unless a provider
    /// says otherwise: one that can't tell the two apart treats every value that doesn't parse as plain.
    /// </summary>
    /// <param name="value">A value that may be a formatted, encrypted string</param>
    public bool HasFormatMarker(ReadOnlySpan<char> value) => false;
}
