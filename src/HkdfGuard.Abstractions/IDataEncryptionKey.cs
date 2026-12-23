namespace HkdfGuard.Abstractions;

/// <summary>
/// One data encryption key (DEK), used with one <see cref="AeadAlgorithm"/>: AEAD-encrypts and
/// decrypts byte payloads under it, optionally bound to Additional Authenticated Data. Every
/// encrypted payload is a value (<see cref="AeadValue"/>): <c>base64(nonce ‖ ciphertext ‖ tag)</c>
/// as ASCII bytes, the text after <c>enc::v&lt;n&gt;::</c>.
/// <para>
/// <b>Encrypt consumes its plaintext.</b> The <c>plaintext</c> span is zeroed before Encrypt
/// returns, and also when it throws, so a secret handed in is never left behind in the caller's
/// buffer. Callers that still need the value afterwards must pass a copy. Decrypt never modifies
/// its value.
/// </para>
/// </summary>
public interface IDataEncryptionKey
{
    /// <summary>The one algorithm this key is used with.</summary>
    public AeadAlgorithm Algorithm { get; }

    /// <summary>
    /// Encrypts plaintext under this key, with no AAD.
    /// </summary>
    /// <param name="plaintext">The bytes to protect. Zeroed before this returns or throws - pass a
    /// copy if you still need them.</param>
    /// <returns>The value, sized exactly, ready to be stored</returns>
    public byte[] Encrypt(Span<byte> plaintext);

    /// <summary>
    /// Encrypts plaintext under this key, bound to <paramref name="aad"/>.
    /// </summary>
    /// <param name="plaintext">The bytes to protect. Zeroed before this returns or throws - pass a
    /// copy if you still need them.</param>
    /// <param name="aad">Additional Authenticated Data; Decrypt must supply the same bytes</param>
    /// <returns>The value, sized exactly, ready to be stored</returns>
    public byte[] Encrypt(Span<byte> plaintext, ReadOnlySpan<byte> aad);

    /// <summary>
    /// Encrypts plaintext under this key, bound to <paramref name="aad"/>, into a caller's buffer.
    /// </summary>
    /// <param name="plaintext">The bytes to protect. Zeroed before this returns or throws.</param>
    /// <param name="aad">Additional Authenticated Data; Decrypt must supply the same bytes</param>
    /// <param name="value">Receives the value: at least <see cref="GetValueBufferLength"/> bytes</param>
    /// <returns>The value's length</returns>
    public int Encrypt(Span<byte> plaintext, ReadOnlySpan<byte> aad, Span<byte> value);

    /// <summary>The buffer <see cref="Encrypt(Span{byte}, ReadOnlySpan{byte}, Span{byte})"/> needs for <paramref name="plaintextLength"/> bytes.</summary>
    public int GetValueBufferLength(int plaintextLength);

    /// <summary>
    /// Decrypts and authenticates a value produced by <see cref="Encrypt(Span{byte})"/>.
    /// </summary>
    /// <param name="value">The value; not modified</param>
    /// <param name="result">Receives the plaintext: at least AeadValue.GetMaxPlaintextLength(value.Length)
    /// bytes. The caller owns it and should zero it once done.</param>
    /// <returns>Number of bytes written to the result</returns>
    public int Decrypt(ReadOnlySpan<byte> value, Span<byte> result);

    /// <summary>
    /// Decrypts and authenticates a value produced with the same <paramref name="aad"/>.
    /// </summary>
    /// <param name="value">The value; not modified</param>
    /// <param name="aad">The Additional Authenticated Data it was encrypted with</param>
    /// <param name="result">Receives the plaintext: at least AeadValue.GetMaxPlaintextLength(value.Length)
    /// bytes. The caller owns it and should zero it once done.</param>
    /// <returns>Number of bytes written to the result</returns>
    public int Decrypt(ReadOnlySpan<byte> value, ReadOnlySpan<byte> aad, Span<byte> result);
}
