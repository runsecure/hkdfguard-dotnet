namespace HkdfGuard.Abstractions;

/// <summary>
/// Holds one data encryption key, used with one <see cref="AeadAlgorithm"/> for its whole life, and
/// performs the AEAD with it. Every member speaks the value form (<see cref="AeadValue"/>):
/// <c>base64(nonce(12) ‖ ciphertext ‖ tag(16))</c> as ASCII bytes, exactly the text after
/// <c>enc::v&lt;n&gt;::</c>. None takes raw ciphertext.
/// <para>
/// <b>Implementations must zero <c>plaintext</c> in every Encrypt</b>, before returning and on every
/// failure path - including when the key is unavailable (suspended or disposed) and the call
/// throws before any encryption happens. IDataEncryptionKey promises its callers exactly this and
/// relies on the provider to keep it. Decrypt never modifies its value.
/// </para>
/// </summary>
public interface ICryptoProvider : IDisposable, IAsyncDisposable
{
    /// <summary>The one algorithm this provider's key is used with; fixed when it is created.</summary>
    public AeadAlgorithm Algorithm { get; }

    /// <summary>
    /// Encrypts plaintext, bound to <paramref name="aad"/>, and writes its value.
    /// </summary>
    /// <param name="plaintext">The bytes to protect. Zeroed before this returns or throws.</param>
    /// <param name="aad">Additional Authenticated Data; Decrypt must supply the same bytes. Empty for none.</param>
    /// <param name="value">Receives the value: at least <see cref="GetValueBufferLength"/> bytes.</param>
    /// <returns>The value's length, <see cref="AeadValue.GetLength"/> of the plaintext's length</returns>
    public int Encrypt(Span<byte> plaintext, ReadOnlySpan<byte> aad, Span<byte> value);

    /// <summary>
    /// Authenticates and decrypts a value bound to <paramref name="aad"/>.
    /// </summary>
    /// <param name="value">The value; never modified</param>
    /// <param name="aad">The Additional Authenticated Data it was encrypted with</param>
    /// <param name="result">Receives the plaintext: at least <see cref="GetMaxPlaintextLength"/>
    /// bytes. Zeroed on failure.</param>
    /// <returns>The plaintext's length</returns>
    public int Decrypt(ReadOnlySpan<byte> value, ReadOnlySpan<byte> aad, Span<byte> result);

    /// <summary>
    /// The buffer Encrypt needs for <paramref name="plaintextLength"/> bytes of plaintext: the
    /// value's length, plus any working room the provider needs.
    /// </summary>
    public int GetValueBufferLength(int plaintextLength);

    /// <summary>An upper bound on the plaintext in a value of <paramref name="valueLength"/> bytes.</summary>
    public int GetMaxPlaintextLength(int valueLength);
}
