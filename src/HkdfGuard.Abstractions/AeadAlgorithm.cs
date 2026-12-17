namespace HkdfGuard.Abstractions;

/// <summary>
/// The AEAD a data encryption key is used with. A DEK has exactly one, for its whole life: the
/// stored value doesn't record it, so every reader of a key must be configured with the same one.
/// The values are the native library's HKDFGUARD_AEAD_* constants, so they pass through unchanged.
/// </summary>
public enum AeadAlgorithm
{
    /// <summary>AES-256-GCM keyed by the DEK itself (HKDFGUARD_AEAD_AES_256_GCM).</summary>
    Aes256Gcm = 1,

    /// <summary>
    /// ChaCha20-Poly1305 keyed by a subkey derived from the DEK
    /// (HKDFGUARD_AEAD_CHACHA20_POLY1305).
    /// </summary>
    ChaCha20Poly1305 = 2,
}
