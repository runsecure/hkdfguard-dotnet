using HkdfGuard.Abstractions;

namespace HkdfGuard.Options;

/// <summary>
/// One KeyRingBuilder.WithKeyFile registration - a version paired with the path to its wrapped
/// DEK file on disk, and optionally the key's algorithm.
/// </summary>
public sealed class KeyFileOptions
{
    public int Version { get; init; }

    public string Path { get; init; } = string.Empty;

    /// <summary>
    /// The key's algorithm ("Aes256Gcm" or "ChaCha20Poly1305" in configuration). Unset takes
    /// HkdfGuardOptions.Algorithm.
    /// </summary>
    public AeadAlgorithm? Algorithm { get; init; }
}
