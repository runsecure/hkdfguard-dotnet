using HkdfGuard.Abstractions;

namespace HkdfGuard.Options;

/// <summary>
/// Plain-data mirror of the configuration surface KeyRingBuilder itself exposes - ServiceName,
/// the ephemeral key rotation schedule, registered key files, and registered ephemeral keys. It
/// carries no behavior: the ICryptoProviderFactory and IEncryptedFormatProvider a
/// real KeyRing needs still come from the caller via KeyRingBuilder directly - see
/// HkdfGuardOptionsExtensions.ApplyTo, which copies this data onto a KeyRingBuilder the caller
/// finishes and Builds themselves.
/// </summary>
public sealed class HkdfGuardOptions
{
    /// <summary>
    /// The service name identifying this ring's KEK to the native library. Required with any key file.
    /// </summary>
    public string? ServiceName { get; set; }

    /// <summary>
    /// The ring's default algorithm ("Aes256Gcm" or "ChaCha20Poly1305" in configuration), used by
    /// every key without one of its own. Unset keeps KeyRingBuilder's default, AES-256-GCM.
    /// </summary>
    public AeadAlgorithm? Algorithm { get; set; }

    /// <summary>
    /// Where ephemeral keys live ("Managed" or "Native" in configuration). Unset keeps
    /// KeyRingBuilder's default, Managed. Native needs ServiceName and a KEK for it on the host.
    /// </summary>
    public EphemeralKeyStorage? EphemeralKeyStorage { get; set; }

    /// <summary>
    /// How many hours between scheduled ephemeral key rotations - each adds a fresh ephemeral key
    /// as the ring's new current version. 1 to <see cref="MaxEphemeralKeyRotationHours"/>. Unset keeps
    /// KeyRingBuilder's default of 24 hours. Applies only when EphemeralKeys is not empty. Can't be
    /// combined with DisableEphemeralKeyRotation. While rotation is on, the highest EphemeralKeys
    /// version must be above every KeyFiles version, or the first rotation would replace the key
    /// file as the current version.
    /// </summary>
    public int? EphemeralKeyRotationHours { get; set; }

    /// <summary>
    /// True turns scheduled ephemeral key rotation off: the ephemeral key built at startup stays
    /// current until the process restarts. Required when a KeyFiles version is above every
    /// EphemeralKeys version.
    /// </summary>
    public bool DisableEphemeralKeyRotation { get; set; }

    /// <summary>Largest EphemeralKeyRotationHours - the longest period a timer supports, in whole hours.</summary>
    public const int MaxEphemeralKeyRotationHours = 1193;

    /// <summary>
    /// How many hours a superseded ephemeral key stays registered for decryption after a rotation
    /// replaces it, before the ring disposes and removes it. 1 to
    /// <see cref="MaxEphemeralKeyRetentionHours"/>. Unset keeps KeyRingBuilder's default of 24
    /// hours. Applies only when EphemeralKeys is not empty and rotation is on.
    /// </summary>
    public int? EphemeralKeyRetentionHours { get; set; }

    /// <summary>
    /// Largest EphemeralKeyRetentionHours: ten years (87,600 hours), far beyond any process's lifetime. A larger value would be a typo, and past about 256
    /// million hours it doesn't fit a TimeSpan at all.
    /// </summary>
    public const int MaxEphemeralKeyRetentionHours = 87_600;

    /// <summary>
    /// Versions whose DEK the native library opens from a key file.
    /// </summary>
    public List<KeyFileOptions> KeyFiles { get; set; } = [];

    /// <summary>
    /// Versions whose key material is generated fresh in memory on first use and never persisted.
    /// </summary>
    public List<int> EphemeralKeys { get; set; } = [];
}
