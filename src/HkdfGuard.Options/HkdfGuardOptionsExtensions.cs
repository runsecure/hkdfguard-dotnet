using HkdfGuard.DataEncryptionKey;

namespace HkdfGuard.Options;

/// <summary>
/// Copies an HkdfGuardOptions instance - validated with HkdfGuardOptionsValidator, though ApplyTo
/// itself refuses settings that contradict each other - onto a KeyRingBuilder - ServiceName,
/// KeyRefreshInterval, MaxRefreshFailures/FailOpenOnRefreshFailure, the ephemeral key rotation schedule, the key-file maximum age, every registered KeyFile, and every registered
/// EphemeralKey. The caller still supplies WithKeyWrapper/WithCryptoProviderFactory/
/// WithFormatProvider and calls Build() themselves - those are behavior, not something
/// HkdfGuardOptions can carry as data.
/// </summary>
public static class HkdfGuardOptionsExtensions
{
    /// <exception cref="ArgumentNullException">options or builder is null</exception>
    /// <exception cref="ArgumentException">options sets two settings that contradict each other:
    /// FailOpenOnRefreshFailure with MaxRefreshFailures, or DisableEphemeralKeyRotation with
    /// EphemeralKeyRotationHours. Applied in turn the later one would win without a word - fail-open
    /// over a failure limit - so neither is applied. Everything else HkdfGuardOptionsValidator checks
    /// is KeyRingBuilder's to refuse, here or at Build.</exception>
    public static KeyRingBuilder ApplyTo(this HkdfGuardOptions options, KeyRingBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(builder);
        if (HkdfGuardOptionsValidator.Conflicts(options).FirstOrDefault() is { } conflict)
            throw new ArgumentException(conflict, nameof(options));

        if (options.ServiceName is not null)
            builder.WithServiceName(options.ServiceName);

        if (options.KeyRefreshInterval is { } keyRefreshInterval)
            builder.WithKeyRefreshInterval(keyRefreshInterval);

        if (options.MaxRefreshFailures is { } maxRefreshFailures)
            builder.WithMaxRefreshFailures(maxRefreshFailures);

        if (options.FailOpenOnRefreshFailure)
            builder.WithFailOpenOnRefreshFailure();

        if (options.EphemeralKeyRotationHours is { } rotationHours)
            builder.WithEphemeralKeyRotation(TimeSpan.FromHours(rotationHours));

        if (options.DisableEphemeralKeyRotation)
            builder.WithoutEphemeralKeyRotation();

        if (options.EphemeralKeyRetentionHours is { } retentionHours)
            builder.WithEphemeralKeyRetention(TimeSpan.FromHours(retentionHours));

        if (options.KeyFileMaxAgeDays is { } keyFileMaxAgeDays)
            builder.WithKeyFileMaxAgeDays(keyFileMaxAgeDays);

        foreach (var keyFile in options.KeyFiles)
            builder.WithKeyFile(keyFile.Version, keyFile.Path);

        foreach (var version in options.EphemeralKeys)
            builder.WithEphemeralKey(version);

        return builder;
    }
}
