using HkdfGuard.Abstractions;
using HkdfGuard.DataEncryptionKey;
using Microsoft.Extensions.Options;

namespace HkdfGuard.Options;

/// <summary>
/// Validates an HkdfGuardOptions instance against the same constraints KeyRingBuilder itself
/// enforces (EphemeralKeyRotationHours 1-1193, EphemeralKeyRetentionHours 1-87600, at least one key
/// source, a service name with any key file or native ephemeral key, known algorithms and storage), plus what
/// ApplyTo needs to hold before it ever touches a KeyRingBuilder - a valid ServiceName (see ServiceNames), every
/// KeyFile having a path, and version numbers that don't collide across KeyFiles/EphemeralKeys
/// (KeyRing.Add throws on a duplicate version at Build time; catching it here up front gives a
/// much clearer failure, at options-bind time, than deep inside Build). Like KeyRingBuilder, it
/// refuses a key file above every ephemeral version while ephemeral key rotation is on.
/// </summary>
public sealed class HkdfGuardOptionsValidator : IValidateOptions<HkdfGuardOptions>
{
    // Settings that contradict each other. ApplyTo refuses these too: applied one after the other,
    // the later would silently win.
    internal static IEnumerable<string> Conflicts(HkdfGuardOptions options)
    {
        if (options.DisableEphemeralKeyRotation && options.EphemeralKeyRotationHours is not null)
            yield return "DisableEphemeralKeyRotation and EphemeralKeyRotationHours can't both be set: one turns rotation off, the other schedules it.";
    }

    public ValidateOptionsResult Validate(string? name, HkdfGuardOptions options)
    {
        var failures = new List<string>();

        if (ServiceNames.GetProblem(options.ServiceName) is { } serviceNameProblem)
            failures.Add($"ServiceName is invalid: {serviceNameProblem}");

        if (options.EphemeralKeyRotationHours is < 1 or > HkdfGuardOptions.MaxEphemeralKeyRotationHours)
            failures.Add($"EphemeralKeyRotationHours must be between 1 and {HkdfGuardOptions.MaxEphemeralKeyRotationHours}.");

        if (options.EphemeralKeyRetentionHours is < 1 or > HkdfGuardOptions.MaxEphemeralKeyRetentionHours)
            failures.Add($"EphemeralKeyRetentionHours must be between 1 and {HkdfGuardOptions.MaxEphemeralKeyRetentionHours}.");

        failures.AddRange(Conflicts(options));

        if (options.KeyFiles.Count == 0 && options.EphemeralKeys.Count == 0)
            failures.Add("At least one key file or ephemeral key is required.");

        if (options.KeyFiles.Count > 0 && options.ServiceName is null)
            failures.Add("ServiceName is required with key files: it names the KEK they are wrapped under.");

        if (options.Algorithm is { } algorithm && !Enum.IsDefined(algorithm))
            failures.Add($"Algorithm must be {nameof(AeadAlgorithm.Aes256Gcm)} or {nameof(AeadAlgorithm.ChaCha20Poly1305)}.");

        if (options.EphemeralKeyStorage is { } storage && !Enum.IsDefined(storage))
            failures.Add($"EphemeralKeyStorage must be {nameof(EphemeralKeyStorage.Managed)} or {nameof(EphemeralKeyStorage.Native)}.");

        if (options.EphemeralKeyStorage == EphemeralKeyStorage.Native && options.EphemeralKeys.Count > 0 && options.ServiceName is null)
            failures.Add("ServiceName is required with native ephemeral keys: it names the KEK they are wrapped under.");

        // ReSharper disable once ForeachCanBeConvertedToQueryUsingAnotherGetEnumerator
        foreach (var keyFile in options.KeyFiles)
        {
            if (string.IsNullOrWhiteSpace(keyFile.Path))
                failures.Add($"KeyFiles version {keyFile.Version} is missing a path.");
            if (keyFile.Algorithm is { } keyAlgorithm && !Enum.IsDefined(keyAlgorithm))
                failures.Add($"KeyFiles version {keyFile.Version} has an unknown algorithm; it must be {nameof(AeadAlgorithm.Aes256Gcm)} or {nameof(AeadAlgorithm.ChaCha20Poly1305)}.");
        }

        var duplicateVersions = options.KeyFiles.Select(k => k.Version)
            .Concat(options.EphemeralKeys)
            .GroupBy(version => version)
            .Where(group => group.Count() > 1)
            .Select(group => group.Key);

        foreach (var version in duplicateVersions)
            failures.Add($"Version {version} is registered more than once across KeyFiles/EphemeralKeys.");

        // Each rotation adds its key at CurrentVersion + 1, so the first one would take over from a
        // key file above every ephemeral version - KeyRingBuilder refuses that layout at Build.
        if (!options.DisableEphemeralKeyRotation && options.EphemeralKeys.Count > 0 && options.KeyFiles.Count > 0)
        {
            var highestKeyFile = options.KeyFiles.Max(k => k.Version);
            if (highestKeyFile > options.EphemeralKeys.Max())
                failures.Add($"KeyFiles version {highestKeyFile} is above every ephemeral version, so the first scheduled rotation would replace it as the current version and new values would be encrypted under a key that does not survive a restart. Register an ephemeral key at a version above every key file, or set DisableEphemeralKeyRotation.");
        }

        return failures.Count == 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(failures);
    }
}
