using HkdfGuard.Abstractions;
using HkdfGuard.CryptoProvider.Managed;
using HkdfGuard.DataEncryptionKey;
using HkdfGuard.Options.Test.TestHelpers;

namespace HkdfGuard.Options.Test;

public class HkdfGuardOptionsExtensionsTests
{
    [Fact]
    public void ApplyTo_ReturnsSameBuilderForChaining()
    {
        var builder = new KeyRingBuilder();
        var options = new HkdfGuardOptions();

        var returned = options.ApplyTo(builder);

        Assert.Same(builder, returned);
    }

    [Fact]
    public void ApplyTo_SetsServiceName()
    {
        var builder = new HkdfGuardOptions { ServiceName = "my.service" }.ApplyTo(new KeyRingBuilder());

        Assert.Equal("my.service", builder.ServiceName);
    }

    [Fact]
    public void ApplyTo_UnsetFields_LeavesBuilderDefaultsUntouched()
    {
        var builder = new HkdfGuardOptions().ApplyTo(new KeyRingBuilder());

        Assert.Null(builder.ServiceName);
    }

    [Fact]
    public void ApplyTo_EphemeralKeyRotationHours_SetsTheInterval()
    {
        var builder = new HkdfGuardOptions { EphemeralKeyRotationHours = 6 }.ApplyTo(new KeyRingBuilder());

        Assert.Equal(TimeSpan.FromHours(6), builder.EphemeralKeyRotationInterval);
    }

    [Fact]
    public void ApplyTo_RotationUnset_KeepsTheTwentyFourHourDefault()
    {
        var builder = new HkdfGuardOptions().ApplyTo(new KeyRingBuilder());

        Assert.Equal(TimeSpan.FromHours(24), builder.EphemeralKeyRotationInterval);
    }

    [Fact]
    public void ApplyTo_EphemeralKeyRetentionHours_SetsTheRetention()
    {
        var builder = new HkdfGuardOptions { EphemeralKeyRetentionHours = 48 }.ApplyTo(new KeyRingBuilder());

        Assert.Equal(TimeSpan.FromHours(48), builder.EphemeralKeyRetention);
    }

    [Fact]
    public void ApplyTo_RetentionUnset_KeepsTheTwentyFourHourDefault()
    {
        var builder = new HkdfGuardOptions().ApplyTo(new KeyRingBuilder());

        Assert.Equal(KeyRingBuilder.DefaultEphemeralKeyRetention, builder.EphemeralKeyRetention);
    }

    [Fact]
    public void ApplyTo_DisableEphemeralKeyRotation_TurnsItOff()
    {
        var builder = new HkdfGuardOptions { DisableEphemeralKeyRotation = true }.ApplyTo(new KeyRingBuilder());

        Assert.Null(builder.EphemeralKeyRotationInterval);
    }

    [Fact]
    public async Task ApplyTo_WithEphemeralKeys_RegistersEachOnBuild()
    {
        var options = new HkdfGuardOptions { EphemeralKeys = [1, 2] };

        var ring = await options.ApplyTo(new KeyRingBuilder())
            .WithCryptoProviderFactory(new ManagedCryptoProviderFactory())
            .BuildAsync();

        Assert.Equal(2, ring.CurrentVersion);
    }

    [Fact]
    public async Task ApplyTo_WithKeyFiles_RegistersEachOnBuild()
    {
        // Key files are the factory's to open: the path is handed over, full, and never read here.
        var path = Path.Combine(Path.GetTempPath(), $"hkdfguard-{Guid.NewGuid():N}", "v1.key");
        var factory = new RecordingCryptoProviderFactory();
        var options = new HkdfGuardOptions
        {
            ServiceName = "my.service",
            KeyFiles = [new KeyFileOptions { Version = 1, Path = path }],
        };

        await using var ring = await options.ApplyTo(new KeyRingBuilder())
            .WithCryptoProviderFactory(factory)
            .BuildAsync();

        Assert.Equal(1, ring.CurrentVersion);
        Assert.Equal(("my.service", path, HkdfGuard.Abstractions.AeadAlgorithm.Aes256Gcm), Assert.Single(factory.OpenKeyFileCalls));
    }

    [Fact]
    public async Task ApplyTo_WithKeyFilesAndEphemeralKeys_HighestVersionBecomesCurrent()
    {
        // Key files are the factory's to open: the path is handed over, full, and never read here.
        var path = Path.Combine(Path.GetTempPath(), $"hkdfguard-{Guid.NewGuid():N}", "v1.key");
        var factory = new RecordingCryptoProviderFactory();
        var options = new HkdfGuardOptions
        {
            ServiceName = "my.service",
            KeyFiles = [new KeyFileOptions { Version = 1, Path = path }],
            EphemeralKeys = [2],
        };

        await using var ring = await options.ApplyTo(new KeyRingBuilder())
            .WithCryptoProviderFactory(factory)
            .BuildAsync();

        Assert.Equal(2, ring.CurrentVersion);
        Assert.Equal(("my.service", path, HkdfGuard.Abstractions.AeadAlgorithm.Aes256Gcm), Assert.Single(factory.OpenKeyFileCalls));
    }

    [Fact]
    public void ApplyTo_RotationBothDisabledAndScheduled_IsRefused()
    {
        var options = new HkdfGuardOptions { DisableEphemeralKeyRotation = true, EphemeralKeyRotationHours = 6 };

        var ex = Assert.Throws<ArgumentException>(() => options.ApplyTo(new KeyRingBuilder()));

        Assert.Equal("options", ex.ParamName);
        Assert.Contains("DisableEphemeralKeyRotation and EphemeralKeyRotationHours", ex.Message);
    }

    [Fact]
    public void ApplyTo_RefusesWhatTheValidatorCallsAConflict_WordForWord()
    {
        var options = new HkdfGuardOptions
        {
            ServiceName = "svc",
            EphemeralKeys = [1],
            DisableEphemeralKeyRotation = true,
            EphemeralKeyRotationHours = 6,
        };

        var validation = new HkdfGuardOptionsValidator().Validate(null, options);
        var ex = Assert.Throws<ArgumentException>(() => options.ApplyTo(new KeyRingBuilder()));

        Assert.StartsWith(Assert.Single(validation.Failures!), ex.Message);
    }

    [Fact]
    public void ApplyTo_WithANullOptionsOrBuilder_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => ((HkdfGuardOptions)null!).ApplyTo(new KeyRingBuilder()));
        Assert.Throws<ArgumentNullException>(() => new HkdfGuardOptions().ApplyTo(null!));
    }

    [Fact]
    public void ApplyTo_SetsTheAlgorithmAndEphemeralKeyStorage_AndLeavesThemWhenUnset()
    {
        var set = new HkdfGuardOptions { Algorithm = AeadAlgorithm.ChaCha20Poly1305, EphemeralKeyStorage = EphemeralKeyStorage.Native }
            .ApplyTo(new KeyRingBuilder());
        var unset = new HkdfGuardOptions().ApplyTo(new KeyRingBuilder());

        Assert.Equal(AeadAlgorithm.ChaCha20Poly1305, set.Algorithm);
        Assert.Equal(EphemeralKeyStorage.Native, set.EphemeralKeyStorage);
        Assert.Equal(AeadAlgorithm.Aes256Gcm, unset.Algorithm);
        Assert.Equal(EphemeralKeyStorage.Managed, unset.EphemeralKeyStorage);
    }

    [Fact]
    public async Task ApplyTo_GivesEachKeyFileItsAlgorithm_OrTheDefault_AndUsesTheNativePathForEphemeralKeys()
    {
        var v1 = Path.Combine(Path.GetTempPath(), $"hkdfguard-{Guid.NewGuid():N}", "v1.key");
        var v2 = Path.Combine(Path.GetTempPath(), $"hkdfguard-{Guid.NewGuid():N}", "v2.key");
        var factory = new RecordingCryptoProviderFactory();
        var options = new HkdfGuardOptions
        {
            ServiceName = "my.service",
            Algorithm = AeadAlgorithm.ChaCha20Poly1305,
            EphemeralKeyStorage = EphemeralKeyStorage.Native,
            KeyFiles =
            [
                new KeyFileOptions { Version = 1, Path = v1 },
                new KeyFileOptions { Version = 2, Path = v2, Algorithm = AeadAlgorithm.Aes256Gcm },
            ],
            EphemeralKeys = [3],
        };

        await using var ring = await options.ApplyTo(new KeyRingBuilder()).WithCryptoProviderFactory(factory).BuildAsync();

        Assert.Equal([("my.service", v1, AeadAlgorithm.ChaCha20Poly1305), ("my.service", v2, AeadAlgorithm.Aes256Gcm)], factory.OpenKeyFileCalls);
        Assert.Equal([("my.service", AeadAlgorithm.ChaCha20Poly1305)], factory.CreateNativeEphemeralCalls);
        Assert.Empty(factory.CreateEphemeralCalls);
    }
}
