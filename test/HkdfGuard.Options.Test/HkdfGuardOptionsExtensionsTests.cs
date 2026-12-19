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
}
