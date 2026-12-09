using System.Security.Cryptography;
using HkdfGuard.CryptoProvider.AesGcm256;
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
    public void ApplyTo_SetsServiceNameKeyRefreshIntervalAndMaxRefreshFailures()
    {
        var options = new HkdfGuardOptions
        {
            ServiceName = "my.service",
            KeyRefreshInterval = 60,
            MaxRefreshFailures = 3,
        };

        var builder = options.ApplyTo(new KeyRingBuilder());

        Assert.Equal("my.service", builder.ServiceName);
        Assert.Equal(60, builder.KeyRefreshInterval);
        Assert.Equal(3, builder.MaxRefreshFailures);
    }

    [Fact]
    public void ApplyTo_UnsetFields_LeavesBuilderDefaultsUntouched()
    {
        var builder = new HkdfGuardOptions().ApplyTo(new KeyRingBuilder());

        Assert.Null(builder.ServiceName);
        Assert.Null(builder.KeyRefreshInterval);
        Assert.Equal(KeyRingBuilder.DefaultMaxRefreshFailures, builder.MaxRefreshFailures);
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
    public void ApplyTo_KeyFileMaxAgeDays_SetsTheMaximumAge()
    {
        var builder = new HkdfGuardOptions { KeyFileMaxAgeDays = 30 }.ApplyTo(new KeyRingBuilder());

        Assert.Equal(30, builder.KeyFileMaxAgeDays);
    }

    [Fact]
    public void ApplyTo_KeyFileMaxAgeDaysUnset_KeepsTheDefault()
    {
        var builder = new HkdfGuardOptions().ApplyTo(new KeyRingBuilder());

        Assert.Equal(KeyRingBuilder.DefaultKeyFileMaxAgeDays, builder.KeyFileMaxAgeDays);
        Assert.Equal(365, builder.KeyFileMaxAgeDays);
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
    public void ApplyTo_FailOpenOnRefreshFailure_ClearsTheBuildersPolicy()
    {
        var builder = new HkdfGuardOptions { FailOpenOnRefreshFailure = true }.ApplyTo(new KeyRingBuilder());

        Assert.Null(builder.MaxRefreshFailures);
    }

    [Fact]
    public async Task ApplyTo_WithEphemeralKeys_RegistersEachOnBuild()
    {
        var options = new HkdfGuardOptions { EphemeralKeys = [1, 2] };

        var ring = await options.ApplyTo(new KeyRingBuilder())
            .WithKeyWrapper(new FakeKeyWrapper(RandomNumberGenerator.GetBytes(32)))
            .WithCryptoProviderFactory(new AesGcmCryptoProviderFactory())
            .WithKeyRefreshInterval(60)
            .BuildAsync();

        Assert.Equal(2, ring.CurrentVersion);
    }

    [Fact]
    public async Task ApplyTo_WithKeyFiles_RegistersEachOnBuild()
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(path, "wrapped"u8.ToArray());
            var options = new HkdfGuardOptions
            {
                KeyFiles = [new KeyFileOptions { Version = 1, Path = path }],
            };

            var ring = await options.ApplyTo(new KeyRingBuilder())
                .WithKeyWrapper(new FakeKeyWrapper(RandomNumberGenerator.GetBytes(32)))
                .WithCryptoProviderFactory(new AesGcmCryptoProviderFactory())
                .WithKeyRefreshInterval(60)
                .BuildAsync();

            Assert.Equal(1, ring.CurrentVersion);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task ApplyTo_WithKeyFilesAndEphemeralKeys_HighestVersionBecomesCurrent()
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(path, "wrapped"u8.ToArray());
            var options = new HkdfGuardOptions
            {
                KeyFiles = [new KeyFileOptions { Version = 1, Path = path }],
                EphemeralKeys = [2],
            };

            var ring = await options.ApplyTo(new KeyRingBuilder())
                .WithKeyWrapper(new FakeKeyWrapper(RandomNumberGenerator.GetBytes(32)))
                .WithCryptoProviderFactory(new AesGcmCryptoProviderFactory())
                .WithKeyRefreshInterval(60)
                .BuildAsync();

            Assert.Equal(2, ring.CurrentVersion);
        }
        finally
        {
            File.Delete(path);
        }
    }
    [Fact]
    public void ApplyTo_FailOpenWithAFailureLimit_IsRefused_RatherThanFailingOpen()
    {
        var builder = new KeyRingBuilder();
        var options = new HkdfGuardOptions { FailOpenOnRefreshFailure = true, MaxRefreshFailures = 3 };

        var ex = Assert.Throws<ArgumentException>(() => options.ApplyTo(builder));

        Assert.Equal("options", ex.ParamName);
        Assert.Contains("FailOpenOnRefreshFailure and MaxRefreshFailures", ex.Message);
        // Refused before anything was applied: the builder still fails closed.
        Assert.Equal(KeyRingBuilder.DefaultMaxRefreshFailures, builder.MaxRefreshFailures);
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
            FailOpenOnRefreshFailure = true,
            MaxRefreshFailures = 3,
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
