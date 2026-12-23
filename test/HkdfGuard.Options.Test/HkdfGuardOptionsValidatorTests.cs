using HkdfGuard.Abstractions;
using HkdfGuard.DataEncryptionKey;

namespace HkdfGuard.Options.Test;

public class HkdfGuardOptionsValidatorTests
{
    private static HkdfGuardOptions ValidOptions()
        => new()
        {
            ServiceName = "my.service",
            EphemeralKeys = [1],
        };

    [Theory]
    [InlineData(".service", "can't start with '.'")]
    [InlineData("my..service", "can't contain '..'")]
    [InlineData("my-service", "U+002D")]
    public void Validate_ServiceNameBreakingARule_FailsWithTheReason(string serviceName, string reason)
    {
        var options = ValidOptions();
        options.ServiceName = serviceName;

        var result = new HkdfGuardOptionsValidator().Validate(null, options);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Failures!, f => f.StartsWith("ServiceName is invalid") && f.Contains(reason));
    }

    [Fact]
    public void Validate_ServiceNameOverTheLimit_Fails()
    {
        var options = ValidOptions();
        options.ServiceName = new string('a', 129);

        Assert.False(new HkdfGuardOptionsValidator().Validate(null, options).Succeeded);
    }

    [Fact]
    public void Validate_ValidOptions_Succeeds()
    {
        var result = new HkdfGuardOptionsValidator().Validate(null, ValidOptions());

        Assert.True(result.Succeeded);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void Validate_MissingServiceName_Fails(string? serviceName)
    {
        var options = ValidOptions();
        options.ServiceName = serviceName;

        var result = new HkdfGuardOptionsValidator().Validate(null, options);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Failures!, f => f.Contains("ServiceName"));
    }

    [Fact]
    public void Validate_OptionsWithNoRotationSetting_Succeed()
    {
        // Key rotation is a deployment concern: there is no rotation setting to validate.
        var result = new HkdfGuardOptionsValidator().Validate(null, ValidOptions());

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void Validate_NoKeyFilesOrEphemeralKeys_Fails()
    {
        var options = ValidOptions();
        options.EphemeralKeys = [];

        var result = new HkdfGuardOptionsValidator().Validate(null, options);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Failures!, f => f.Contains("key file or ephemeral key"));
    }

    [Fact]
    public void Validate_KeyFileWithoutPath_Fails()
    {
        var options = ValidOptions();
        options.EphemeralKeys = [];
        options.KeyFiles = [new KeyFileOptions { Version = 1, Path = "" }];

        var result = new HkdfGuardOptionsValidator().Validate(null, options);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Failures!, f => f.Contains("missing a path"));
    }

    [Fact]
    public void Validate_DuplicateVersionAcrossKeyFilesAndEphemeralKeys_Fails()
    {
        var options = ValidOptions();
        options.EphemeralKeys = [1];
        options.KeyFiles = [new KeyFileOptions { Version = 1, Path = "/tmp/dek.bin" }];

        var result = new HkdfGuardOptionsValidator().Validate(null, options);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Failures!, f => f.Contains("more than once"));
    }

    [Fact]
    public void Validate_KeyFileAboveEveryEphemeralVersionWithRotationOn_Fails()
    {
        var options = ValidOptions();
        options.EphemeralKeys = [1];
        options.KeyFiles = [new KeyFileOptions { Version = 10, Path = "/tmp/dek.bin" }];

        var result = new HkdfGuardOptionsValidator().Validate(null, options);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Failures!, f => f.StartsWith("KeyFiles version 10 is above every ephemeral version"));
    }

    [Fact]
    public void Validate_KeyFileAboveEveryEphemeralVersionWithRotationDisabled_Succeeds()
    {
        var options = ValidOptions();
        options.EphemeralKeys = [1];
        options.KeyFiles = [new KeyFileOptions { Version = 10, Path = "/tmp/dek.bin" }];
        options.DisableEphemeralKeyRotation = true;

        Assert.True(new HkdfGuardOptionsValidator().Validate(null, options).Succeeded);
    }

    [Fact]
    public void Validate_KeyFilesOnlyWithDefaultRotation_Succeeds()
    {
        var options = ValidOptions();
        options.EphemeralKeys = [];
        options.KeyFiles = [new KeyFileOptions { Version = 5, Path = "/tmp/dek.bin" }];

        Assert.True(new HkdfGuardOptionsValidator().Validate(null, options).Succeeded);
    }

    [Fact]
    public void Validate_UniqueVersionsAcrossKeyFilesAndEphemeralKeys_Succeeds()
    {
        var options = ValidOptions();
        options.EphemeralKeys = [2];
        options.KeyFiles = [new KeyFileOptions { Version = 1, Path = "/tmp/dek.bin" }];

        var result = new HkdfGuardOptionsValidator().Validate(null, options);

        Assert.True(result.Succeeded);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(24)]
    [InlineData(HkdfGuardOptions.MaxEphemeralKeyRotationHours)]
    public void Validate_EphemeralKeyRotationHoursInRange_Succeeds(int hours)
    {
        var options = ValidOptions();
        options.EphemeralKeyRotationHours = hours;

        Assert.True(new HkdfGuardOptionsValidator().Validate(null, options).Succeeded);
        options.ApplyTo(new KeyRingBuilder()); // and the builder accepts every hour the validator does
    }

    [Theory]
    [InlineData(1)]
    [InlineData(24)]
    [InlineData(24 * 365)]
    [InlineData(HkdfGuardOptions.MaxEphemeralKeyRetentionHours)]
    public void Validate_EphemeralKeyRetentionHoursInRange_Succeeds(int hours)
    {
        var options = ValidOptions();
        options.EphemeralKeyRetentionHours = hours;

        Assert.True(new HkdfGuardOptionsValidator().Validate(null, options).Succeeded);
        Assert.Equal(TimeSpan.FromHours(hours), options.ApplyTo(new KeyRingBuilder()).EphemeralKeyRetention);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(HkdfGuardOptions.MaxEphemeralKeyRetentionHours + 1)]
    [InlineData(int.MaxValue)] // past what a TimeSpan holds: refused here, never an OverflowException at startup
    public void Validate_EphemeralKeyRetentionHoursOutOfRange_Fails(int hours)
    {
        var options = ValidOptions();
        options.EphemeralKeyRetentionHours = hours;

        var result = new HkdfGuardOptionsValidator().Validate(null, options);

        Assert.True(result.Failed);
        Assert.Contains("EphemeralKeyRetentionHours must be between 1 and 87600.", result.Failures!);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(HkdfGuardOptions.MaxEphemeralKeyRotationHours + 1)]
    public void Validate_EphemeralKeyRotationHoursOutOfRange_Fails(int hours)
    {
        var options = ValidOptions();
        options.EphemeralKeyRotationHours = hours;

        var result = new HkdfGuardOptionsValidator().Validate(null, options);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Failures!, f => f.Contains("EphemeralKeyRotationHours"));
    }

    [Fact]
    public void Validate_DisableEphemeralKeyRotationWithHours_Fails()
    {
        var options = ValidOptions();
        options.DisableEphemeralKeyRotation = true;
        options.EphemeralKeyRotationHours = 12;

        var result = new HkdfGuardOptionsValidator().Validate(null, options);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Failures!, f => f.Contains("DisableEphemeralKeyRotation"));
    }

    [Fact]
    public void Validate_DisableEphemeralKeyRotationAlone_Succeeds()
    {
        var options = ValidOptions();
        options.DisableEphemeralKeyRotation = true;

        Assert.True(new HkdfGuardOptionsValidator().Validate(null, options).Succeeded);
    }

    [Fact]
    public void Validate_KeyFilesWithoutServiceName_Fails()
    {
        var options = ValidOptions();
        options.ServiceName = null;
        options.KeyFiles = [new KeyFileOptions { Version = 2, Path = "/tmp/dek.bin" }];

        var result = new HkdfGuardOptionsValidator().Validate(null, options);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Failures!, f => f.StartsWith("ServiceName is required with key files"));
    }

    [Fact]
    public void Validate_KnownAlgorithmsAndStorage_Succeed()
    {
        var options = ValidOptions();
        options.Algorithm = AeadAlgorithm.ChaCha20Poly1305;
        options.EphemeralKeyStorage = EphemeralKeyStorage.Native;
        options.KeyFiles = [new KeyFileOptions { Version = 0, Path = "/tmp/dek.bin", Algorithm = AeadAlgorithm.Aes256Gcm }];

        Assert.True(new HkdfGuardOptionsValidator().Validate(null, options).Succeeded);
    }

    [Fact]
    public void Validate_UnknownAlgorithmsOrStorage_Fail()
    {
        var options = ValidOptions();
        options.Algorithm = (AeadAlgorithm)3;
        options.EphemeralKeyStorage = (EphemeralKeyStorage)7;
        options.KeyFiles = [new KeyFileOptions { Version = 0, Path = "/tmp/dek.bin", Algorithm = (AeadAlgorithm)0 }];

        var result = new HkdfGuardOptionsValidator().Validate(null, options);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Failures!, f => f.StartsWith("Algorithm must be"));
        Assert.Contains(result.Failures!, f => f.StartsWith("EphemeralKeyStorage must be"));
        Assert.Contains(result.Failures!, f => f.StartsWith("KeyFiles version 0 has an unknown algorithm"));
    }

    [Fact]
    public void Validate_NativeEphemeralKeysWithoutServiceName_Fails()
    {
        var options = ValidOptions();
        options.ServiceName = null;
        options.EphemeralKeyStorage = EphemeralKeyStorage.Native;

        var result = new HkdfGuardOptionsValidator().Validate(null, options);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Failures!, f => f.StartsWith("ServiceName is required with native ephemeral keys"));
    }
}
