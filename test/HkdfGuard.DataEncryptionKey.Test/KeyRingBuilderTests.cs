using HkdfGuard.Abstractions;
using HkdfGuard.CryptoProvider.Managed;
using HkdfGuard.DataEncryptionKey.Test.TestHelpers;

namespace HkdfGuard.DataEncryptionKey.Test;

/// <summary>
/// KeyRingBuilder hands every key file to the factory by service name and full path, and never
/// touches the file itself (spec D13): every key-file path here names a file that does not exist.
/// </summary>
public class KeyRingBuilderTests
{
    private const string Service = "my.service";

    // A path that is never created: the builder must not need the file to exist.
    private static string AbsentKeyFile(string name = "v1.key")
        => Path.Combine(Path.GetTempPath(), $"hkdfguard-absent-{Guid.NewGuid():N}", name);

    private static KeyRingBuilder ConfiguredBuilder(ICryptoProviderFactory factory) => new KeyRingBuilder()
        .WithServiceName(Service)
        .WithCryptoProviderFactory(factory);

    private static void AssertDisposed(ICryptoProvider provider)
        => Assert.Throws<ObjectDisposedException>(() => provider.Encrypt(new byte[] { 1 }, default, new byte[64]));

    [Fact]
    public void WithServiceName_SetsServiceName()
    {
        var builder = new KeyRingBuilder().WithServiceName("my.service");

        Assert.Equal("my.service", builder.ServiceName);
    }

    [Fact]
    public async Task Build_WithoutCryptoProviderFactory_Throws()
    {
        var builder = new KeyRingBuilder().WithEphemeralKey(1);

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() => builder.BuildAsync());
        Assert.Equal("A crypto provider factory is required - call WithCryptoProviderFactory first.", exception.Message);
    }

    [Fact]
    public async Task Build_WithoutKeyFilesOrEphemeralKeys_Throws()
    {
        var builder = new KeyRingBuilder().WithCryptoProviderFactory(new ManagedCryptoProviderFactory());

        await Assert.ThrowsAsync<InvalidOperationException>(() => builder.BuildAsync());
    }

    [Fact]
    public async Task Build_WithAKeyFileButNoServiceName_ThrowsBeforeOpeningAnything()
    {
        var factory = new RecordingCryptoProviderFactory();
        var builder = new KeyRingBuilder()
            .WithCryptoProviderFactory(factory)
            .WithKeyFile(1, AbsentKeyFile());

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() => builder.BuildAsync());

        Assert.Equal("A service name is required with key files - call WithServiceName first.", exception.Message);
        Assert.Empty(factory.OpenKeyFileCalls);
    }

    [Fact]
    public async Task Build_WithEphemeralKeysAlone_NeedsNoServiceName()
    {
        await using var ring = await new KeyRingBuilder()
            .WithCryptoProviderFactory(new ManagedCryptoProviderFactory())
            .WithEphemeralKey(1)
            .BuildAsync();

        Assert.Equal(1, ring.CurrentVersion);
    }

    [Fact]
    public async Task Build_HandsEachKeyFileToTheFactory_ByServiceNameAndFullPath_WithoutReadingIt()
    {
        var factory = new RecordingCryptoProviderFactory();
        var first = AbsentKeyFile("v1.key");
        var second = AbsentKeyFile("v2.key");

        await using var ring = await ConfiguredBuilder(factory)
            .WithKeyFile(2, second)
            .WithKeyFile(1, first)
            .BuildAsync();

        Assert.Equal(
            [(Service, first, AeadAlgorithm.Aes256Gcm), (Service, second, AeadAlgorithm.Aes256Gcm)],
            factory.OpenKeyFileCalls);
        Assert.Equal(2, ring.CurrentVersion);
        Assert.False(File.Exists(first));
        Assert.False(Directory.Exists(Path.GetDirectoryName(first)));
    }

    [Fact]
    public async Task Build_HandsTheFactoryAKeyFileInAFolderNoOneCanRead_WithoutTouchingIt()
    {
        if (OperatingSystem.IsWindows() || Environment.UserName == "root")
            return; // a mode-000 folder still lets root in; Windows has no such mode

        var directory = Directory.CreateTempSubdirectory("hkdfguard-unreadable-").FullName;
        try
        {
            File.SetUnixFileMode(directory, UnixFileMode.None);
            var path = Path.Combine(directory, "v1.key");
            var factory = new RecordingCryptoProviderFactory();

            await using var ring = await ConfiguredBuilder(factory).WithKeyFile(1, path).BuildAsync();

            Assert.Equal([(Service, path, AeadAlgorithm.Aes256Gcm)], factory.OpenKeyFileCalls);
        }
        finally
        {
            File.SetUnixFileMode(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task Build_PassesARelativeKeyFilePathAsItsFullPath()
    {
        var factory = new RecordingCryptoProviderFactory();
        var relative = Path.Combine("keys", "..", "keys", $"absent-{Guid.NewGuid():N}.key");

        await using var _ = await ConfiguredBuilder(factory).WithKeyFile(1, relative).BuildAsync();

        var call = Assert.Single(factory.OpenKeyFileCalls);
        Assert.True(Path.IsPathFullyQualified(call.KeyFilePath));
        Assert.Equal(Path.GetFullPath(relative), call.KeyFilePath);
        Assert.DoesNotContain("..", call.KeyFilePath);
    }

    [Fact]
    public async Task Build_WithTheSameKeyFileAtTwoVersions_ThrowsBeforeOpeningAnything()
    {
        var factory = new RecordingCryptoProviderFactory();
        var path = AbsentKeyFile();
        var sameFileOtherSpelling = Path.Combine(Path.GetDirectoryName(path)!, ".", Path.GetFileName(path));

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() => ConfiguredBuilder(factory)
            .WithKeyFile(1, path)
            .WithKeyFile(2, sameFileOtherSpelling)
            .BuildAsync());

        Assert.Equal($"Key file '{path}' is registered at versions 1 and 2; each key file holds one DEK and belongs at one version.", exception.Message);
        Assert.Empty(factory.OpenKeyFileCalls);
    }

    [Fact]
    public async Task Build_WithMultipleKeyFiles_HighestVersionBecomesCurrent()
    {
        await using var ring = await ConfiguredBuilder(new RecordingCryptoProviderFactory())
            .WithKeyFile(1, AbsentKeyFile("v1.key"))
            .WithKeyFile(2, AbsentKeyFile("v2.key"))
            .BuildAsync();

        Assert.Equal(2, ring.CurrentVersion);
    }

    [Fact]
    public async Task Build_AKeyFileOpensUnderItsDek_SoItReadsWhatThePipelineWrote()
    {
        var factory = new RecordingCryptoProviderFactory();
        var path = AbsentKeyFile();
        using var pipeline = new AesGcmPipelineDataProtector(new FormatProvider.DefaultFormatProvider(), keyVersion: 1);
        var formatted = pipeline.Encrypt("from-the-pipeline", "Database:Password");
        factory.KeyFileDeks[path] = Convert.FromBase64String(new string(pipeline.GetKeyAsBase64()));

        await using var ring = await ConfiguredBuilder(factory).WithKeyFile(1, path).BuildAsync();

        var protector = ring.CreateProtector(ProtectedConfigurationPurpose.For("Database:Password"));
        var result = new char[protector.GetMaxDecryptedLength(formatted)];
        Assert.Equal("from-the-pipeline", new string(result, 0, protector.Decrypt(formatted, result)));
    }

    [Fact]
    public async Task Build_WithEphemeralKey_RegistersAWorkingKeyFromCreateEphemeral()
    {
        var factory = new RecordingCryptoProviderFactory();

        await using var ring = await ConfiguredBuilder(factory).WithEphemeralKey(42).BuildAsync();

        Assert.Equal(42, ring.CurrentVersion);
        Assert.Equal([AeadAlgorithm.Aes256Gcm], factory.CreateEphemeralCalls);
        Assert.Empty(factory.CreateNativeEphemeralCalls);
        var key = ring.Get(42);
        var value = key.Encrypt("top secret"u8.ToArray());
        var result = new byte[AeadValue.GetMaxPlaintextLength(value.Length)];
        Assert.Equal("top secret"u8.ToArray(), result[..key.Decrypt(value, result)]);
    }

    [Fact]
    public async Task Build_WithKeyFileAndHigherVersionEphemeralKey_EphemeralBecomesCurrent()
    {
        await using var ring = await ConfiguredBuilder(new RecordingCryptoProviderFactory())
            .WithKeyFile(1, AbsentKeyFile())
            .WithEphemeralKey(2)
            .BuildAsync();

        Assert.Equal(2, ring.CurrentVersion);
    }

    [Fact]
    public async Task Build_UsesConfiguredFormatProvider()
    {
        var recordingFormatProvider = new RecordingFormatProvider();

        await using var ring = await ConfiguredBuilder(new ManagedCryptoProviderFactory())
            .WithEphemeralKey(1)
            .WithFormatProvider(recordingFormatProvider)
            .BuildAsync();

        ring.CreateProtector("purpose").Encrypt("hello".AsSpan());

        Assert.True(recordingFormatProvider.FormatCalled);
    }

    [Fact]
    public async Task Build_WhenAVersionIsRegisteredTwice_DisposesEveryProviderItCreated()
    {
        var factory = new RecordingCryptoProviderFactory();
        var builder = ConfiguredBuilder(factory)
            .WithKeyFile(1, AbsentKeyFile())
            .WithEphemeralKey(1);

        await Assert.ThrowsAsync<ArgumentException>(() => builder.BuildAsync());

        Assert.Equal(2, factory.CreatedProviders.Count);
        Assert.All(factory.CreatedProviders, AssertDisposed);
    }

    [Fact]
    public async Task Build_WhenTheFactoryRefusesAKeyFile_FailsWithItsReason_AndDisposesTheProvidersAlreadyCreated()
    {
        var factory = new RecordingCryptoProviderFactory();
        var refused = AbsentKeyFile("v2.key");
        var refusal = new UnauthorizedAccessException("another account could have replaced it");
        factory.OpenKeyFileErrors[refused] = refusal;

        var thrown = await Assert.ThrowsAsync<UnauthorizedAccessException>(() => ConfiguredBuilder(factory)
            .WithKeyFile(1, AbsentKeyFile("v1.key"))
            .WithKeyFile(2, refused)
            .BuildAsync());

        Assert.Same(refusal, thrown);
        AssertDisposed(Assert.Single(factory.CreatedProviders));
    }

    [Fact]
    public async Task Build_WithAKeyFileAboveEveryEphemeralVersionAndRotationOn_ThrowsBeforeOpeningAnyKeyFile()
    {
        var factory = new RecordingCryptoProviderFactory();

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() => ConfiguredBuilder(factory)
            .WithKeyFile(10, AbsentKeyFile())
            .WithEphemeralKey(1)
            .BuildAsync());

        Assert.StartsWith("Key file version 10 is above every ephemeral version", exception.Message);
        Assert.Empty(factory.OpenKeyFileCalls);
        Assert.Empty(factory.CreatedProviders);
    }

    [Fact]
    public async Task Build_WithAKeyFileAboveEveryEphemeralVersionAndRotationOff_KeepsTheKeyFileCurrent()
    {
        await using var ring = await ConfiguredBuilder(new RecordingCryptoProviderFactory())
            .WithKeyFile(10, AbsentKeyFile())
            .WithEphemeralKey(1)
            .WithoutEphemeralKeyRotation()
            .BuildAsync();

        Assert.Equal(10, ring.CurrentVersion);
        Assert.Null(ring.EphemeralKeyRotationInterval);
    }

    [Fact]
    public async Task Build_TheBuiltRingOwnsItsProviders()
    {
        var factory = new RecordingCryptoProviderFactory();
        var ring = await ConfiguredBuilder(factory).WithEphemeralKey(1).BuildAsync();

        ring.Dispose();

        AssertDisposed(Assert.Single(factory.CreatedProviders));
    }

    [Fact]
    public async Task BuildAsync_ProducesAWorkingRingFromKeyFilesAndEphemeralKeys()
    {
        using var ring = await ConfiguredBuilder(new RecordingCryptoProviderFactory())
            .WithKeyFile(1, AbsentKeyFile())
            .WithEphemeralKey(2)
            .BuildAsync();

        Assert.Equal(2, ring.CurrentVersion);
        var protector = ring.CreateProtector("purpose");
        var formatted = protector.Encrypt("hello".AsSpan());
        Span<char> result = new char[16];
        Assert.Equal("hello", new string(result[..protector.Decrypt(formatted, result)]));
    }

    [Fact]
    public async Task BuildAsync_WhenAlreadyCancelled_CreatesNothing()
    {
        var factory = new RecordingCryptoProviderFactory();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            ConfiguredBuilder(factory).WithKeyFile(1, AbsentKeyFile()).BuildAsync(new CancellationToken(true)));

        Assert.Empty(factory.CreatedProviders);
    }

    [Fact]
    public async Task BuildAsync_CancelledPartway_DisposesWhatItAlreadyCreated()
    {
        using var cts = new CancellationTokenSource();
        var factory = new RecordingCryptoProviderFactory { AfterEachCreate = cts.Cancel };

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            ConfiguredBuilder(factory).WithKeyFile(1, AbsentKeyFile("v1.key")).WithKeyFile(2, AbsentKeyFile("v2.key")).BuildAsync(cts.Token));

        AssertDisposed(Assert.Single(factory.CreatedProviders));
    }

    // --- Algorithms (D7) and ephemeral key storage (§8.5) ----------------------------------------

    [Fact]
    public void Algorithm_DefaultsToAes256Gcm_AndWithAlgorithmSetsIt()
    {
        var builder = new KeyRingBuilder();
        Assert.Equal(AeadAlgorithm.Aes256Gcm, builder.Algorithm);

        Assert.Same(builder, builder.WithAlgorithm(AeadAlgorithm.ChaCha20Poly1305));
        Assert.Equal(AeadAlgorithm.ChaCha20Poly1305, builder.Algorithm);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(3)]
    public void AnUnknownAlgorithm_IsRefusedEverywhereItCanBeGiven(int algorithm)
    {
        var unknown = (AeadAlgorithm)algorithm;
        var builder = new KeyRingBuilder();

        Assert.Throws<ArgumentOutOfRangeException>(() => builder.WithAlgorithm(unknown));
        Assert.Throws<ArgumentOutOfRangeException>(() => builder.WithKeyFile(1, "v1.key", unknown));
        Assert.Throws<ArgumentOutOfRangeException>(() => builder.WithEphemeralKey(1, unknown));
        Assert.Equal(AeadAlgorithm.Aes256Gcm, builder.Algorithm);
    }

    [Fact]
    public async Task EachKey_GetsItsOwnAlgorithm_OrTheRingsDefault()
    {
        var factory = new RecordingCryptoProviderFactory();
        var v1 = AbsentKeyFile("v1.key");
        var v2 = AbsentKeyFile("v2.key");

        await using var ring = await ConfiguredBuilder(factory)
            .WithAlgorithm(AeadAlgorithm.ChaCha20Poly1305)
            .WithKeyFile(1, v1)
            .WithKeyFile(2, v2, AeadAlgorithm.Aes256Gcm)
            .WithEphemeralKey(3)
            .WithEphemeralKey(4, AeadAlgorithm.Aes256Gcm)
            .BuildAsync();

        Assert.Equal([(Service, v1, AeadAlgorithm.ChaCha20Poly1305), (Service, v2, AeadAlgorithm.Aes256Gcm)], factory.OpenKeyFileCalls);
        Assert.Equal([AeadAlgorithm.ChaCha20Poly1305, AeadAlgorithm.Aes256Gcm], factory.CreateEphemeralCalls);
        Assert.Equal(AeadAlgorithm.ChaCha20Poly1305, ring.Get(1).Algorithm);
        Assert.Equal(AeadAlgorithm.Aes256Gcm, ring.Get(2).Algorithm);
        Assert.Equal(AeadAlgorithm.ChaCha20Poly1305, ring.Get(3).Algorithm);
        Assert.Equal(AeadAlgorithm.Aes256Gcm, ring.Get(4).Algorithm);
    }

    [Fact]
    public async Task ValuesUnderKeysOfDifferentAlgorithms_AllDecrypt_ByTheirVersion()
    {
        var factory = new RecordingCryptoProviderFactory();
        await using var ring = await ConfiguredBuilder(factory)
            .WithEphemeralKey(1, AeadAlgorithm.ChaCha20Poly1305)
            .WithoutEphemeralKeyRotation()
            .BuildAsync();
        var protector = ring.CreateProtector("mixed");
        var underChaCha = protector.Encrypt("chacha");
        ring.Add(2, new DataEncryptionKey(CryptoProvider.Managed.InMemoryCryptoProvider.Create(AeadAlgorithm.Aes256Gcm)));
        var underAes = protector.Encrypt("aes");

        var result = new char[64];
        Assert.Equal("chacha", new string(result, 0, protector.Decrypt(underChaCha, result)));
        Assert.Equal("aes", new string(result, 0, protector.Decrypt(underAes, result)));
    }

    [Fact]
    public void EphemeralKeyStorage_DefaultsToManaged_AndAnUnknownOneIsRefused()
    {
        var builder = new KeyRingBuilder();
        Assert.Equal(EphemeralKeyStorage.Managed, builder.EphemeralKeyStorage);

        Assert.Same(builder, builder.WithEphemeralKeyStorage(EphemeralKeyStorage.Native));
        Assert.Equal(EphemeralKeyStorage.Native, builder.EphemeralKeyStorage);
        Assert.Throws<ArgumentOutOfRangeException>(() => builder.WithEphemeralKeyStorage((EphemeralKeyStorage)2));
    }

    [Fact]
    public async Task NativeEphemeralKeys_AreCreatedByTheNativePath_WithTheServiceNameAndAlgorithm()
    {
        var factory = new RecordingCryptoProviderFactory();

        await using var ring = await ConfiguredBuilder(factory)
            .WithEphemeralKeyStorage(EphemeralKeyStorage.Native)
            .WithEphemeralKey(1, AeadAlgorithm.ChaCha20Poly1305)
            .WithEphemeralKey(2)
            .BuildAsync();

        Assert.Equal([(Service, AeadAlgorithm.ChaCha20Poly1305), (Service, AeadAlgorithm.Aes256Gcm)], factory.CreateNativeEphemeralCalls);
        Assert.Empty(factory.CreateEphemeralCalls);
        Assert.Equal(2, ring.CurrentVersion);
    }

    [Fact]
    public async Task NativeEphemeralKeys_WithoutAServiceName_AreRefusedBeforeCreatingAnything()
    {
        var factory = new RecordingCryptoProviderFactory();

        var exception = await Assert.ThrowsAsync<InvalidOperationException>(() => new KeyRingBuilder()
            .WithCryptoProviderFactory(factory)
            .WithEphemeralKeyStorage(EphemeralKeyStorage.Native)
            .WithEphemeralKey(1)
            .BuildAsync());

        Assert.Equal("A service name is required with native ephemeral keys - call WithServiceName first.", exception.Message);
        Assert.Empty(factory.CreatedProviders);
    }

    [Fact]
    public async Task NativeEphemeralKeys_FromTheManagedFactory_AreNotSupported_AndNeverFallBack()
    {
        await Assert.ThrowsAsync<PlatformNotSupportedException>(() => ConfiguredBuilder(new ManagedCryptoProviderFactory())
            .WithEphemeralKeyStorage(EphemeralKeyStorage.Native)
            .WithEphemeralKey(1)
            .BuildAsync());
    }
}
