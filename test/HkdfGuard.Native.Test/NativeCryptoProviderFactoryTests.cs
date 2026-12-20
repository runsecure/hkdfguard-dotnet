using System.Security.Cryptography;
using HkdfGuard.Abstractions;
using HkdfGuard.CryptoProvider.Managed;
using HkdfGuard.Native.Interop;
using HkdfGuard.Native.Test.TestHelpers;

namespace HkdfGuard.Native.Test;

/// <summary>
/// NativeCryptoProviderFactory (spec §6.1, §6.2, §8.5): argument checks, capabilities, the open
/// probe, the process-wide algorithm map and native ephemeral key creation.
/// </summary>
public class NativeCryptoProviderFactoryTests
{
    private const string Service = NativeTestKeys.Service;

    [Fact]
    public async Task OpenKeyFile_ProbesWithAnEmptyPlaintext_UnderTheOpenAad()
    {
        var native = new FakeNativeAead();
        var path = NativeTestKeys.UniquePath();

        using var provider = (NativeCryptoProvider)await new NativeCryptoProviderFactory(native)
            .OpenKeyFileAsync(Service, path, AeadAlgorithm.ChaCha20Poly1305);

        var probe = Assert.Single(native.Calls);
        Assert.True(probe.IsProbe);
        Assert.Equal((Service, path, AeadAlgorithm.ChaCha20Poly1305), (probe.Service, probe.KeyFilePath, probe.Algorithm));
        Assert.Equal(AeadValue.MinLength + 1, probe.OutputLength);
        Assert.Equal(path, provider.KeyFilePath);
    }

    [Theory]
    [InlineData(NativeStatus.FileNotFound, typeof(FileNotFoundException))]
    [InlineData(NativeStatus.FileOutsideRoots, typeof(UnauthorizedAccessException))]
    [InlineData(NativeStatus.FileMalformed, typeof(InvalidDataException))]
    [InlineData(NativeStatus.AlgorithmUnsupported, typeof(PlatformNotSupportedException))]
    [InlineData(NativeStatus.KekAccessDenied, typeof(CryptographicException))]
    public async Task AFailedProbe_FailsTheOpen_WithTheOpenPhasesException(NativeStatus status, Type expected)
    {
        var native = new FakeNativeAead { Intercept = _ => status };

        var ex = await Record.ExceptionAsync(async () =>
            await new NativeCryptoProviderFactory(native).OpenKeyFileAsync(Service, NativeTestKeys.UniquePath(), AeadAlgorithm.Aes256Gcm));

        Assert.IsType(expected, ex);
    }

    public static TheoryData<string, string, AeadAlgorithm, Type> BadArguments() => new()
    {
        { "", NativeTestKeys.UniquePath(), AeadAlgorithm.Aes256Gcm, typeof(ArgumentException) },
        { "bad service!", NativeTestKeys.UniquePath(), AeadAlgorithm.Aes256Gcm, typeof(ArgumentException) },
        { Service, "", AeadAlgorithm.Aes256Gcm, typeof(ArgumentException) },
        { Service, "keys/relative.key", AeadAlgorithm.Aes256Gcm, typeof(ArgumentException) },
        { Service, NativeTestKeys.UniquePath() + "\0x", AeadAlgorithm.Aes256Gcm, typeof(ArgumentException) },
        { Service, NativeTestKeys.UniquePath(), (AeadAlgorithm)99, typeof(ArgumentOutOfRangeException) },
    };

    [Theory]
    [MemberData(nameof(BadArguments))]
    public async Task OpenKeyFile_RefusesBadArguments_BeforeTheLibrary(string service, string path, AeadAlgorithm algorithm, Type expected)
    {
        var native = new FakeNativeAead();

        var ex = await Record.ExceptionAsync(async () => await new NativeCryptoProviderFactory(native).OpenKeyFileAsync(service, path, algorithm));

        Assert.IsType(expected, ex, exactMatch: false);
        Assert.Empty(native.Calls);
    }

    [Fact]
    public async Task OpenKeyFile_WithoutTheAeadGroup_IsNotSupported()
    {
        var native = new FakeNativeAead { Capabilities = NativeCapabilities.Secrets | NativeCapabilities.Wrapped };

        await Assert.ThrowsAsync<PlatformNotSupportedException>(async () =>
            await new NativeCryptoProviderFactory(native).OpenKeyFileAsync(Service, NativeTestKeys.UniquePath(), AeadAlgorithm.Aes256Gcm));
        Assert.Empty(native.Calls);
    }

    [Fact]
    public async Task OpenKeyFile_AlreadyCancelled_NeverReachesTheLibrary()
    {
        var native = new FakeNativeAead();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await new NativeCryptoProviderFactory(native).OpenKeyFileAsync(Service, NativeTestKeys.UniquePath(), AeadAlgorithm.Aes256Gcm,
                new CancellationToken(canceled: true)));
        Assert.Empty(native.Calls);
    }

    [Fact]
    public async Task AKeyFile_OpenedUnderTheOtherAlgorithm_IsRefused_EvenThroughAnotherFactory()
    {
        var path = NativeTestKeys.UniquePath();
        using var first = await new NativeCryptoProviderFactory(new FakeNativeAead()).OpenKeyFileAsync(Service, path, AeadAlgorithm.Aes256Gcm);
        var native = new FakeNativeAead();

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await new NativeCryptoProviderFactory(native).OpenKeyFileAsync(Service, path, AeadAlgorithm.ChaCha20Poly1305));

        Assert.Contains(path, ex.Message);
        Assert.Contains("Aes256Gcm", ex.Message);
        Assert.Empty(native.Calls);
    }

    [Fact]
    public async Task AKeyFile_OpenedAgainUnderTheSameAlgorithm_Succeeds()
    {
        var path = NativeTestKeys.UniquePath();
        var factory = new NativeCryptoProviderFactory(new FakeNativeAead());
        using var first = await factory.OpenKeyFileAsync(Service, path, AeadAlgorithm.ChaCha20Poly1305);

        using var second = await factory.OpenKeyFileAsync(Service, path, AeadAlgorithm.ChaCha20Poly1305);

        Assert.Equal(AeadAlgorithm.ChaCha20Poly1305, second.Algorithm);
    }

    [Fact]
    public async Task TheSameFile_UnderAnotherService_IsAnotherKey()
    {
        var path = NativeTestKeys.UniquePath();
        var factory = new NativeCryptoProviderFactory(new FakeNativeAead());
        using var first = await factory.OpenKeyFileAsync(Service, path, AeadAlgorithm.Aes256Gcm);

        using var second = await factory.OpenKeyFileAsync("other.service", path, AeadAlgorithm.ChaCha20Poly1305);

        Assert.Equal(AeadAlgorithm.ChaCha20Poly1305, second.Algorithm);
    }

    [Fact]
    public async Task AFailedOpen_RecordsNoAlgorithm()
    {
        var path = NativeTestKeys.UniquePath();
        var failing = new FakeNativeAead { Intercept = _ => NativeStatus.FileNotFound };
        await Assert.ThrowsAsync<FileNotFoundException>(async () =>
            await new NativeCryptoProviderFactory(failing).OpenKeyFileAsync(Service, path, AeadAlgorithm.Aes256Gcm));

        using var provider = await new NativeCryptoProviderFactory(new FakeNativeAead()).OpenKeyFileAsync(Service, path, AeadAlgorithm.ChaCha20Poly1305);

        Assert.Equal(AeadAlgorithm.ChaCha20Poly1305, provider.Algorithm);
    }

    [Fact]
    public async Task ConcurrentOpens_UnderBothAlgorithms_LeaveOneAlgorithmPerFile()
    {
        var path = NativeTestKeys.UniquePath();
        var factory = new NativeCryptoProviderFactory(new FakeNativeAead());

        var opens = Enumerable.Range(0, 32).Select(i => Task.Run(async () =>
        {
            try
            {
                return await factory.OpenKeyFileAsync(Service, path, i % 2 == 0 ? AeadAlgorithm.Aes256Gcm : AeadAlgorithm.ChaCha20Poly1305);
            }
            catch (InvalidOperationException)
            {
                return null;
            }
        })).ToList();
        var providers = (await Task.WhenAll(opens)).OfType<ICryptoProvider>().ToList();

        Assert.NotEmpty(providers);
        Assert.Single(providers.Select(p => p.Algorithm).Distinct());
        providers.ForEach(p => p.Dispose());
    }

    [Theory]
    [MemberData(nameof(NativeTestKeys.Algorithms), MemberType = typeof(NativeTestKeys))]
    public async Task CreateNativeEphemeral_WrapsADek_CopiesThePayloadToItsExactLength_AndProbesIt(AeadAlgorithm algorithm)
    {
        var native = new FakeNativeAead { PayloadLength = 97 };

        using var provider = (NativeCryptoProvider)await new NativeCryptoProviderFactory(native).CreateNativeEphemeralAsync(Service, algorithm);

        Assert.Collection(native.Calls,
            generate =>
            {
                Assert.Equal(NativeCallKind.GenerateAndWrapDek, generate.Kind);
                Assert.Equal(HkdfGuardNative.WrappedMaxLength, generate.OutputLength);
            },
            probe =>
            {
                Assert.True(probe.IsProbe);
                Assert.Equal(algorithm, probe.Algorithm);
                Assert.Equal(native.GeneratedPayloads.Single(), probe.Payload); // exactly 97 bytes
            });
        Assert.True(provider.IsWrapped);
        Assert.Null(provider.KeyFilePath);
    }

    [Theory]
    [InlineData(NativeStatus.KekNotFound, typeof(CryptographicException))]
    [InlineData(NativeStatus.SessionLimitReached, typeof(CryptographicException))]
    [InlineData(NativeStatus.NotSupported, typeof(PlatformNotSupportedException))]
    public async Task AFailedGenerate_FailsTheCreate(NativeStatus status, Type expected)
    {
        var native = new FakeNativeAead { Intercept = c => c.Kind == NativeCallKind.GenerateAndWrapDek ? status : null };

        var ex = await Record.ExceptionAsync(async () => await new NativeCryptoProviderFactory(native).CreateNativeEphemeralAsync(Service, AeadAlgorithm.Aes256Gcm));

        Assert.IsType(expected, ex);
        Assert.Single(native.Calls);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(HkdfGuardNative.WrappedMaxLength + 1)]
    public async Task APayloadLengthOutsideTheBuffer_IsRefused(int reported)
    {
        var native = new LyingGenerateNativeAead(reported);

        var ex = await Assert.ThrowsAsync<CryptographicException>(async () =>
            await new NativeCryptoProviderFactory(native).CreateNativeEphemeralAsync(Service, AeadAlgorithm.Aes256Gcm));

        Assert.Contains($"{reported} bytes", ex.Message);
    }

    private sealed class LyingGenerateNativeAead(int reported) : INativeAead
    {
        public NativeCapabilities Capabilities => NativeCapabilities.Aead | NativeCapabilities.Wrapped;
        public NativeStatus GenerateAndWrapDek(string service, Span<byte> payload, out int written)
        {
            written = reported;
            return NativeStatus.Ok;
        }

        public NativeStatus Encrypt(string service, string keyFilePath, AeadAlgorithm algorithm, ReadOnlySpan<byte> aad,
            ReadOnlySpan<byte> plaintext, Span<byte> value, out int written) => throw new NotSupportedException();
        public NativeStatus Decrypt(string service, string keyFilePath, AeadAlgorithm algorithm, ReadOnlySpan<byte> aad,
            ReadOnlySpan<byte> value, Span<byte> plaintext, out int written) => throw new NotSupportedException();
        public NativeStatus EncryptWrapped(string service, ReadOnlySpan<byte> payload, AeadAlgorithm algorithm, ReadOnlySpan<byte> aad,
            ReadOnlySpan<byte> plaintext, Span<byte> value, out int written) => throw new NotSupportedException();
        public NativeStatus DecryptWrapped(string service, ReadOnlySpan<byte> payload, AeadAlgorithm algorithm, ReadOnlySpan<byte> aad,
            ReadOnlySpan<byte> value, Span<byte> plaintext, out int written) => throw new NotSupportedException();
        public NativeStatus ReleaseWrappedKey(string service, ReadOnlySpan<byte> payload) => throw new NotSupportedException();
        public NativeStatus OpenSecretFile(string path, Span<byte> wrapped, out int written) => throw new NotSupportedException();
        public NativeStatus UnwrapSecret(string service, string secretName, ReadOnlySpan<byte> wrapped, Span<byte> secret, out int written)
            => throw new NotSupportedException();
        public string? Describe(NativeStatus status) => null;
    }

    [Fact]
    public async Task AFailedProbe_OfANativeEphemeralKey_ReleasesIt_AndFailsTheCreate()
    {
        var native = new FakeNativeAead { Intercept = c => c.IsProbe ? NativeStatus.MemoryProtectionFailed : null };

        var ex = await Assert.ThrowsAsync<CryptographicException>(async () =>
            await new NativeCryptoProviderFactory(native).CreateNativeEphemeralAsync(Service, AeadAlgorithm.Aes256Gcm));

        Assert.Contains(NativeErrors.PolicySetting("require_locked_memory", "SessionRequireLockedMemory"), ex.Message);
        Assert.Equal(1, native.CallCount(NativeCallKind.ReleaseWrappedKey));
    }

    [Fact]
    public async Task CreateNativeEphemeral_WithoutTheWrappedGroup_IsNotSupported()
    {
        var native = new FakeNativeAead { Capabilities = NativeCapabilities.Aead };

        await Assert.ThrowsAsync<PlatformNotSupportedException>(async () =>
            await new NativeCryptoProviderFactory(native).CreateNativeEphemeralAsync(Service, AeadAlgorithm.Aes256Gcm));
        Assert.Empty(native.Calls);
    }

    [Fact]
    public async Task CreateNativeEphemeral_RefusesBadArguments_AndCancellation_BeforeTheLibrary()
    {
        var native = new FakeNativeAead();
        var factory = new NativeCryptoProviderFactory(native);

        await Assert.ThrowsAnyAsync<ArgumentException>(async () => await factory.CreateNativeEphemeralAsync("", AeadAlgorithm.Aes256Gcm));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(async () => await factory.CreateNativeEphemeralAsync(Service, (AeadAlgorithm)0));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await factory.CreateNativeEphemeralAsync(Service, AeadAlgorithm.Aes256Gcm, new CancellationToken(canceled: true)));
        Assert.Empty(native.Calls);
    }

    [Theory]
    [MemberData(nameof(NativeTestKeys.Algorithms), MemberType = typeof(NativeTestKeys))]
    public void CreateEphemeral_IsAManagedKey_NeedingNoLibrary(AeadAlgorithm algorithm)
    {
        var native = new FakeNativeAead { Capabilities = NativeCapabilities.None };

        using var provider = new NativeCryptoProviderFactory(native).CreateEphemeral(algorithm);

        Assert.IsType<InMemoryCryptoProvider>(provider);
        Assert.Equal(algorithm, provider.Algorithm);
        Assert.Empty(native.Calls);
    }
}
