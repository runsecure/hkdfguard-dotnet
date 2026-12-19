using BenchmarkDotNet.Attributes;
using HkdfGuard.Abstractions;
using HkdfGuard.CryptoProvider.Managed;
using HkdfGuard.DataEncryptionKey;
using HkdfGuard.DataEncryptionKey.FormatProvider;

namespace HkdfGuard.Benchmarks;

/// <summary>
/// What a managed ephemeral key costs to bring up and tear down: generating the DEK into a pinned
/// buffer, building the session's first cipher (and, for ChaCha20-Poly1305, deriving K_chacha), and
/// zeroing everything on dispose. Paid at startup per ephemeral key, and again on every ephemeral
/// key rotation. BuildRing goes through KeyRingBuilder with one ephemeral key - the whole startup
/// path an application with no key file takes.
/// </summary>
[MemoryDiagnoser]
public class CryptoProviderLifecycleBenchmarks
{
    [Params(AeadAlgorithm.Aes256Gcm, AeadAlgorithm.ChaCha20Poly1305)]
    public AeadAlgorithm Algorithm { get; set; }

    private ManagedCryptoProviderFactory _factory = null!;

    [GlobalSetup]
    public void GlobalSetup() => _factory = new ManagedCryptoProviderFactory();

    [Benchmark]
    public async Task CreateAndDispose()
    {
        var provider = InMemoryCryptoProvider.Create(Algorithm);
        await provider.DisposeAsync();
    }

    [Benchmark]
    public async Task CreateEphemeralAndDispose()
    {
        var provider = _factory.CreateEphemeral(Algorithm);
        await provider.DisposeAsync();
    }

    [Benchmark]
    public async Task BuildRingAndDispose()
    {
        var ring = await new KeyRingBuilder()
            .WithServiceName("com.hkdfguard.benchmark")
            .WithCryptoProviderFactory(_factory)
            .WithFormatProvider(new DefaultFormatProvider())
            .WithEphemeralKey(1)
            .WithoutEphemeralKeyRotation()
            .BuildAsync();
        await ring.DisposeAsync();
    }
}
