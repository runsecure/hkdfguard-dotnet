using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using HkdfGuard.Abstractions;
using HkdfGuard.Benchmarks.Infrastructure;

namespace HkdfGuard.Benchmarks;

/// <summary>
/// The managed sessions (AES-256-GCM and ChaCha20-Poly1305) through InMemoryCryptoProvider - the
/// raw cipher cost under every higher-level operation, plus the value form's base64 encode and
/// strict decode, which the managed provider pays itself (spec §14.5). The key is bound once at
/// construction; Encrypt's plaintext argument is zeroed as a side effect, so it is refreshed from a
/// pristine template before every invocation. PayloadSize spans a small secret (64 bytes), a
/// typical config blob (4 KiB) and a larger payload (1 MiB) to show per-call overhead against
/// per-byte throughput. The *WithAad variants pass the ~40-byte name-binding AAD every cache and
/// protector uses, so its authentication cost shows against the plain call.
/// </summary>
[MemoryDiagnoser]
public class ManagedCryptoProviderBenchmarks
{
    [Params(64, 4096, 1_048_576)]
    public int PayloadSize { get; set; }

    [Params(AeadAlgorithm.Aes256Gcm, AeadAlgorithm.ChaCha20Poly1305)]
    public AeadAlgorithm Algorithm { get; set; }

    private ICryptoProvider _provider = null!;
    private byte[] _plaintextTemplate = null!;
    private byte[] _plaintextScratch = null!;
    private byte[] _encryptResult = null!;
    private byte[] _value = null!;
    private byte[] _valueWithAad = null!;
    private byte[] _decryptResult = null!;
    private byte[] _aad = null!;

    [GlobalSetup]
    public void GlobalSetup()
    {
        _provider = BenchmarkKeys.CreateProvider(algorithm: Algorithm);
        _plaintextTemplate = RandomNumberGenerator.GetBytes(PayloadSize);
        _plaintextScratch = new byte[PayloadSize];
        _encryptResult = new byte[_provider.GetValueBufferLength(PayloadSize)];
        // The shape ProtectedCacheBase binds an entry to: its prefix plus the upper-cased name.
        _aad = ProtectedCacheBase.AadFor("ConnectionStrings:Primary");

        // Values to decrypt repeatedly - Decrypt doesn't modify its value argument.
        _value = new byte[_encryptResult.Length];
        _provider.Encrypt((byte[])_plaintextTemplate.Clone(), default, _value);
        _valueWithAad = new byte[_encryptResult.Length];
        _provider.Encrypt((byte[])_plaintextTemplate.Clone(), _aad, _valueWithAad);
        _decryptResult = new byte[_provider.GetMaxPlaintextLength(_value.Length)];
    }

    [Benchmark]
    public int Encrypt()
    {
        _plaintextTemplate.CopyTo(_plaintextScratch, 0);
        return _provider.Encrypt(_plaintextScratch, default, _encryptResult);
    }

    [Benchmark]
    public int Decrypt()
        => _provider.Decrypt(_value, default, _decryptResult);

    [Benchmark]
    public int EncryptWithAad()
    {
        _plaintextTemplate.CopyTo(_plaintextScratch, 0);
        return _provider.Encrypt(_plaintextScratch, _aad, _encryptResult);
    }

    [Benchmark]
    public int DecryptWithAad()
        => _provider.Decrypt(_valueWithAad, _aad, _decryptResult);

    [GlobalCleanup]
    public async Task GlobalCleanup() => await _provider.DisposeAsync();
}
