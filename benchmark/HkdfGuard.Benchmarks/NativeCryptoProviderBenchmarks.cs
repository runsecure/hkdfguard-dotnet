using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using HkdfGuard.Abstractions;
using HkdfGuard.Benchmarks.Infrastructure;
using HkdfGuard.DataEncryptionKey;

namespace HkdfGuard.Benchmarks;

/// <summary>
/// NativeCryptoProvider single-threaded (spec §14.5): the native library's AEAD over a key file and
/// over a native ephemeral key, in the value form it writes itself - set beside
/// ManagedCryptoProviderBenchmarks, which pays its base64 in managed code. Plus the DataProtector
/// round trip over each, to compare with DataProtectorBenchmarks and with the previous release.
/// Needs the native library and a provisioned service: see NativeBenchmarkKeys.
/// </summary>
[MemoryDiagnoser]
public class NativeCryptoProviderBenchmarks
{
    [Params(32, 1024, 65_536)]
    public int PayloadSize { get; set; }

    [Params(AeadAlgorithm.Aes256Gcm, AeadAlgorithm.ChaCha20Poly1305)]
    public AeadAlgorithm Algorithm { get; set; }

    [Params(NativeKeyStorage.KeyFile, NativeKeyStorage.NativeEphemeral)]
    public NativeKeyStorage Storage { get; set; }

    private NativeBenchmarkKeys _keys = null!;
    private ICryptoProvider _provider = null!;
    private KeyRing _ring = null!;
    private IDataProtector _protector = null!;
    private byte[] _plaintextTemplate = null!;
    private byte[] _plaintextScratch = null!;
    private byte[] _encryptResult = null!;
    private byte[] _value = null!;
    private byte[] _decryptResult = null!;
    private byte[] _aad = null!;
    private string _text = null!;
    private char[] _textResult = null!;

    [GlobalSetup]
    public async Task GlobalSetup()
    {
        _keys = new NativeBenchmarkKeys();
        _provider = await _keys.CreateProviderAsync(Storage, Algorithm);
        _plaintextTemplate = RandomNumberGenerator.GetBytes(PayloadSize);
        _plaintextScratch = new byte[PayloadSize];
        _encryptResult = new byte[_provider.GetValueBufferLength(PayloadSize)];
        // The shape ProtectedCacheBase binds an entry to: its prefix plus the upper-cased name.
        _aad = ProtectedCacheBase.AadFor("ConnectionStrings:Primary");

        var value = new byte[_encryptResult.Length];
        _value = value[.._provider.Encrypt((byte[])_plaintextTemplate.Clone(), _aad, value)];
        _decryptResult = new byte[_provider.GetMaxPlaintextLength(_value.Length)];

        _ring = await _keys.CreateRingAsync(Storage, Algorithm);
        _protector = _ring.CreateProtector(ProtectedConfigurationPurpose.For("ConnectionStrings:Primary"));
        _text = BenchmarkKeys.Text(PayloadSize);
        _textResult = new char[_protector.GetMaxDecryptedLength(_protector.Encrypt(_text))];
    }

    [Benchmark]
    public int Encrypt()
    {
        _plaintextTemplate.CopyTo(_plaintextScratch, 0);
        return _provider.Encrypt(_plaintextScratch, _aad, _encryptResult);
    }

    [Benchmark]
    public int Decrypt() => _provider.Decrypt(_value, _aad, _decryptResult);

    /// <summary>String in, "enc::v1::" value out and back, through the ring.</summary>
    [Benchmark]
    public int DataProtectorRoundTrip() => _protector.Decrypt(_protector.Encrypt(_text), _textResult);

    [GlobalCleanup]
    public async Task GlobalCleanup()
    {
        await _ring.DisposeAsync();
        await _provider.DisposeAsync();
        await _keys.DisposeAsync();
    }
}

/// <summary>
/// NativeCryptoProvider under contention (spec §14.5): a fixed total of operations on a small
/// (32-byte) value is split across Threads parallel workers, so the reported time is per
/// operation - flat as Threads rises means the library's session scales; rising means callers
/// queue on it. The native counterpart of CryptoProviderConcurrencyBenchmarks.
/// </summary>
[MemoryDiagnoser]
public class NativeCryptoProviderConcurrencyBenchmarks
{
    private const int TotalOperations = 8192;
    private const int PayloadSize = 32;

    [Params(1, 2, 4, 8)]
    public int Threads { get; set; }

    [Params(AeadAlgorithm.Aes256Gcm, AeadAlgorithm.ChaCha20Poly1305)]
    public AeadAlgorithm Algorithm { get; set; }

    [Params(NativeKeyStorage.KeyFile, NativeKeyStorage.NativeEphemeral)]
    public NativeKeyStorage Storage { get; set; }

    private NativeBenchmarkKeys _keys = null!;
    private ICryptoProvider _provider = null!;
    private byte[] _plaintext = null!;
    private byte[] _value = null!;

    [GlobalSetup]
    public async Task GlobalSetup()
    {
        _keys = new NativeBenchmarkKeys();
        _provider = await _keys.CreateProviderAsync(Storage, Algorithm);
        _plaintext = RandomNumberGenerator.GetBytes(PayloadSize);
        var value = new byte[_provider.GetValueBufferLength(PayloadSize)];
        _value = value[.._provider.Encrypt((byte[])_plaintext.Clone(), default, value)];
    }

    [Benchmark(OperationsPerInvoke = TotalOperations)]
    public void ParallelEncrypt()
        => Parallel.For(0, Threads, new ParallelOptions { MaxDegreeOfParallelism = Threads }, _ =>
        {
            var scratch = new byte[PayloadSize];
            var value = new byte[_provider.GetValueBufferLength(PayloadSize)];
            for (var i = 0; i < TotalOperations / Threads; i++)
            {
                _plaintext.CopyTo(scratch, 0);
                _provider.Encrypt(scratch, default, value);
            }
        });

    [Benchmark(OperationsPerInvoke = TotalOperations)]
    public void ParallelDecrypt()
        => Parallel.For(0, Threads, new ParallelOptions { MaxDegreeOfParallelism = Threads }, _ =>
        {
            var result = new byte[_provider.GetMaxPlaintextLength(_value.Length)];
            for (var i = 0; i < TotalOperations / Threads; i++)
                _provider.Decrypt(_value, default, result);
        });

    [GlobalCleanup]
    public async Task GlobalCleanup()
    {
        await _provider.DisposeAsync();
        await _keys.DisposeAsync();
    }
}
