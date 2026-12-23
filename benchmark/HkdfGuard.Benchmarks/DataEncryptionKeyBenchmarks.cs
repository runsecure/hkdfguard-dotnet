using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using HkdfGuard.Abstractions;
using HkdfGuard.Benchmarks.Infrastructure;
using Dek = HkdfGuard.DataEncryptionKey.DataEncryptionKey;

namespace HkdfGuard.Benchmarks;

/// <summary>
/// DataEncryptionKey, the IDataEncryptionKey every cache and protector encrypts through: on top of
/// the provider (ManagedCryptoProviderBenchmarks) the array overload allocates the value on each
/// Encrypt, which the span overload does not. Sizes are a small secret and a 4 KiB blob; past
/// that the cipher dominates, as ManagedCryptoProviderBenchmarks shows.
/// </summary>
[MemoryDiagnoser]
public class DataEncryptionKeyBenchmarks
{
    [Params(64, 4096)]
    public int PayloadSize { get; set; }

    private Dek _key = null!;
    private byte[] _aad = null!;
    private byte[] _plaintextTemplate = null!;
    private byte[] _plaintextScratch = null!;
    private byte[] _value = null!;
    private byte[] _valueBuffer = null!;
    private byte[] _decryptResult = null!;

    [GlobalSetup]
    public async Task GlobalSetup()
    {
        _key = await BenchmarkKeys.CreateDekAsync();
        _aad = ProtectedCacheBase.AadFor("ConnectionStrings:Primary");
        _plaintextTemplate = RandomNumberGenerator.GetBytes(PayloadSize);
        _plaintextScratch = new byte[PayloadSize];
        _value = _key.Encrypt((byte[])_plaintextTemplate.Clone(), _aad);
        _valueBuffer = new byte[_key.GetValueBufferLength(PayloadSize)];
        _decryptResult = new byte[AeadValue.GetMaxPlaintextLength(_value.Length)];
    }

    [Benchmark]
    public byte[] Encrypt()
    {
        _plaintextTemplate.CopyTo(_plaintextScratch, 0);
        return _key.Encrypt(_plaintextScratch, _aad);
    }

    [Benchmark]
    public int EncryptIntoSpan()
    {
        _plaintextTemplate.CopyTo(_plaintextScratch, 0);
        return _key.Encrypt(_plaintextScratch, _aad, _valueBuffer);
    }

    [Benchmark]
    public int Decrypt()
        => _key.Decrypt(_value, _aad, _decryptResult);

    [GlobalCleanup]
    public async Task GlobalCleanup() => await _key.DisposeAsync();
}
