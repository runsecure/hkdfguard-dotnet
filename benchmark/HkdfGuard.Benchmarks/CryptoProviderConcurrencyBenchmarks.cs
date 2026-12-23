using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using HkdfGuard.Abstractions;
using HkdfGuard.Benchmarks.Infrastructure;
using HkdfGuard.CryptoProvider.Managed;

namespace HkdfGuard.Benchmarks;

/// <summary>
/// InMemoryCryptoProvider under contention. Each session keeps a pool (a ConcurrentStack) of cipher
/// instances, one per concurrent operation, plus a shared Interlocked encryption budget; a single
/// threaded benchmark never exercises either past one instance. A fixed total of operations is
/// split across Threads parallel workers each invocation, so the reported time is per operation:
/// flat as Threads rises means the pool scales; rising means contention on the pool or the budget
/// counter. A small (64-byte) payload keeps the cipher itself from hiding that overhead.
/// </summary>
[MemoryDiagnoser]
public class CryptoProviderConcurrencyBenchmarks
{
    private const int TotalOperations = 8192;
    private const int PayloadSize = 64;
    private static readonly int ValueLength = AeadValue.GetLength(PayloadSize);

    [Params(1, 2, 4, 8)]
    public int Threads { get; set; }

    [Params(AeadAlgorithm.Aes256Gcm, AeadAlgorithm.ChaCha20Poly1305)]
    public AeadAlgorithm Algorithm { get; set; }

    private InMemoryCryptoProvider _provider = null!;
    private byte[] _plaintext = null!;
    private byte[] _value = null!;

    [GlobalSetup]
    public void GlobalSetup()
    {
        _provider = BenchmarkKeys.CreateProvider(algorithm: Algorithm);
        _plaintext = RandomNumberGenerator.GetBytes(PayloadSize);
        _value = new byte[ValueLength];
        _provider.Encrypt((byte[])_plaintext.Clone(), default, _value);
    }

    [Benchmark(OperationsPerInvoke = TotalOperations)]
    public void ParallelEncrypt()
        => Parallel.For(0, Threads, new ParallelOptions { MaxDegreeOfParallelism = Threads }, _ =>
        {
            var scratch = new byte[PayloadSize];
            var value = new byte[ValueLength];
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
            var result = new byte[PayloadSize];
            for (var i = 0; i < TotalOperations / Threads; i++)
                _provider.Decrypt(_value, default, result);
        });

    [GlobalCleanup]
    public async Task GlobalCleanup() => await _provider.DisposeAsync();
}
