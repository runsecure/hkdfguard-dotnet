using System.Diagnostics;
using HkdfGuard.Abstractions;
using HkdfGuard.CryptoProvider.Managed;
using HkdfGuard.DataEncryptionKey;
using HkdfGuard.DataEncryptionKey.FormatProvider;
using Dek = HkdfGuard.DataEncryptionKey.DataEncryptionKey;

namespace HkdfGuard.Benchmarks.Infrastructure;

/// <summary>Builds the real provider / DEK / key ring stack every higher-level benchmark runs on.</summary>
internal static class BenchmarkKeys
{
    /// <summary>A managed provider over <paramref name="key"/>, or a fresh random DEK.</summary>
    public static InMemoryCryptoProvider CreateProvider(byte[]? key = null, AeadAlgorithm algorithm = AeadAlgorithm.Aes256Gcm)
        => key is null ? InMemoryCryptoProvider.Create(algorithm) : InMemoryCryptoProvider.FromDek(algorithm, (byte[])key.Clone());

    public static Task<InMemoryCryptoProvider> CreateProviderAsync(byte[]? key = null, AeadAlgorithm algorithm = AeadAlgorithm.Aes256Gcm)
        => Task.FromResult(CreateProvider(key, algorithm));

    public static Task<Dek> CreateDekAsync(byte[]? key = null, AeadAlgorithm algorithm = AeadAlgorithm.Aes256Gcm)
        => Task.FromResult(new Dek(CreateProvider(key, algorithm)));

    /// <summary>A ring holding one key, at version 1, the current version.</summary>
    /// <param name="formatProvider">Defaults to a DefaultFormatProvider allowing values up to 1 MiB,
    /// so payload sizes above the default 4096-character limit can be measured.</param>
    public static async Task<KeyRing> CreateRingAsync(byte[]? key = null, IEncryptedFormatProvider? formatProvider = null)
    {
        var ring = new KeyRing(formatProvider ?? LargeFormat());
        ring.Add(1, await CreateDekAsync(key));
        return ring;
    }

    public static DefaultFormatProvider LargeFormat() => new(1 << 20);

    /// <summary>Text of exactly <paramref name="length"/> ASCII characters (so as many UTF-8 bytes).</summary>
    public static string Text(int length)
        => string.Create(length, 0, static (span, _) =>
        {
            for (var i = 0; i < span.Length; i++)
                span[i] = (char)('a' + i % 26);
        });
}

/// <summary>
/// An ActivityListener recording every activity from HkdfGuard's sources, as an application
/// exporting traces (OpenTelemetry etc.) would - without one, StartActivity returns null and the
/// telemetry paths cost almost nothing, which is what every other benchmark measures.
/// </summary>
internal sealed class HkdfGuardActivityListener : IDisposable
{
    private readonly ActivityListener _listener = new()
    {
        ShouldListenTo = source => source.Name.StartsWith("HkdfGuard", StringComparison.Ordinal),
        Sample = static (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
    };

    public HkdfGuardActivityListener() => ActivitySource.AddActivityListener(_listener);

    public void Dispose() => _listener.Dispose();
}
