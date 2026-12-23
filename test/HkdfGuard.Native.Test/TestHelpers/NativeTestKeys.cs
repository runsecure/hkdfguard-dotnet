using HkdfGuard.Abstractions;
using Microsoft.Extensions.Logging;

namespace HkdfGuard.Native.Test.TestHelpers;

internal static class NativeTestKeys
{
    public const string Service = "my.service";

    public static readonly TheoryData<AeadAlgorithm> Algorithms = new() { AeadAlgorithm.Aes256Gcm, AeadAlgorithm.ChaCha20Poly1305 };

    public static readonly TheoryData<AeadAlgorithm, bool> AlgorithmsAndStorage = new()
    {
        { AeadAlgorithm.Aes256Gcm, false },
        { AeadAlgorithm.Aes256Gcm, true },
        { AeadAlgorithm.ChaCha20Poly1305, false },
        { AeadAlgorithm.ChaCha20Poly1305, true },
    };

    /// <summary>A fully qualified path no other test uses: the algorithm map is process-wide.</summary>
    public static string UniquePath() => Path.Combine(Path.GetTempPath(), "hkdfguard-native-test", $"{Guid.NewGuid():N}.key");

    /// <summary>A key file provider (wrapped: false) or a native ephemeral key's (wrapped: true), opened through the factory.</summary>
    public static async Task<NativeCryptoProvider> OpenAsync(FakeNativeAead native, AeadAlgorithm algorithm, bool wrapped,
        ILogger<NativeCryptoProvider>? logger = null)
    {
        var factory = new NativeCryptoProviderFactory(native, logger);
        var provider = wrapped
            ? await factory.CreateNativeEphemeralAsync(Service, algorithm)
            : await factory.OpenKeyFileAsync(Service, UniquePath(), algorithm);
        return (NativeCryptoProvider)provider;
    }
}

/// <summary>Wraps a factory, recording what it was asked for and the providers it made.</summary>
internal sealed class RecordingFactory(ICryptoProviderFactory inner) : ICryptoProviderFactory
{
    private readonly Lock _gate = new();
    private readonly List<ICryptoProvider> _providers = [];

    public int NativeEphemeralCalls { get; private set; }
    public int ManagedEphemeralCalls { get; private set; }

    public IReadOnlyList<ICryptoProvider> Providers
    {
        get
        {
            lock (_gate)
                return [.. _providers];
        }
    }

    public async ValueTask<ICryptoProvider> OpenKeyFileAsync(string serviceName, string keyFilePath, AeadAlgorithm algorithm,
        CancellationToken cancellationToken = default)
        => Add(await inner.OpenKeyFileAsync(serviceName, keyFilePath, algorithm, cancellationToken));

    public async ValueTask<ICryptoProvider> CreateNativeEphemeralAsync(string serviceName, AeadAlgorithm algorithm,
        CancellationToken cancellationToken = default)
    {
        lock (_gate)
            NativeEphemeralCalls++;
        return Add(await inner.CreateNativeEphemeralAsync(serviceName, algorithm, cancellationToken));
    }

    public ICryptoProvider CreateEphemeral(AeadAlgorithm algorithm)
    {
        lock (_gate)
            ManagedEphemeralCalls++;
        return Add(inner.CreateEphemeral(algorithm));
    }

    private ICryptoProvider Add(ICryptoProvider provider)
    {
        lock (_gate)
            _providers.Add(provider);
        return provider;
    }
}
