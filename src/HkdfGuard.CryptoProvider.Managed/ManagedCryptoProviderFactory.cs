using HkdfGuard.Abstractions;
using Microsoft.Extensions.Logging;

namespace HkdfGuard.CryptoProvider.Managed;

/// <summary>
/// An ICryptoProviderFactory with no native library: it mints managed ephemeral keys
/// (<see cref="InMemoryCryptoProvider"/>) and nothing else. For rings of ephemeral keys alone,
/// such as protected in-memory caches, on any platform. Key files and native ephemeral keys need
/// the native library: use HkdfGuard.Native's NativeCryptoProviderFactory for those, which mints
/// managed ephemeral keys too.
/// </summary>
/// <param name="logger">Receives a warning when a key nears its encryption limit. Optional.</param>
public sealed class ManagedCryptoProviderFactory(ILogger? logger = null) : ICryptoProviderFactory
{
    /// <inheritdoc/>
    /// <exception cref="PlatformNotSupportedException">Always: only the native library reads key files</exception>
    public ValueTask<ICryptoProvider> OpenKeyFileAsync(string serviceName, string keyFilePath,
        AeadAlgorithm algorithm, CancellationToken cancellationToken = default)
        => throw new PlatformNotSupportedException(
            $"Key file '{keyFilePath}' can't be opened: only the native library reads key files. Use HkdfGuard.Native's NativeCryptoProviderFactory.");

    /// <inheritdoc/>
    /// <exception cref="PlatformNotSupportedException">Always: native ephemeral keys need the native library</exception>
    public ValueTask<ICryptoProvider> CreateNativeEphemeralAsync(string serviceName,
        AeadAlgorithm algorithm, CancellationToken cancellationToken = default)
        => throw new PlatformNotSupportedException(
            "Native ephemeral keys need the native library. Use HkdfGuard.Native's NativeCryptoProviderFactory, or EphemeralKeyStorage.Managed.");

    /// <inheritdoc/>
    public ICryptoProvider CreateEphemeral(AeadAlgorithm algorithm) => InMemoryCryptoProvider.Create(algorithm, logger);
}
