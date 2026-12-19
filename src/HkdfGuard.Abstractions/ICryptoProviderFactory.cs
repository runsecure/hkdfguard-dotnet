namespace HkdfGuard.Abstractions;

/// <summary>
/// Mints the ICryptoProviders a KeyRing holds, one per key version. HkdfGuard.DataEncryptionKey
/// keeps no reference to native code: key files and native ephemeral keys reach the native library
/// only through a factory that has one.
/// </summary>
public interface ICryptoProviderFactory
{
    /// <summary>
    /// A provider over the DEK in a key file, which only the native library reads.
    /// </summary>
    /// <param name="serviceName">The service whose KEK the key file is wrapped under</param>
    /// <param name="keyFilePath">The key file's full path, as Path.GetFullPath gives it</param>
    /// <param name="algorithm">The one algorithm the key file's DEK is used with</param>
    /// <param name="cancellationToken">Cancels opening the key file</param>
    /// <exception cref="PlatformNotSupportedException">This factory opens no key files</exception>
    public ValueTask<ICryptoProvider> OpenKeyFileAsync(string serviceName, string keyFilePath,
        AeadAlgorithm algorithm, CancellationToken cancellationToken = default);

    /// <summary>
    /// A provider over a fresh DEK the native library generates, wraps under the service's KEK and
    /// keeps; the ring holds only the wrapped payload, in memory.
    /// </summary>
    /// <exception cref="PlatformNotSupportedException">This factory has no native library, or the
    /// library can't hold wrapped keys</exception>
    public ValueTask<ICryptoProvider> CreateNativeEphemeralAsync(string serviceName,
        AeadAlgorithm algorithm, CancellationToken cancellationToken = default);

    /// <summary>
    /// A provider over a fresh random DEK held in pinned managed memory, with no KEK: protected
    /// only by the process's memory, and gone with the provider.
    /// </summary>
    /// <exception cref="PlatformNotSupportedException">This platform has no managed implementation of the algorithm</exception>
    public ICryptoProvider CreateEphemeral(AeadAlgorithm algorithm);
}
