using System.Collections.Concurrent;
using System.Security.Cryptography;
using HkdfGuard.Abstractions;
using HkdfGuard.CryptoProvider.Managed;
using HkdfGuard.Native.Interop;
using Microsoft.Extensions.Logging;

namespace HkdfGuard.Native;

/// <summary>
/// The ICryptoProviderFactory for a host with the native HkdfGuard library installed: key files
/// and native ephemeral keys open in the library's protected memory, and managed ephemeral keys
/// come from HkdfGuard.CryptoProvider.Managed. Pass it to KeyRingBuilder.WithCryptoProviderFactory.
/// <para>
/// Only the native library reads key files (spec D13): this class hands it the path and never
/// touches the file. Each key is opened with a probe that runs every check a first call would, so
/// a bad key fails the ring's BuildAsync rather than its first Encrypt.
/// </para>
/// <para>
/// One DEK has one algorithm (spec §7.2). Within a process, this factory remembers the algorithm
/// each (service, key file) was first opened with, for the life of the process, and refuses to
/// open it under the other.
/// </para>
/// <para>
/// The guard is for configuration mistakes, and compares the key file path as given (ignoring case
/// on Windows only). It never looks at the file - only the native library does (spec D13) - so it
/// can't tell that two paths name one file: a hard link, a copy, or on macOS a spelling in other
/// case. Symbolic links, junctions and short names are the native library's to refuse, and it
/// does. Opening one DEK under both algorithms is no cryptographic break: each algorithm's key is
/// derived from the DEK separately.
/// </para>
/// </summary>
/// <param name="logger">Receives each native key's state changes (suspended, resumed, at its limits)
/// and managed ephemeral keys' budget warnings. Optional.</param>
public sealed class NativeCryptoProviderFactory(ILogger<NativeCryptoProvider>? logger = null) : ICryptoProviderFactory
{
    // (service, full key file path) -> the algorithm it was opened with: one DEK, one algorithm.
    private static readonly ConcurrentDictionary<string, AeadAlgorithm> AlgorithmByKeyFile =
        new(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);

    private readonly INativeAead _native = NativeAead.Instance;

    internal NativeCryptoProviderFactory(INativeAead native, ILogger<NativeCryptoProvider>? logger = null)
        : this(logger)
    {
        _native = native;
    }

    /// <summary>
    /// Opens the key file's native session (with the §6.2 probe) and returns a provider bound to it.
    /// </summary>
    /// <param name="serviceName">The service whose KEK the key file is wrapped under</param>
    /// <param name="keyFilePath">The key file's full path; never read here</param>
    /// <param name="algorithm">The key's one algorithm</param>
    /// <param name="cancellationToken">Checked before the native call, which can't be cancelled</param>
    /// <exception cref="ArgumentException">serviceName breaks a ServiceNames rule; keyFilePath is empty,
    /// contains NUL, or is not fully qualified</exception>
    /// <exception cref="ArgumentOutOfRangeException">algorithm is not an AeadAlgorithm</exception>
    /// <exception cref="PlatformNotSupportedException">The library lacks encrypt and decrypt, or can't use the algorithm</exception>
    /// <exception cref="InvalidOperationException">This key file was opened in this process under the other algorithm</exception>
    /// <exception cref="FileNotFoundException">The key file is missing</exception>
    /// <exception cref="UnauthorizedAccessException">The key file is unreadable, untrusted, or outside the policy's key file roots</exception>
    /// <exception cref="InvalidDataException">The key file is not a valid key file</exception>
    /// <exception cref="CryptographicException">Any other refusal (spec §11)</exception>
    public async ValueTask<ICryptoProvider> OpenKeyFileAsync(string serviceName, string keyFilePath, AeadAlgorithm algorithm,
        CancellationToken cancellationToken = default)
    {
        ServiceNames.ThrowIfInvalid(serviceName, nameof(serviceName));
        ThrowIfUnknown(algorithm);
        ArgumentException.ThrowIfNullOrEmpty(keyFilePath);
        if (keyFilePath.Contains('\0'))
            throw new ArgumentException("The key file path contains NUL.", nameof(keyFilePath));
        if (!Path.IsPathFullyQualified(keyFilePath))
            throw new ArgumentException($"The key file path '{keyFilePath}' is not fully qualified.", nameof(keyFilePath));

        RequireCapability(NativeCapabilities.Aead, "encrypt and decrypt");

        var mapKey = serviceName + "\0" + keyFilePath;
        if (AlgorithmByKeyFile.TryGetValue(mapKey, out var existing) && existing != algorithm)
            throw MixedAlgorithms(serviceName, keyFilePath, existing, algorithm);

        cancellationToken.ThrowIfCancellationRequested();
        var provider = NativeCryptoProvider.ForKeyFile(_native, serviceName, keyFilePath, algorithm, logger);

        // The probe can open the KEK (a TPM takes tens to hundreds of milliseconds): off the caller's thread.
        await Task.Run(provider.Open, CancellationToken.None).ConfigureAwait(false);

        existing = AlgorithmByKeyFile.GetOrAdd(mapKey, algorithm);
        if (existing != algorithm)
        {
            provider.Dispose();
            throw MixedAlgorithms(serviceName, keyFilePath, existing, algorithm);
        }

        return provider;
    }

    /// <summary>
    /// A new native ephemeral key (spec §8.5): a DEK the library generates and wraps under the
    /// service's KEK, held as its payload in this process's memory only, and probed as a key file
    /// is. Its session is released, and the payload zeroed, when the provider is disposed.
    /// </summary>
    /// <exception cref="ArgumentException">serviceName breaks a ServiceNames rule</exception>
    /// <exception cref="ArgumentOutOfRangeException">algorithm is not an AeadAlgorithm</exception>
    /// <exception cref="PlatformNotSupportedException">The library lacks wrapped keys (ADR-0005), or can't use the algorithm</exception>
    /// <exception cref="CryptographicException">No KEK for the service, one this identity can't use, the
    /// policy's max_wrapped_sessions reached, or any other refusal (spec §11)</exception>
    public async ValueTask<ICryptoProvider> CreateNativeEphemeralAsync(string serviceName, AeadAlgorithm algorithm,
        CancellationToken cancellationToken = default)
    {
        ServiceNames.ThrowIfInvalid(serviceName, nameof(serviceName));
        ThrowIfUnknown(algorithm);
        RequireCapability(NativeCapabilities.Wrapped, "native ephemeral keys (wrapped keys)");
        cancellationToken.ThrowIfCancellationRequested();

        // A KEK operation: on the thread pool, never inside a caller's Encrypt.
        return await Task.Run(() => CreateWrapped(serviceName, algorithm), CancellationToken.None).ConfigureAwait(false);
    }

    private NativeCryptoProvider CreateWrapped(string serviceName, AeadAlgorithm algorithm)
    {
        var identity = new NativeKeyIdentity(serviceName, null, algorithm);
        var buffer = ArrayUtility.AllocatePinned<byte>(HkdfGuardNative.WrappedMaxLength);
        byte[] payload;
        try
        {
            var status = _native.GenerateAndWrapDek(serviceName, buffer, out var written);
            if (status != NativeStatus.Ok)
                throw NativeErrors.Map(status, NativeErrors.Phase.Open, identity, _native);
            if (written <= 0 || written > buffer.Length)
                throw new CryptographicException($"{identity}: the native library reported a payload of {written} bytes.");

            payload = ArrayUtility.AllocatePinned<byte>(written);
            buffer.AsSpan(0, written).CopyTo(payload);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }

        var provider = NativeCryptoProvider.ForWrappedKey(_native, serviceName, payload, algorithm, logger);
        try
        {
            provider.Open();
            return provider;
        }
        catch
        {
            provider.Dispose(); // releases the session the probe may have opened, and zeroes the payload
            throw;
        }
    }

    /// <summary>A managed in-memory key (HkdfGuard.CryptoProvider.Managed): needs no native library.</summary>
    /// <exception cref="ArgumentOutOfRangeException">algorithm is not an AeadAlgorithm</exception>
    public ICryptoProvider CreateEphemeral(AeadAlgorithm algorithm) => InMemoryCryptoProvider.Create(algorithm, logger);

    private void RequireCapability(NativeCapabilities capability, string what)
    {
        if ((_native.Capabilities & capability) != capability)
            throw new PlatformNotSupportedException($"The installed native HkdfGuard library does not support {what}: it is older than 0.9.4, or broken. Install hkdfguard 0.9.4 or later.");
    }

    private static void ThrowIfUnknown(AeadAlgorithm algorithm)
    {
        if (!Enum.IsDefined(algorithm))
            throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "Not an AeadAlgorithm.");
    }

    private static InvalidOperationException MixedAlgorithms(string serviceName, string keyFilePath, AeadAlgorithm first, AeadAlgorithm second)
        => new($"Key file '{keyFilePath}' of service '{serviceName}' was opened in this process with {first}, and can't be opened with {second}: a DEK has one algorithm for its whole life.");
}
