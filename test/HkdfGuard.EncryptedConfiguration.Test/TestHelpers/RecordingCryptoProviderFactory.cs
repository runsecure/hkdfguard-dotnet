using HkdfGuard.Abstractions;
using HkdfGuard.CryptoProvider.Managed;

namespace HkdfGuard.EncryptedConfiguration.Test.TestHelpers;

/// <summary>
/// An ICryptoProviderFactory over real managed providers that records every call - lets
/// KeyRingBuilder tests assert exactly what it passes through. A "key file" opens as a managed key:
/// under the DEK registered for its full path in <see cref="KeyFileDeks"/>, or a fresh one. The
/// path is never touched, as the native library is the only reader of key files.
/// </summary>
internal sealed class RecordingCryptoProviderFactory : ICryptoProviderFactory
{
    public List<(string ServiceName, string KeyFilePath, AeadAlgorithm Algorithm)> OpenKeyFileCalls { get; } = [];
    public List<(string ServiceName, AeadAlgorithm Algorithm)> CreateNativeEphemeralCalls { get; } = [];
    public List<AeadAlgorithm> CreateEphemeralCalls { get; } = [];
    public List<ICryptoProvider> CreatedProviders { get; } = [];

    /// <summary>The DEK each key file's path opens under; a path not listed gets a fresh one.</summary>
    public Dictionary<string, byte[]> KeyFileDeks { get; } = [];

    /// <summary>Thrown by OpenKeyFileAsync when set, as the native library would on a file it refuses.</summary>
    public Exception? OpenKeyFileError { get; set; }

    /// <summary>Thrown by OpenKeyFileAsync for one full path only.</summary>
    public Dictionary<string, Exception> OpenKeyFileErrors { get; } = [];

    /// <summary>Runs after each provider is created - e.g. to cancel a build partway through.</summary>
    public Action? AfterEachCreate { get; set; }

    /// <summary>
    /// When set, every provider created refuses to encrypt after this many encryptions
    /// (EncryptionLimitReachedException), as a key at its budget or age limit does.
    /// </summary>
    public long? EncryptionLimit { get; set; }

    private ICryptoProvider New(AeadAlgorithm algorithm, byte[]? dek = null)
    {
        if (EncryptionLimit is not { } limit)
            return dek is null ? InMemoryCryptoProvider.Create(algorithm) : InMemoryCryptoProvider.FromDek(algorithm, dek);

        var key = dek ?? System.Security.Cryptography.RandomNumberGenerator.GetBytes(AeadCryptoSession.KeyLength);
        return new InMemoryCryptoProvider(algorithm, key, new EncryptionBudget(warningThreshold: limit, limit: limit));
    }

    public ValueTask<ICryptoProvider> OpenKeyFileAsync(string serviceName, string keyFilePath, AeadAlgorithm algorithm,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        OpenKeyFileCalls.Add((serviceName, keyFilePath, algorithm));
        if (OpenKeyFileError is not null)
            throw OpenKeyFileError;
        if (OpenKeyFileErrors.TryGetValue(keyFilePath, out var error))
            throw error;

        var provider = New(algorithm, KeyFileDeks.TryGetValue(keyFilePath, out var dek) ? (byte[])dek.Clone() : null);
        return ValueTask.FromResult(Created(provider));
    }

    public ValueTask<ICryptoProvider> CreateNativeEphemeralAsync(string serviceName, AeadAlgorithm algorithm,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        CreateNativeEphemeralCalls.Add((serviceName, algorithm));
        return ValueTask.FromResult(Created(New(algorithm)));
    }

    public ICryptoProvider CreateEphemeral(AeadAlgorithm algorithm)
    {
        CreateEphemeralCalls.Add(algorithm);
        return Created(New(algorithm));
    }

    private ICryptoProvider Created(ICryptoProvider provider)
    {
        lock (CreatedProviders)
            CreatedProviders.Add(provider);
        AfterEachCreate?.Invoke();
        return provider;
    }
}
