using System.Text;
using HkdfGuard.Abstractions;
using HkdfGuard.Cache;
using HkdfGuard.CryptoProvider.Managed;
using HkdfGuard.DataEncryptionKey;
using HkdfGuard.DataEncryptionKey.FormatProvider;
using HkdfGuard.Native.Interop.Test.TestHelpers;
using HkdfGuard.Native.Test.TestHelpers;
using HkdfGuard.Pipeline;
using HkdfGuard.SecureFile.Test.TestHelpers;

namespace HkdfGuard.Native.Test;

/// <summary>
/// Pipeline to host, end to end (spec §14.4): a PipelineDataProtector of each algorithm writes a
/// store's secrets as FilePerSecretCache's files and pipes its DEK, through WriteDekAsync, to
/// hkdfguard wrap --dek-stdin; a ring over the resulting key file, registered with the protector's
/// version and algorithm, reads every value back through the cache. Each run opens one key file
/// per algorithm: within max_sessions alongside NativeKeyFileIntegrationTests' four.
/// </summary>
public sealed class PipelineToHostIntegrationTests : IDisposable
{
    private const int KeyVersion = 7;

    private static readonly Dictionary<string, string> Secrets = new(StringComparer.Ordinal)
    {
        ["db-password"] = "correct horse battery staple",
        ["api-key"] = "sk_live_" + new string('x', 40),
        ["greeting"] = "héllo, wörld - 你好",
        ["big"] = new string('z', 20_000),
    };

    private string? _keyDirectory;

    private string KeyDirectory => _keyDirectory ??= TestDirectories.CreateKeyFileDirectory("hkdfguard-pipeline-");

    public void Dispose()
    {
        if (_keyDirectory is not null)
            Directory.Delete(_keyDirectory, recursive: true);
    }

    [NativeIntegrationFact(NeedsKeyFileDirectory = true)]
    public async Task AesGcmValues_ReadBackOnTheHost() => await RoundTripAsync(AeadAlgorithm.Aes256Gcm);

    [NativeIntegrationFact(NeedsKeyFileDirectory = true)]
    public async Task ChaCha20Poly1305Values_ReadBackOnTheHost() => await RoundTripAsync(AeadAlgorithm.ChaCha20Poly1305);

    private async Task RoundTripAsync(AeadAlgorithm algorithm)
    {
        var format = new DefaultFormatProvider(64 * 1024);
        using var secretsFolder = new TrustedTempDirectory();
        string keyFile;

        // The pipeline: no native library, no key ring - only the protector's own DEK.
        using (var protector = new PipelineDataProtector(format, KeyVersion, algorithm))
        {
            using var writer = new InMemoryStoreWriter(protector, Secrets);
            await writer.PullSecretsAsync();
            writer.WriteProtectedSecretFiles(secretsFolder.Path);
            keyFile = await NativeHost.WrapAsync(KeyDirectory, stdin => protector.WriteDekAsync(stdin));
        }

        // The host: the key file at the pipeline's version, with the pipeline's algorithm.
        await using var ring = await new KeyRingBuilder()
            .WithServiceName(NativeHost.Service)
            .WithCryptoProviderFactory(new NativeCryptoProviderFactory())
            .WithFormatProvider(format)
            .WithKeyFile(KeyVersion, keyFile, algorithm)
            .BuildAsync();
        var cache = new FilePerSecretCache(secretsFolder.Path, secretsFolder.Trust, ring, format);

        foreach (var (name, expected) in Secrets)
        {
            Assert.True(cache.TryGetMaxDecryptedLength(name, out var max), name);
            var result = new char[max];
            Assert.Equal(expected, new string(result, 0, cache.Decrypt(name, result.AsSpan())));
        }
    }

    // A store holding Secrets, read by name.
    private sealed class InMemoryStoreWriter(IPipelineDataProtector protector, Dictionary<string, string> secrets)
        : SecretPipelineWriter(protector, [.. secrets.Keys], static name => name.All(c => char.IsAsciiLetterOrDigit(c) || c == '-'))
    {
        protected override Task ReadSecretAsync(string name, IReadOnlyList<SecretRequest> requests, IDictionary<string, string> values,
            CancellationToken cancellationToken)
        {
            if (secrets.TryGetValue(name, out var secret))
                ProtectSecret(Encoding.UTF8.GetBytes(secret), requests, values);
            return Task.CompletedTask;
        }
    }
}
