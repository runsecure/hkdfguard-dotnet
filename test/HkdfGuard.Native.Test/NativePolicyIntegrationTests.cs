using System.Security.Cryptography;
using HkdfGuard.Abstractions;
using HkdfGuard.DataEncryptionKey;
using HkdfGuard.Native.Interop.Test.TestHelpers;
using HkdfGuard.Native.Test.TestHelpers;

namespace HkdfGuard.Native.Test;

/// <summary>
/// Native integration tests that need a setting in the installed policy (spec §14.4), which only
/// root can change. Each runs only when its variable states the setting is in force; run them
/// alone, with the policy changed, then restore it:
/// <code>
/// HKDFGUARD_TEST_MAX_WRAPPED_SESSIONS=1      [session]  max_wrapped_sessions = 1
/// HKDFGUARD_TEST_ENCRYPT_MAX_AGE_SECONDS=60  [payloads] encrypt_max_age_seconds = 60
/// </code>
/// (Linux's policy.toml; on macOS and Windows, SessionMaxWrappedSessions and PayloadEncryptMaxAgeSeconds.)
/// Run only this class (dotnet test --filter FullyQualifiedName~NativePolicyIntegrationTests): the
/// session test assumes no other test in the process holds a wrapped-key session, and the age test
/// would break any test that encrypts under a key more than a minute old.
/// </summary>
public sealed class NativePolicyIntegrationTests : IDisposable
{
    public const string MaxWrappedSessionsVariable = "HKDFGUARD_TEST_MAX_WRAPPED_SESSIONS";
    public const string EncryptMaxAgeVariable = "HKDFGUARD_TEST_ENCRYPT_MAX_AGE_SECONDS";

    private string? _directory;

    private string Directory => _directory ??= TestDirectories.CreateKeyFileDirectory("hkdfguard-policy-");

    public void Dispose()
    {
        if (_directory is not null)
            System.IO.Directory.Delete(_directory, recursive: true);
    }

    private static KeyRingBuilder Builder() => new KeyRingBuilder()
        .WithServiceName(NativeHost.Service)
        .WithCryptoProviderFactory(new NativeCryptoProviderFactory())
        .WithEphemeralKeyStorage(EphemeralKeyStorage.Native);

    [NativePolicyFact(MaxWrappedSessionsVariable, "1")]
    public async Task OneWrappedSession_RefusesASecondKey_UntilTheFirstIsReleased()
    {
        var factory = new NativeCryptoProviderFactory();
        var first = await factory.CreateNativeEphemeralAsync(NativeHost.Service, AeadAlgorithm.Aes256Gcm);

        var ex = await Assert.ThrowsAsync<CryptographicException>(async () =>
            await factory.CreateNativeEphemeralAsync(NativeHost.Service, AeadAlgorithm.Aes256Gcm));
        Assert.Contains(NativeErrors.PolicySetting("max_wrapped_sessions", "SessionMaxWrappedSessions"), ex.Message);

        first.Dispose(); // releases its session
        using var second = await factory.CreateNativeEphemeralAsync(NativeHost.Service, AeadAlgorithm.Aes256Gcm);
        Assert.Equal(AeadAlgorithm.Aes256Gcm, second.Algorithm);
    }

    [NativePolicyFact(MaxWrappedSessionsVariable, "1")]
    public async Task ARing_HoldsItsSession_UntilItIsDisposed()
    {
        var ring = await Builder().WithEphemeralKey(1).BuildAsync();
        var formatted = ring.CreateProtector("sessions").Encrypt("x");

        await Assert.ThrowsAsync<CryptographicException>(() => Builder().WithEphemeralKey(1).BuildAsync());

        await ring.DisposeAsync();
        await using var next = await Builder().WithEphemeralKey(1).BuildAsync();
        Assert.StartsWith("enc::v1::", next.CreateProtector("sessions").Encrypt("y"));
        Assert.StartsWith("enc::v1::", formatted);
    }

    [NativePolicyFact(EncryptMaxAgeVariable, "60", NeedsKeyFileDirectory = true)]
    public async Task PastEncryptMaxAge_AKeyFileAndANativeKeyStopEncrypting_AndStillDecrypt()
    {
        var aad = "aged"u8.ToArray();
        var factory = new NativeCryptoProviderFactory();
        using var keyFile = await factory.OpenKeyFileAsync(NativeHost.Service, await NativeHost.NewKeyFileAsync(Directory), AeadAlgorithm.Aes256Gcm);
        using var native = await factory.CreateNativeEphemeralAsync(NativeHost.Service, AeadAlgorithm.ChaCha20Poly1305);
        var values = new[] { keyFile, native }.Select(p => (Provider: p, Value: Encrypt(p, aad))).ToList();

        // dek_created_at is in whole seconds, and the limit is "older than": a little over a minute.
        await Task.Delay(TimeSpan.FromSeconds(63));

        foreach (var (provider, value) in values)
        {
            var ex = Assert.Throws<EncryptionLimitReachedException>(() => Encrypt(provider, aad));
            Assert.Contains(NativeErrors.PolicySetting("encrypt_max_age_seconds", "PayloadEncryptMaxAgeSeconds"), ex.Message);

            var plaintext = new byte[provider.GetMaxPlaintextLength(value.Length)];
            Assert.Equal(5, provider.Decrypt(value, aad, plaintext));
        }
    }

    private static byte[] Encrypt(ICryptoProvider provider, byte[] aad)
    {
        var value = new byte[provider.GetValueBufferLength(5)];
        return value[..provider.Encrypt("hello"u8.ToArray(), aad, value)];
    }
}
