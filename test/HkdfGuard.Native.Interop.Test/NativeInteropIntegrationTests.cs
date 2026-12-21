using System.Buffers.Text;
using System.Security.Cryptography;
using HkdfGuard.Abstractions;
using HkdfGuard.Native.Interop.Test.TestHelpers;

namespace HkdfGuard.Native.Interop.Test;

/// <summary>
/// Real calls into the installed native library, against the provisioned test service (see
/// NativeTestEnvironment): encrypt and decrypt through a key file, the same through a wrapped key
/// held in memory, and the refusals a caller relies on. Key files go in
/// TestDirectories.CreateKeyFileDirectory, since the library refuses one in any folder another
/// account could write to.
/// </summary>
public sealed class NativeInteropIntegrationTests : IDisposable
{
    private static readonly AeadAlgorithm[] Algorithms = [AeadAlgorithm.Aes256Gcm, AeadAlgorithm.ChaCha20Poly1305];

    private string? _directory;

    private string KeyFileDirectory => _directory ??= TestDirectories.CreateKeyFileDirectory("hkdfguard-interop-");

    private static string Service => NativeTestEnvironment.ProvisionedService;

    public void Dispose()
    {
        if (_directory is not null)
            Directory.Delete(_directory, recursive: true);
    }

    [NativeIntegrationFact]
    public void TheLibrary_HasEveryGroupTheRuntimeNeeds()
    {
        var capabilities = HkdfGuardNative.Capabilities;

        Assert.True(capabilities.HasFlag(NativeCapabilities.Aead), $"capabilities: {capabilities}");
        // Protected secrets are Linux only: the macOS and Windows libraries never export them.
        Assert.True(capabilities.HasFlag(NativeCapabilities.Secrets) == OperatingSystem.IsLinux(), $"capabilities: {capabilities}");
        Assert.True(capabilities.HasFlag(NativeCapabilities.Hardening), $"capabilities: {capabilities}");
        Assert.True(File.Exists(HkdfGuardNative.LibraryPath), HkdfGuardNative.LibraryPath);
    }

    // --- Key files ---------------------------------------------------------------------------------

    [NativeIntegrationFact(NeedsKeyFileDirectory = true)]
    public async Task AKeyFile_RoundTrips_UnderEachAlgorithm()
    {
        var keyFile = await NewKeyFileAsync();
        foreach (var algorithm in Algorithms)
        {
            var plaintext = RandomNumberGenerator.GetBytes(1000);

            var value = Encrypt(keyFile, algorithm, "purpose"u8, plaintext);

            Assert.Equal(HkdfGuardNative.AeadValueLength(plaintext.Length), value.Length);
            Assert.True(Base64.IsValid(value), "the value is base64");
            Assert.Equal(plaintext, Decrypt(keyFile, algorithm, "purpose"u8, value));
        }
    }

    [NativeIntegrationFact(NeedsKeyFileDirectory = true)]
    public async Task AnEmptyPlaintext_RoundTrips()
    {
        var keyFile = await NewKeyFileAsync();

        var value = Encrypt(keyFile, AeadAlgorithm.Aes256Gcm, default, []);

        Assert.Equal(40, value.Length);
        Assert.Empty(Decrypt(keyFile, AeadAlgorithm.Aes256Gcm, default, value));
    }

    [NativeIntegrationFact(NeedsKeyFileDirectory = true)]
    public async Task EncryptingTwice_GivesDifferentValues()
    {
        var keyFile = await NewKeyFileAsync();

        Assert.NotEqual(
            Encrypt(keyFile, AeadAlgorithm.Aes256Gcm, default, "same"u8.ToArray()),
            Encrypt(keyFile, AeadAlgorithm.Aes256Gcm, default, "same"u8.ToArray()));
    }

    [NativeIntegrationFact(NeedsKeyFileDirectory = true)]
    public async Task AnotherAad_OrAnotherAlgorithm_OrAFlippedCharacter_FailsAuthentication_AndZeroesTheOutput()
    {
        var keyFile = await NewKeyFileAsync();
        var value = Encrypt(keyFile, AeadAlgorithm.Aes256Gcm, "purpose"u8, "secret"u8.ToArray());
        var tampered = (byte[])value.Clone();
        tampered[20] = (byte)(tampered[20] == (byte)'A' ? 'B' : 'A');

        AssertDecryptFails(keyFile, AeadAlgorithm.Aes256Gcm, "other"u8, value, NativeStatus.CiphertextAuthFailed);
        AssertDecryptFails(keyFile, AeadAlgorithm.ChaCha20Poly1305, "purpose"u8, value, NativeStatus.CiphertextAuthFailed);
        AssertDecryptFails(keyFile, AeadAlgorithm.Aes256Gcm, "purpose"u8, tampered, NativeStatus.CiphertextAuthFailed);
    }

    [NativeIntegrationFact(NeedsKeyFileDirectory = true)]
    public async Task AValueThatIsNotStrictBase64_IsMalformed()
    {
        var keyFile = await NewKeyFileAsync();
        var value = Encrypt(keyFile, AeadAlgorithm.Aes256Gcm, default, "secret"u8.ToArray());

        AssertDecryptFails(keyFile, AeadAlgorithm.Aes256Gcm, default, value[..^4], NativeStatus.CiphertextAuthFailed); // truncated, still base64
        AssertDecryptFails(keyFile, AeadAlgorithm.Aes256Gcm, default, value[..^1], NativeStatus.CiphertextMalformed);  // not a multiple of 4
        AssertDecryptFails(keyFile, AeadAlgorithm.Aes256Gcm, default, "QUJD"u8.ToArray(), NativeStatus.CiphertextMalformed); // too short
    }

    [NativeIntegrationFact(NeedsKeyFileDirectory = true)]
    public void AMissingKeyFile_IsReportedByTheLibrary()
    {
        var missing = Path.Combine(KeyFileDirectory, "missing.key");

        var status = HkdfGuardNative.Encrypt(Service, missing, AeadAlgorithm.Aes256Gcm, default, "x"u8, new byte[41], out _);

        Assert.Equal(NativeStatus.FileNotFound, status);
    }

    [NativeIntegrationFact(NeedsKeyFileDirectory = true)]
    public async Task AKeyFileHoldingAPlaintextKey_IsRefusedAsOne()
    {
        var path = Path.Combine(KeyFileDirectory, "plain.key");
        await TestDirectories.WriteKeyFileAsync(path, RandomNumberGenerator.GetBytes(32));

        var status = HkdfGuardNative.Encrypt(Service, path, AeadAlgorithm.Aes256Gcm, default, "x"u8, new byte[41], out _);

        Assert.Equal(NativeStatus.FilePlaintextKey, status);
    }

    [KeyFileRootsFact]
    public async Task AKeyFileOutsideTheKeyFileRoots_IsNotOpened()
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS() && !OperatingSystem.IsWindows())
            return; // the attribute skips; this satisfies the platform analyzer

        var directory = TestDirectories.CreateDirectoryOutsideKeyRoots("hkdfguard-outside-");
        try
        {
            // A genuine key file, trusted in every other way: only its location is wrong.
            var path = Path.Combine(directory, "outside.key");
            await TestDirectories.WriteKeyFileAsync(path, NewPayload());

            var status = HkdfGuardNative.Encrypt(Service, path, AeadAlgorithm.Aes256Gcm, default, "x"u8, new byte[41], out _);
            Assert.Equal(NativeStatus.FileOutsideRoots, status);

            if (OperatingSystem.IsLinux()) // protected-secret files are Linux only
            {
                status = HkdfGuardNative.OpenSecretFile(path, new byte[HkdfGuardNative.SecretWrappedMaxLength], out _);
                Assert.Equal(NativeStatus.FileOutsideRoots, status);
            }
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [NativeIntegrationFact(NeedsKeyFileDirectory = true)]
    public async Task TooSmallAValueBuffer_ReportsTheSizeToRetryWith()
    {
        var keyFile = await NewKeyFileAsync();

        var status = HkdfGuardNative.Encrypt(Service, keyFile, AeadAlgorithm.Aes256Gcm, default, "x"u8, new byte[10], out var needed);

        Assert.Equal(NativeStatus.BufferTooSmall, status);
        Assert.Equal(HkdfGuardNative.AeadValueLength(1) + 1, needed);
    }

    // --- Wrapped keys held in memory (ADR-0005) ----------------------------------------------------

    [WrappedKeysFact]
    public void AWrappedKey_RoundTrips_UnderEachAlgorithm_AndStillWorksAfterRelease()
    {
        var payload = NewPayload();
        foreach (var algorithm in Algorithms)
        {
            var plaintext = RandomNumberGenerator.GetBytes(64);

            var value = EncryptWrapped(payload, algorithm, "purpose"u8, plaintext);
            Assert.Equal(plaintext, DecryptWrapped(payload, algorithm, "purpose"u8, value));

            // Release ends the session, not the key: the next call reveals it again.
            Assert.Equal(NativeStatus.Ok, HkdfGuardNative.ReleaseWrappedKey(Service, payload));
            Assert.Equal(NativeStatus.Ok, HkdfGuardNative.ReleaseWrappedKey(Service, payload)); // twice is fine
            Assert.Equal(plaintext, DecryptWrapped(payload, algorithm, "purpose"u8, value));
        }

        HkdfGuardNative.ReleaseWrappedKey(Service, payload);
    }

    [WrappedKeysFact(NeedsKeyFileDirectory = true)]
    public async Task AWrappedKeyAndAKeyFileHoldingIt_ReadEachOthersValues()
    {
        var payload = NewPayload();
        var keyFile = Path.Combine(KeyFileDirectory, "same-dek.key");
        await TestDirectories.WriteKeyFileAsync(keyFile, payload);

        var fromFile = Encrypt(keyFile, AeadAlgorithm.ChaCha20Poly1305, "p"u8, "one"u8.ToArray());
        var fromMemory = EncryptWrapped(payload, AeadAlgorithm.ChaCha20Poly1305, "p"u8, "two"u8.ToArray());

        Assert.Equal("one"u8.ToArray(), DecryptWrapped(payload, AeadAlgorithm.ChaCha20Poly1305, "p"u8, fromFile));
        Assert.Equal("two"u8.ToArray(), Decrypt(keyFile, AeadAlgorithm.ChaCha20Poly1305, "p"u8, fromMemory));
        HkdfGuardNative.ReleaseWrappedKey(Service, payload);
    }

    [WrappedKeysFact]
    public void TwoWrappedKeys_DoNotReadEachOthersValues()
    {
        var first = NewPayload();
        var second = NewPayload();

        var value = EncryptWrapped(first, AeadAlgorithm.Aes256Gcm, default, "secret"u8.ToArray());
        var plaintext = new byte[16];
        plaintext.AsSpan().Fill(0xAA);
        var status = HkdfGuardNative.DecryptWrapped(Service, second, AeadAlgorithm.Aes256Gcm, default, value, plaintext, out _);

        Assert.Equal(NativeStatus.CiphertextAuthFailed, status);
        Assert.All(plaintext, b => Assert.Equal(0, b));
        HkdfGuardNative.ReleaseWrappedKey(Service, first);
        HkdfGuardNative.ReleaseWrappedKey(Service, second);
    }

    // A payload ends with its ciphertext and tag, then the 32-byte fingerprint of the KEK that
    // wrapped it.
    private const int PayloadFingerprintLength = 32;

    [WrappedKeysFact]
    public void APayloadWithAnAlteredTag_FailsAuthentication()
    {
        var payload = NewPayload();
        payload[^(PayloadFingerprintLength + 1)] ^= 0x01;

        var status = HkdfGuardNative.EncryptWrapped(Service, payload, AeadAlgorithm.Aes256Gcm, default, "x"u8, new byte[41], out _);

        Assert.Equal(NativeStatus.PayloadAuthFailed, status);
    }

    [WrappedKeysFact]
    public void APayloadWithAnAlteredFingerprint_NamesAnotherKek()
    {
        // The payload layout is per-platform: macOS's begins with the KEK fingerprint (bytes 0-31)
        // and ends with the GCM tag, so its last byte would fail authentication instead.
        var payload = NewPayload();
        if (OperatingSystem.IsMacOS())
            payload[0] ^= 0x01;
        else
            payload[^1] ^= 0x01;

        var status = HkdfGuardNative.EncryptWrapped(Service, payload, AeadAlgorithm.Aes256Gcm, default, "x"u8, new byte[41], out _);

        Assert.Equal(NativeStatus.KekFingerprintMismatch, status);
    }

    // --- Protected-secret files ----------------------------------------------------------------

    [NativeIntegrationFact(NeedsKeyFileDirectory = true, NeedsProtectedSecrets = true)]
    public void AMissingProtectedSecretFile_IsReportedByTheLibrary()
    {
        var status = HkdfGuardNative.OpenSecretFile(Path.Combine(KeyFileDirectory, "missing.secret"), new byte[HkdfGuardNative.SecretWrappedMaxLength], out _);

        Assert.Equal(NativeStatus.FileNotFound, status);
    }

    [NativeIntegrationFact(NeedsKeyFileDirectory = true, NeedsProtectedSecrets = true)]
    public async Task AKeyFile_IsNotAProtectedSecretFile()
    {
        var keyFile = await NewKeyFileAsync();

        var status = HkdfGuardNative.OpenSecretFile(keyFile, new byte[HkdfGuardNative.SecretWrappedMaxLength], out _);

        Assert.True(status is NativeStatus.FileTooShort or NativeStatus.FileMalformed, $"status {status}");
    }

    // --- Helpers -------------------------------------------------------------------------------

    private static byte[] NewPayload()
    {
        var buffer = new byte[HkdfGuardNative.WrappedMaxLength];
        var status = HkdfGuardNative.GenerateAndWrapDek(Service, buffer, out var written);
        Assert.True(status == NativeStatus.Ok, $"generate_and_wrap_dek: {status} ({HkdfGuardNative.Describe(status)})");
        return buffer[..written];
    }

    private async Task<string> NewKeyFileAsync()
    {
        var path = Path.Combine(KeyFileDirectory, $"{Guid.NewGuid():N}.key");
        await TestDirectories.WriteKeyFileAsync(path, NewPayload());
        return path;
    }

    private static byte[] Encrypt(string keyFile, AeadAlgorithm algorithm, ReadOnlySpan<byte> aad, byte[] plaintext)
    {
        var value = new byte[HkdfGuardNative.AeadValueLength(plaintext.Length) + 1];
        var status = HkdfGuardNative.Encrypt(Service, keyFile, algorithm, aad, plaintext, value, out var written);
        Assert.True(status == NativeStatus.Ok, $"encrypt: {status} ({HkdfGuardNative.Describe(status)})");
        Assert.Equal(0, value[written]); // the NUL
        return value[..written];
    }

    private static byte[] Decrypt(string keyFile, AeadAlgorithm algorithm, ReadOnlySpan<byte> aad, byte[] value)
    {
        var plaintext = new byte[value.Length];
        var status = HkdfGuardNative.Decrypt(Service, keyFile, algorithm, aad, value, plaintext, out var written);
        Assert.True(status == NativeStatus.Ok, $"decrypt: {status} ({HkdfGuardNative.Describe(status)})");
        return plaintext[..written];
    }

    private static void AssertDecryptFails(string keyFile, AeadAlgorithm algorithm, ReadOnlySpan<byte> aad, byte[] value, NativeStatus expected)
    {
        var plaintext = new byte[value.Length];
        plaintext.AsSpan().Fill(0xAA);

        var status = HkdfGuardNative.Decrypt(Service, keyFile, algorithm, aad, value, plaintext, out _);

        Assert.Equal(expected, status);
        Assert.All(plaintext, b => Assert.Equal(0, b));
    }

    private static byte[] EncryptWrapped(byte[] payload, AeadAlgorithm algorithm, ReadOnlySpan<byte> aad, byte[] plaintext)
    {
        var value = new byte[HkdfGuardNative.AeadValueLength(plaintext.Length) + 1];
        var status = HkdfGuardNative.EncryptWrapped(Service, payload, algorithm, aad, plaintext, value, out var written);
        Assert.True(status == NativeStatus.Ok, $"encrypt_wrapped: {status} ({HkdfGuardNative.Describe(status)})");
        return value[..written];
    }

    private static byte[] DecryptWrapped(byte[] payload, AeadAlgorithm algorithm, ReadOnlySpan<byte> aad, byte[] value)
    {
        var plaintext = new byte[value.Length];
        var status = HkdfGuardNative.DecryptWrapped(Service, payload, algorithm, aad, value, plaintext, out var written);
        Assert.True(status == NativeStatus.Ok, $"decrypt_wrapped: {status} ({HkdfGuardNative.Describe(status)})");
        return plaintext[..written];
    }
}
