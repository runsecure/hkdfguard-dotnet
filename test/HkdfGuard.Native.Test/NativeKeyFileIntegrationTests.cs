using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using HkdfGuard.Abstractions;
using HkdfGuard.DataEncryptionKey;
using HkdfGuard.Native.Interop;
using HkdfGuard.Native.Interop.Test.TestHelpers;
using HkdfGuard.Native.Test.TestHelpers;

namespace HkdfGuard.Native.Test;

/// <summary>
/// The key files NativeKeyFileIntegrationTests share. The library keeps a key file's session until
/// its idle timeout, and a process may hold only the policy's [session] max_sessions (by default
/// 8) at once, so the suite opens four key files in all: a fresh DEK and the vectors' DEK, under
/// each algorithm. Made on first use, so skipped tests create nothing; removed afterwards.
/// </summary>
public sealed class NativeKeyFiles : IDisposable
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Dictionary<string, string> _files = [];
    private string? _directory;

    public string Directory => _directory ??= TestDirectories.CreateKeyFileDirectory("hkdfguard-native-");

    /// <summary>A key file holding a fresh DEK, for use under <paramref name="algorithm"/> only.</summary>
    public Task<string> FreshAsync(AeadAlgorithm algorithm)
        => GetAsync($"fresh-{algorithm}", () => NativeHost.NewKeyFileAsync(Directory));

    /// <summary>A key file holding the vectors' DEK, for use under <paramref name="algorithm"/> only.</summary>
    public Task<string> VectorsAsync(AeadAlgorithm algorithm, byte[] dek)
        => GetAsync($"vectors-{algorithm}", () => NativeHost.WrapAsync(Directory, dek));

    private async Task<string> GetAsync(string name, Func<Task<string>> create)
    {
        await _gate.WaitAsync();
        try
        {
            if (!_files.TryGetValue(name, out var path))
                _files[name] = path = await create();
            return path;
        }
        finally
        {
            _gate.Release();
        }
    }

    public void Dispose()
    {
        if (_directory is not null)
            System.IO.Directory.Delete(_directory, recursive: true);
        _gate.Dispose();
    }
}

/// <summary>
/// NativeCryptoProvider over key files, against the installed native library and the provisioned
/// test service (spec §14.4). Key files go in TestDirectories.CreateKeyFileDirectory, beneath a key
/// file root on Linux. Only <see cref="NativeKeyFiles"/>' four are ever opened successfully: see
/// there why.
/// </summary>
public sealed class NativeKeyFileIntegrationTests(NativeKeyFiles keyFiles) : IClassFixture<NativeKeyFiles>
{
    private static readonly AeadAlgorithm[] Algorithms = [AeadAlgorithm.Aes256Gcm, AeadAlgorithm.ChaCha20Poly1305];

    private static readonly byte[] Aad = "orders/v1"u8.ToArray();

    private static readonly Lazy<JsonElement> Vectors = new(() =>
    {
        using var stream = File.OpenRead(Path.Combine(AppContext.BaseDirectory, "Vectors", "aead-sessions-v1-vectors.json"));
        using var document = JsonDocument.Parse(stream);
        return document.RootElement.Clone();
    });

    private static byte[] VectorsDek => Convert.FromHexString(Vectors.Value.GetProperty("dek").GetString()!);

    private string Directory => keyFiles.Directory;

    private static string Service => NativeHost.Service;

    private static async Task<NativeCryptoProvider> OpenAsync(string path, AeadAlgorithm algorithm, string? service = null)
        => (NativeCryptoProvider)await new NativeCryptoProviderFactory().OpenKeyFileAsync(service ?? Service, path, algorithm);

    private static byte[] Encrypt(ICryptoProvider provider, byte[] plaintext, ReadOnlySpan<byte> aad)
    {
        var value = new byte[provider.GetValueBufferLength(plaintext.Length)];
        var written = provider.Encrypt(plaintext.ToArray(), aad, value);
        return value[..written];
    }

    private static byte[] Decrypt(ICryptoProvider provider, byte[] value, ReadOnlySpan<byte> aad)
    {
        var plaintext = new byte[provider.GetMaxPlaintextLength(value.Length)];
        var written = provider.Decrypt(value, aad, plaintext);
        return plaintext[..written];
    }

    private static byte[] Hex(JsonElement vector, string name) => Convert.FromHexString(vector.GetProperty(name).GetString()!);

    [NativeIntegrationFact(NeedsKeyFileDirectory = true)]
    public async Task TheVectors_DecryptThroughAKeyFileHoldingTheirDek_DeliveredWithHkdfguardWrap()
    {
        var providers = new Dictionary<AeadAlgorithm, NativeCryptoProvider>();
        foreach (var algorithm in Algorithms) // one DEK, one algorithm: a key file for each
            providers[algorithm] = await OpenAsync(await keyFiles.VectorsAsync(algorithm, VectorsDek), algorithm);

        try
        {
            var valid = Vectors.Value.GetProperty("valid").EnumerateArray().ToList();
            Assert.Equal(Algorithms, valid.Select(v => (AeadAlgorithm)v.GetProperty("algorithm").GetInt32()).Distinct().Order());
            foreach (var vector in valid)
            {
                var provider = providers[(AeadAlgorithm)vector.GetProperty("algorithm").GetInt32()];
                var value = Encoding.ASCII.GetBytes(vector.GetProperty("value").GetString()!);
                Assert.Equal(Hex(vector, "plaintext"), Decrypt(provider, value, Hex(vector, "aad")));
            }

            foreach (var vector in Vectors.Value.GetProperty("invalid").EnumerateArray())
            {
                var id = vector.GetProperty("id").GetString();
                if (!providers.TryGetValue((AeadAlgorithm)vector.GetProperty("algorithm").GetInt32(), out var provider))
                    continue; // an algorithm the API can't name
                var value = Encoding.ASCII.GetBytes(vector.GetProperty("value").GetString()!);
                var aad = vector.TryGetProperty("aad", out var a) ? Convert.FromHexString(a.GetString()!) : [];
                var ex = Record.Exception(() => Decrypt(provider, value, aad));

                if (vector.GetProperty("expect").GetString() == "CIPHERTEXT_AUTH_FAILED")
                    Assert.True(ex is AuthenticationTagMismatchException, $"{id}: {ex}");
                else
                    Assert.True(ex is ArgumentException or CryptographicException, $"{id}: {ex}"); // malformed: refused before or by the library
            }
        }
        finally
        {
            foreach (var provider in providers.Values)
                provider.Dispose();
        }
    }

    [NativeIntegrationFact(NeedsKeyFileDirectory = true)]
    public async Task Values_RoundTrip_UnderEachAlgorithm_AtEverySize()
    {
        foreach (var algorithm in Algorithms)
        {
            using var provider = await OpenAsync(await keyFiles.FreshAsync(algorithm), algorithm);
            foreach (var size in new[] { 0, 1, 2, 3, 32, 1024, 65536 })
            {
                var plaintext = RandomNumberGenerator.GetBytes(size);
                var value = Encrypt(provider, plaintext, Aad);

                Assert.Equal(AeadValue.GetLength(size), value.Length);
                Assert.True(AeadValue.IsCanonical(value));
                Assert.Equal(plaintext, Decrypt(provider, value, Aad));
            }
        }
    }

    [NativeIntegrationFact(NeedsKeyFileDirectory = true)]
    public async Task AWrongAad_AFlippedBit_OrATruncation_IsRefused()
    {
        using var provider = await OpenAsync(await keyFiles.FreshAsync(AeadAlgorithm.ChaCha20Poly1305), AeadAlgorithm.ChaCha20Poly1305);
        var value = Encrypt(provider, "a secret worth keeping"u8.ToArray(), Aad);

        Assert.Throws<AuthenticationTagMismatchException>(() => Decrypt(provider, value, "orders/v2"u8));
        Assert.Throws<AuthenticationTagMismatchException>(() => Decrypt(provider, value, []));

        var flipped = value.ToArray();
        flipped[20] = flipped[20] == (byte)'A' ? (byte)'B' : (byte)'A';
        Assert.Throws<AuthenticationTagMismatchException>(() => Decrypt(provider, flipped, Aad));

        Assert.Throws<AuthenticationTagMismatchException>(() => Decrypt(provider, value[..^4], Aad)); // a whole base64 quantum
        Assert.Throws<ArgumentException>(() => Decrypt(provider, value[..^1], Aad)); // not a value at all
    }

    [NativeIntegrationFact(NeedsKeyFileDirectory = true)]
    public async Task AValue_IsNotReadByAnotherKeyFile_NorUnderTheOtherAlgorithm()
    {
        var path = await keyFiles.FreshAsync(AeadAlgorithm.Aes256Gcm);
        using var aes = await OpenAsync(path, AeadAlgorithm.Aes256Gcm);
        using var other = await OpenAsync(await keyFiles.VectorsAsync(AeadAlgorithm.Aes256Gcm, VectorsDek), AeadAlgorithm.Aes256Gcm);
        var value = Encrypt(aes, "x"u8.ToArray(), Aad);

        Assert.Throws<AuthenticationTagMismatchException>(() => Decrypt(other, value, Aad));
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await OpenAsync(path, AeadAlgorithm.ChaCha20Poly1305));
    }

    [NativeIntegrationFact(NeedsKeyFileDirectory = true)]
    public async Task AMissingKeyFile_FailsTheOpen()
    {
        var path = Path.Combine(Directory, "missing.key");

        var ex = await Assert.ThrowsAsync<FileNotFoundException>(async () => await OpenAsync(path, AeadAlgorithm.Aes256Gcm));

        Assert.Equal(path, ex.FileName);
        Assert.Contains(Service, ex.Message);
    }

    [NativeIntegrationFact(NeedsKeyFileDirectory = true)]
    public async Task AKeyFileOthersCouldRewrite_IsUntrusted()
    {
        var path = await NativeHost.NewKeyFileAsync(Directory);
        if (OperatingSystem.IsWindows())
        {
            // Everyone may rewrite it: untrusted under either security model.
            var file = new FileInfo(path);
            var security = file.GetAccessControl();
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.WorldSid, null),
                FileSystemRights.Write, AccessControlType.Allow));
            file.SetAccessControl(security);
        }
        else
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.GroupWrite);
        }

        await Assert.ThrowsAsync<UnauthorizedAccessException>(async () => await OpenAsync(path, AeadAlgorithm.Aes256Gcm));
    }

    [NativeIntegrationFact(NeedsKeyFileDirectory = true)]
    public async Task AKeyFile_UnderAnotherService_IsRefused()
    {
        var path = await NativeHost.NewKeyFileAsync(Directory);

        var ex = await Assert.ThrowsAnyAsync<CryptographicException>(async () =>
            await OpenAsync(path, AeadAlgorithm.Aes256Gcm, NativeTestEnvironment.OtherServiceName));

        Assert.IsNotType<AuthenticationTagMismatchException>(ex);
        Assert.Contains(NativeTestEnvironment.OtherServiceName, ex.Message);
    }

    [NativeIntegrationFact(NeedsKeyFileDirectory = true)]
    public async Task AKeyFileFromBefore094_AsksToBeWrappedAgain()
    {
        var path = await NativeHost.NewPre094KeyFileAsync(Directory);

        var ex = await Assert.ThrowsAsync<InvalidDataException>(async () => await OpenAsync(path, AeadAlgorithm.Aes256Gcm));

        Assert.True(ex.Message.Contains("must be wrapped again", StringComparison.Ordinal), ex.Message);
    }

    [KeyFileRootsFact]
    public async Task AKeyFileOutsideTheKeyFileRoots_SaysWhereKeyFilesMayLive()
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsMacOS() && !OperatingSystem.IsWindows())
            return; // the attribute skips; this satisfies the platform analyzer

        var directory = TestDirectories.CreateDirectoryOutsideKeyRoots("hkdfguard-native-outside-");
        try
        {
            // A genuine key file, trusted in every other way: only its location is wrong.
            var path = await NativeHost.NewKeyFileAsync(directory);

            var ex = await Assert.ThrowsAsync<UnauthorizedAccessException>(async () => await OpenAsync(path, AeadAlgorithm.Aes256Gcm));

            Assert.Contains(NativeErrors.OutsideRootsAdvice, ex.Message);
            Assert.Contains(OperatingSystem.IsMacOS() ? "KeyFileRoots" : OperatingSystem.IsWindows() ? "KeyRootPaths" : "[key_files] roots", ex.Message);
            Assert.Contains($"{(int)NativeStatus.FileOutsideRoots}", ex.Message);
        }
        finally
        {
            System.IO.Directory.Delete(directory, recursive: true);
        }
    }

    [NativeIntegrationFact(NeedsKeyFileDirectory = true)]
    public async Task ARing_OverKeyFiles_ProtectsAndReadsBack_UnderEachAlgorithm()
    {
        var aes = await keyFiles.FreshAsync(AeadAlgorithm.Aes256Gcm);
        var chacha = await keyFiles.FreshAsync(AeadAlgorithm.ChaCha20Poly1305);
        string first;
        await using (var ring = await new KeyRingBuilder()
                         .WithServiceName(Service)
                         .WithCryptoProviderFactory(new NativeCryptoProviderFactory())
                         .WithKeyFile(1, aes, AeadAlgorithm.Aes256Gcm)
                         .BuildAsync())
        {
            first = ring.CreateProtector("orders").Encrypt("written under version 1");
        }

        await using var rotated = await new KeyRingBuilder()
            .WithServiceName(Service)
            .WithCryptoProviderFactory(new NativeCryptoProviderFactory())
            .WithKeyFile(1, aes, AeadAlgorithm.Aes256Gcm)
            .WithKeyFile(2, chacha, AeadAlgorithm.ChaCha20Poly1305)
            .BuildAsync();
        var protector = rotated.CreateProtector("orders");
        var second = protector.Encrypt("written under version 2");

        Assert.StartsWith("enc::v2::", second);
        Assert.Equal("written under version 1", Read(protector, first));
        Assert.Equal("written under version 2", Read(protector, second));
        Assert.ThrowsAny<CryptographicException>(() => Read(rotated.CreateProtector("invoices"), second));
    }

    private static string Read(IDataProtector protector, string formatted)
    {
        var result = new char[protector.GetMaxDecryptedLength(formatted)];
        return new string(result, 0, protector.Decrypt(formatted, result));
    }
}
