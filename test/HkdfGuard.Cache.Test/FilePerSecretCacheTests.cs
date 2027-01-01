using System.Security.Cryptography;
using System.Text;
using HkdfGuard.Abstractions;
using HkdfGuard.Cache.Test.TestHelpers;
using HkdfGuard.CryptoProvider.Managed;
using HkdfGuard.DataEncryptionKey;
using HkdfGuard.DataEncryptionKey.FormatProvider;
using HkdfGuard.Diagnostics;
using HkdfGuard.SecureFile;
using HkdfGuard.SecureFile.Test.TestHelpers;

namespace HkdfGuard.Cache.Test;

/// <summary>FilePerSecretCache over a real folder TrustedFile accepts, with values written by a ring's protectors.</summary>
public sealed class FilePerSecretCacheTests : IDisposable
{
    private readonly TrustedTempDirectory _dir = new();

    private string Folder => _dir.Path;

    public void Dispose() => _dir.Dispose();

    private static async Task<IDataEncryptionKey> NewKeyAsync()
        => new HkdfGuard.DataEncryptionKey.DataEncryptionKey(InMemoryCryptoProvider.Create(AeadAlgorithm.Aes256Gcm));

    private static async Task<KeyRing> NewRingAsync() => TestRing.For(await NewKeyAsync());

    private FilePerSecretCache CreateCache(IKeyRing ring) => new(Folder, _dir.Trust, ring, new DefaultFormatProvider());

    // Writes value to name's file, encrypted as a pipeline or deployer would: bound to that name.
    private void Write(KeyRing ring, string name, string value, string suffix = "")
        => File.WriteAllText(Path.Join(Folder, name), ring.CreateProtector(ProtectedConfigurationPurpose.For(name)).Encrypt(value) + suffix);

    private static string DecryptString(IProtectedReadOnlyCache cache, string name)
    {
        var result = new char[64];
        return new string(result, 0, cache.Decrypt(name, result.AsSpan()));
    }

    [Fact]
    public async Task AFile_DecryptsThroughEveryOverload()
    {
        var ring = await NewRingAsync();
        Write(ring, "Db-Password", "value");
        var cache = CreateCache(ring);

        Assert.Equal("value", DecryptString(cache, "Db-Password"));
        var bytes = new byte[16];
        Assert.Equal("value", Encoding.UTF8.GetString(bytes, 0, cache.Decrypt("Db-Password", bytes)));
        Assert.True(cache.TryGetMaxDecryptedLength("Db-Password", out var max));
        Assert.True(max >= 5);

        var chars = new char[16];
        Assert.Equal("value", new string(chars, 0, await cache.DecryptAsync("Db-Password", chars.AsMemory())));
        Assert.Equal("value", Encoding.UTF8.GetString(bytes, 0, await cache.DecryptAsync("Db-Password", bytes.AsMemory())));
        Assert.Equal(max, await cache.GetMaxDecryptedLengthAsync("Db-Password"));
    }

    [Fact]
    public async Task ANameInAnotherCase_FindsTheFile_OnEveryPlatform()
    {
        // The binding ignores ASCII case, so every spelling of a name is one secret.
        var ring = await NewRingAsync();
        Write(ring, "db-password", "value");
        var cache = CreateCache(ring);

        Assert.Equal("value", DecryptString(cache, "DB-PASSWORD"));
        Assert.Equal("value", DecryptString(cache, "db-password"));
    }

    [Fact]
    public async Task TwoFilesWhoseNamesDifferOnlyInCase_AreRefused()
    {
        // Python review L6: both values are bound to one name, so on Linux either file could be
        // copied over the other and read as its secret.
        var ring = await NewRingAsync();
        Write(ring, "db-password", "lower");
        if (File.Exists(Path.Join(Folder, "DB-PASSWORD")))
            return; // A file system that ignores case can't hold both.
        Write(ring, "DB-PASSWORD", "upper");
        var cache = CreateCache(ring);

        foreach (var name in new[] { "db-password", "DB-PASSWORD", "Db-Password" })
        {
            var ex = Assert.Throws<InvalidDataException>(() => cache.Decrypt(name, new byte[64]));
            Assert.Contains("in different cases", ex.Message);
        }
    }

    private const int SecretCount = 20;

    // Non-ASCII fragments, so each secret also exercises multi-byte UTF-8 - "🔑" as a surrogate pair.
    private static readonly string[] NonAscii = ["café", "naïve", "日本語", "Ωμέγα", "🔑", "Größe"];

    // SecretCount secrets, each a random Base64 run of random length plus random non-ASCII text,
    // under names that differ only by number.
    private static Dictionary<string, string> RandomSecrets()
        => Enumerable.Range(0, SecretCount).ToDictionary(
            i => $"Secret-{i:D2}",
            _ => Convert.ToBase64String(RandomNumberGenerator.GetBytes(RandomNumberGenerator.GetInt32(16, 129)))
                 + " " + NonAscii[RandomNumberGenerator.GetInt32(NonAscii.Length)]
                 + " " + NonAscii[RandomNumberGenerator.GetInt32(NonAscii.Length)]);

    // Writes every secret encrypted, and checks each file holds only the formatted ciphertext:
    // ASCII Base64, with neither the secret's random text nor its non-ASCII text anywhere in it.
    private void WriteAndVerifyEncrypted(KeyRing ring, Dictionary<string, string> secrets)
    {
        foreach (var (name, value) in secrets)
        {
            Write(ring, name, value);

            var onDisk = File.ReadAllBytes(Path.Join(Folder, name));
            var text = Encoding.ASCII.GetString(onDisk);
            Assert.All(onDisk, b => Assert.True(b < 0x80, "The file holds a non-ASCII byte."));
            Assert.Matches("^enc::v1::[A-Za-z0-9+/]+=*$", text);
            Assert.DoesNotContain(value.Split(' ')[0], text);
            Assert.False(onDisk.AsSpan().IndexOf(Encoding.UTF8.GetBytes(value)) >= 0);
        }
    }

    // Checks every secret through every overload, sync and async, chars and bytes.
    private static async Task AssertEachDecryptsAsync(FilePerSecretCache cache, Dictionary<string, string> secrets)
    {
        foreach (var (name, value) in secrets)
        {
            Assert.True(cache.TryGetMaxDecryptedLength(name, out var max));
            Assert.Equal(max, await cache.GetMaxDecryptedLengthAsync(name));
            Assert.True(max >= Encoding.UTF8.GetByteCount(value));

            var chars = new char[max];
            Assert.Equal(value, new string(chars, 0, cache.Decrypt(name, chars.AsSpan())));
            Assert.Equal(value, new string(chars, 0, await cache.DecryptAsync(name, chars.AsMemory())));

            var bytes = new byte[max];
            Assert.Equal(value, Encoding.UTF8.GetString(bytes, 0, cache.Decrypt(name, bytes.AsSpan())));
            Assert.Equal(value, Encoding.UTF8.GetString(bytes, 0, await cache.DecryptAsync(name, bytes.AsMemory())));
        }
    }

    [Fact]
    public async Task TwentyRandomSecrets_AreOnlyCiphertextOnDisk_AndEachDecryptsThroughEveryOverload()
    {
        var ring = await NewRingAsync();
        var secrets = RandomSecrets();
        WriteAndVerifyEncrypted(ring, secrets);

        await AssertEachDecryptsAsync(CreateCache(ring), secrets);
    }

    [Fact]
    public async Task TwentyRandomSecrets_LoadedConcurrently_AreServedFromMemoryOnceTheirFilesAreGone()
    {
        var ring = await NewRingAsync();
        var secrets = RandomSecrets();
        WriteAndVerifyEncrypted(ring, secrets);
        var cache = CreateCache(ring);

        // Every secret's first lookup at once, half of them twice, so loads also race each other.
        var loads = secrets.Keys.Concat(secrets.Keys.Take(SecretCount / 2))
            .Select(name => Task.Run(async () => await cache.GetMaxDecryptedLengthAsync(name)));
        Assert.All(await Task.WhenAll(loads), max => Assert.True(max > 0));

        foreach (var name in secrets.Keys)
            File.Delete(Path.Join(Folder, name));
        Assert.Empty(Directory.EnumerateFiles(Folder));

        await AssertEachDecryptsAsync(cache, secrets);
    }

    [Fact]
    public async Task SurroundingWhitespace_IsIgnored()
    {
        var ring = await NewRingAsync();
        Write(ring, "item", "value", suffix: "\r\n");

        Assert.Equal("value", DecryptString(CreateCache(ring), "item"));
    }

    [Fact]
    public async Task AFile_IsReadOnce_ThenServedFromMemory()
    {
        var ring = await NewRingAsync();
        var cache = CreateCache(ring);
        Write(ring, "item", "first");
        Assert.Equal("first", DecryptString(cache, "item"));

        Write(ring, "item", "second");
        Assert.Equal("first", DecryptString(cache, "item"));
        File.Delete(Path.Join(Folder, "item"));
        Assert.Equal("first", DecryptString(cache, "item"));
        var chars = new char[16];
        Assert.Equal("first", new string(chars, 0, await cache.DecryptAsync("item", chars.AsMemory())));
    }

    [Fact]
    public async Task AChangedFile_IsPickedUpByANewInstance()
    {
        var ring = await NewRingAsync();
        Write(ring, "item", "first");
        Assert.Equal("first", DecryptString(CreateCache(ring), "item"));

        Write(ring, "item", "second");
        Assert.Equal("second", DecryptString(CreateCache(ring), "item"));
    }

    [Fact]
    public async Task AMissingSecret_IsntRemembered_SoAFileAddedLaterIsFound()
    {
        var ring = await NewRingAsync();
        var cache = CreateCache(ring);
        Assert.Equal(0, cache.Decrypt("item", new byte[16]));

        Write(ring, "item", "value");
        Assert.Equal("value", DecryptString(cache, "item"));
    }

    [Fact]
    public async Task AMissingOrEmptyFile_IsMissing()
    {
        var ring = await NewRingAsync();
        File.WriteAllText(Path.Join(Folder, "empty"), " \n");
        var cache = CreateCache(ring);

        foreach (var name in new[] { "absent", "empty" })
        {
            Assert.Equal(0, cache.Decrypt(name, new byte[16]));
            Assert.Equal(0, cache.Decrypt(name, new char[16]));
            Assert.False(cache.TryGetMaxDecryptedLength(name, out var max));
            Assert.Equal(0, max);
            Assert.Equal(0, await cache.DecryptAsync(name, new byte[16].AsMemory()));
            Assert.Equal(0, await cache.DecryptAsync(name, new char[16].AsMemory()));
            Assert.Equal(0, await cache.GetMaxDecryptedLengthAsync(name));
        }
    }

    [Fact]
    public async Task AFolderRemovedAfterConstruction_ReportsEverySecretMissing()
    {
        var ring = await NewRingAsync();
        Write(ring, "item", "value");
        var cache = CreateCache(ring);
        Directory.Delete(Folder, recursive: true);

        Assert.Equal(0, cache.Decrypt("item", new byte[16]));
    }

    [Theory]
    [InlineData("")]
    [InlineData(".hidden")]
    [InlineData("..")]
    [InlineData("../item")]
    [InlineData("sub/item")]
    [InlineData(@"sub\item")]
    [InlineData("db:password")]
    [InlineData("café")]
    [InlineData("secret.")]   // Windows drops the dot and opens "secret"
    [InlineData("item.")]
    [InlineData("CON")]       // Windows opens a device for these, with or without an extension
    [InlineData("con")]
    [InlineData("Nul.txt")]
    [InlineData("aux.json")]
    [InlineData("PRN")]
    [InlineData("COM1")]
    [InlineData("com9.key")]
    [InlineData("LPT0")]
    [InlineData("lpt3.x.y")]
    public async Task ANameThatCantBeAFileName_IsMissing_WithoutReadingOutsideTheFolder(string name)
    {
        var ring = await NewRingAsync();
        Directory.CreateDirectory(Path.Join(Folder, "sub"));
        Write(ring, "item", "value");
        var cache = new FilePerSecretCache(Path.Join(Folder, "sub"), _dir.Trust, ring, new DefaultFormatProvider());

        Assert.False(FilePerSecretCache.IsValidName(name));
        Assert.Equal(0, cache.Decrypt(name, new byte[16]));
        Assert.Equal(0, await cache.DecryptAsync(name, new char[16].AsMemory()));
    }

    [Fact]
    public void IsValidName_AcceptsUpToMaxNameLength_OfLettersDigitsAndPunctuation()
    {
        Assert.True(FilePerSecretCache.IsValidName("Db-Password_v2.txt"));
        // Near the reserved device names, but not them.
        foreach (var name in new[] { "CONFIG", "console.txt", "nulls", "auxiliary", "COM", "COM10", "LPTX", "my.con", "item.v1" })
            Assert.True(FilePerSecretCache.IsValidName(name), name);
        Assert.True(FilePerSecretCache.IsValidName(new string('a', FilePerSecretCache.MaxNameLength)));
        Assert.False(FilePerSecretCache.IsValidName(new string('a', FilePerSecretCache.MaxNameLength + 1)));
        Assert.False(FilePerSecretCache.IsValidName(null));
    }

    [Fact]
    public async Task AFileCopiedUnderAnotherName_FailsAuthentication()
    {
        var ring = await NewRingAsync();
        Write(ring, "admin", "secret");
        File.Copy(Path.Join(Folder, "admin"), Path.Join(Folder, "reader"));
        var cache = CreateCache(ring);

        Assert.ThrowsAny<CryptographicException>(() => cache.Decrypt("reader", new byte[16]));
        Assert.ThrowsAny<CryptographicException>(() => cache.Decrypt("reader", new char[16]));
        Assert.ThrowsAny<CryptographicException>(() => cache.TryGetMaxDecryptedLength("reader", out _));
        await Assert.ThrowsAnyAsync<CryptographicException>(async () => await cache.DecryptAsync("reader", new byte[16].AsMemory()));
        await Assert.ThrowsAnyAsync<CryptographicException>(async () => await cache.DecryptAsync("reader", new char[16].AsMemory()));
        await Assert.ThrowsAnyAsync<CryptographicException>(async () => await cache.GetMaxDecryptedLengthAsync("reader"));
    }

    [Fact]
    public async Task AFileThatFailsAuthentication_IsntCached_SoAFixedFileIsReadNextTime()
    {
        var ring = await NewRingAsync();
        Write(ring, "admin", "secret");
        File.Copy(Path.Join(Folder, "admin"), Path.Join(Folder, "reader"));
        var cache = CreateCache(ring);
        Assert.ThrowsAny<CryptographicException>(() => cache.Decrypt("reader", new byte[16]));

        Write(ring, "reader", "fixed");
        Assert.Equal("fixed", DecryptString(cache, "reader"));
    }

    [Fact]
    public async Task AFileInAnUntrustedLocation_IsRefused_AndNotCached()
    {
        if (!OperatingSystem.IsWindows() && Environment.UserName == "root")
            return; // root's files are trusted

        var ring = await NewRingAsync();
        Write(ring, "item", "value");
        var untrusted = new FilePerSecretCache(Folder, KeyFileTrust.AdministratorsOnly, ring, new DefaultFormatProvider());

        Assert.Throws<UnauthorizedAccessException>(() => untrusted.Decrypt("item", new byte[16]));
        await Assert.ThrowsAsync<UnauthorizedAccessException>(async () => await untrusted.DecryptAsync("item", new byte[16].AsMemory()));
        Assert.Equal("value", DecryptString(CreateCache(ring), "item"));
    }

    [Fact]
    public async Task AValueUnderAnOlderKeyVersion_StillDecryptsAfterRotation()
    {
        var ring = await NewRingAsync();
        Write(ring, "item", "old");
        ring.Add(2, await NewKeyAsync());
        Write(ring, "other", "new");
        var cache = CreateCache(ring);

        Assert.Equal("old", DecryptString(cache, "item"));
        Assert.Equal("new", DecryptString(cache, "other"));
    }

    [Fact]
    public async Task AValueUnderAKeyVersionTheRingDoesntHold_Throws()
    {
        var ring = await NewRingAsync();
        File.WriteAllText(Path.Join(Folder, "item"), new DefaultFormatProvider().Format(7, System.Text.Encoding.ASCII.GetBytes(Convert.ToBase64String(RandomNumberGenerator.GetBytes(40)))));

        Assert.Throws<KeyNotFoundException>(() => CreateCache(ring).Decrypt("item", new byte[64]));
    }

    [Fact]
    public async Task AFileOverMaxFileLength_IsRefused()
    {
        var ring = await NewRingAsync();
        File.WriteAllBytes(Path.Join(Folder, "huge"), new byte[FilePerSecretCache.MaxFileLength + 1]);
        var cache = CreateCache(ring);

        Assert.Throws<InvalidDataException>(() => cache.Decrypt("huge", new byte[16]));
        await Assert.ThrowsAsync<InvalidDataException>(async () => await cache.GetMaxDecryptedLengthAsync("huge"));
    }

    [Fact]
    public async Task ALargeValue_DecryptsAsCharacters_ThroughAPinnedBuffer()
    {
        // Over the default format's limit, so ring and cache both allow longer values.
        var format = new DefaultFormatProvider(maxEncryptedLength: 16 * 1024);
        var ring = new KeyRing(format);
        ring.Add(1, await NewKeyAsync());
        var value = new string('x', ArrayUtility.MaxStackBytes + 10);
        Write(ring, "large", value);
        var cache = new FilePerSecretCache(Folder, _dir.Trust, ring, format);

        var result = new char[value.Length];
        Assert.Equal(value.Length, cache.Decrypt("large", result.AsSpan()));
        Assert.Equal(value, new string(result));
    }

    [Fact]
    public async Task ACancelledToken_Throws()
    {
        var cache = CreateCache(await NewRingAsync());

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await cache.DecryptAsync("item", new byte[16].AsMemory(), new CancellationToken(canceled: true)));
    }

    [Fact]
    public async Task SensitiveLogging_DoesntChangeTheResult()
    {
        var ring = await NewRingAsync();
        Write(ring, "item", "value");
        var original = HkdfGuardTelemetry.Cache.EnableSensitiveLogging;
        HkdfGuardTelemetry.Cache.EnableSensitiveLogging = true;
        try
        {
            Assert.Equal("value", DecryptString(CreateCache(ring), "item"));
        }
        finally
        {
            HkdfGuardTelemetry.Cache.EnableSensitiveLogging = original;
        }
    }

    [Fact]
    public async Task Constructor_ValidatesItsArguments()
    {
        var ring = await NewRingAsync();
        var format = new DefaultFormatProvider();

        var trust = _dir.Trust;

        Assert.Throws<ArgumentNullException>(() => new FilePerSecretCache(null!, trust, ring, format));
        Assert.Throws<ArgumentException>(() => new FilePerSecretCache("", trust, ring, format));
        Assert.Throws<ArgumentNullException>(() => new FilePerSecretCache(Folder, null!, ring, format));
        Assert.Throws<ArgumentNullException>(() => new FilePerSecretCache(Folder, trust, null!, format));
        Assert.Throws<ArgumentNullException>(() => new FilePerSecretCache(Folder, trust, ring, null!));
        Assert.Throws<DirectoryNotFoundException>(() => new FilePerSecretCache(Path.Join(Folder, "absent"), trust, ring, format));
        Assert.Equal(Path.GetFullPath(Folder), new FilePerSecretCache(Folder, _dir.Trust, ring, format).FolderPath);
    }

    [Fact]
    public async Task ANullName_Throws()
    {
        var cache = CreateCache(await NewRingAsync());

        Assert.Throws<ArgumentNullException>(() => cache.Decrypt(null!, new byte[16]));
        Assert.Throws<ArgumentNullException>(() => cache.TryGetMaxDecryptedLength(null!, out _));
    }

    // Unicode's case folding, though not OrdinalIgnoreCase's, makes the Kelvin sign a 'k'.
    [Fact]
    public async Task ANameNoFileCanHave_IsAMiss_EvenWithALookalikeCached()
    {
        var ring = await NewRingAsync();
        Write(ring, "key", "value");
        var cache = CreateCache(ring);
        Assert.Equal("value", DecryptString(cache, "key"));

        Assert.False(cache.TryGetMaxDecryptedLength("\u212Aey", out _));
        Assert.Equal(0, cache.Decrypt("\u212Aey", new byte[16]));
        // The name is checked before anything else, so not even a cancelled token matters.
        Assert.Equal(0, await cache.DecryptAsync("\u212Aey", new byte[16].AsMemory(), new CancellationToken(canceled: true)));
    }
}
