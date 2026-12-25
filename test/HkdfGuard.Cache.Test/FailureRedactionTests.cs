using HkdfGuard.Abstractions;
using HkdfGuard.Cache.Test.TestHelpers;
using HkdfGuard.CryptoProvider.Managed;
using HkdfGuard.DataEncryptionKey.FormatProvider;
using HkdfGuard.Diagnostics;
using HkdfGuard.SecureFile.Test.TestHelpers;

namespace HkdfGuard.Cache.Test;

/// <summary>
/// With sensitive logging off, no log entry and no activity a failure leaves names the secret it was
/// about, however many caches and collections the failure passes through; the caller's exception still does.
/// </summary>
public sealed class FailureRedactionTests : IDisposable
{
    private readonly RecordedFailures _recorded = new();

    public void Dispose() => _recorded.Dispose();

    private static HkdfGuard.DataEncryptionKey.DataEncryptionKey NewKey() => new(InMemoryCryptoProvider.Create(AeadAlgorithm.Aes256Gcm));

    private void AssertNothingNames(string name, int activities, FakeLoggerEntries? entries = null)
    {
        Assert.Equal(activities, _recorded.Texts.Count);
        Assert.All(_recorded.Texts, text =>
        {
            Assert.DoesNotContain(name, text, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(ComponentTelemetry.RedactedName, text, StringComparison.Ordinal);
        });
        if (entries is null)
            return;
        var entry = Assert.Single(entries);
        Assert.Equal(2, entry.EventId.Id);
        Assert.DoesNotContain(name, entry.Message + entry.Exception, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(ComponentTelemetry.RedactedName, entry.Exception!.ToString(), StringComparison.Ordinal);
    }

    private sealed class FakeLoggerEntries(IEnumerable<(Microsoft.Extensions.Logging.LogLevel, Microsoft.Extensions.Logging.EventId EventId, string Message, Exception? Exception)> entries)
        : List<(Microsoft.Extensions.Logging.LogLevel, Microsoft.Extensions.Logging.EventId EventId, string Message, Exception? Exception)>(entries);

    [Theory]
    [InlineData(SecretNameMatching.Exact)]
    [InlineData(SecretNameMatching.IgnoreAsciiCase)]
    public async Task ARemoteCachesFailedFetch(SecretNameMatching matching)
    {
        await using var ring = TestRing.For(NewKey());
        var logger = new FakeLogger<FakeRemoteSecretCache>();
        var cache = new FakeRemoteSecretCache(ring, matching, logger)
        {
            OnFetch = (name, _) => throw new HttpRequestException($"refused to read 'secret/data/{name}'"),
        };
        var outer = new ProtectedCacheCollection().Add(new ProtectedCacheCollection().Add(cache));

        var thrown = Assert.Throws<HttpRequestException>(() => outer.Decrypt("Prod/Db#api-key", new byte[16]));

        Assert.Equal("refused to read 'secret/data/Prod/Db'", thrown.Message);
        // The fetch, the lookup in the cache's store, and both collections.
        AssertNothingNames("Prod/Db", 4, new(logger.Entries));
    }

    [Fact]
    public async Task ARemoteCachesFailedFetch_Async()
    {
        await using var ring = TestRing.For(NewKey());
        var logger = new FakeLogger<FakeRemoteSecretCache>();
        var cache = new FakeRemoteSecretCache(ring, SecretNameMatching.Exact, logger)
        {
            OnFetchAsync = async (name, _, _) =>
            {
                await Task.Yield();
                throw new HttpRequestException($"refused to read '{name}'");
            },
        };

        await Assert.ThrowsAsync<HttpRequestException>(async () => await new ProtectedCacheCollection().Add(cache).DecryptAsync("Prod/Db", new byte[16]));

        AssertNothingNames("Prod/Db", 3, new(logger.Entries));
    }

    [Fact]
    public async Task AKeyTheStoreHandsOverThatIsNotOne()
    {
        await using var ring = TestRing.For(NewKey());
        var logger = new FakeLogger<FakeRemoteSecretCache>();
        var cache = new FakeRemoteSecretCache(ring, SecretNameMatching.Exact, logger)
        {
            OnFetch = (_, sink) => sink.SetKeyBytes("admin password", "x"u8.ToArray()),
        };

        var thrown = Assert.Throws<ArgumentException>(() => cache.Decrypt("app", new byte[16]));

        Assert.Contains("admin password", thrown.Message, StringComparison.Ordinal);
        AssertNothingNames("admin password", 2, new(logger.Entries));
    }

    [Fact]
    public async Task WithSensitiveLogging_TheFailureIsLoggedAsItIs()
    {
        await using var ring = TestRing.For(NewKey());
        var logger = new FakeLogger<FakeRemoteSecretCache>();
        var failure = new HttpRequestException("refused to read 'app'");
        var cache = new FakeRemoteSecretCache(ring, SecretNameMatching.Exact, logger) { OnFetch = (_, _) => throw failure };
        var original = HkdfGuardTelemetry.Cache.EnableSensitiveLogging;
        try
        {
            HkdfGuardTelemetry.Cache.EnableSensitiveLogging = true;
            Assert.Throws<HttpRequestException>(() => cache.Decrypt("app", new byte[16]));
        }
        finally
        {
            HkdfGuardTelemetry.Cache.EnableSensitiveLogging = original;
        }

        Assert.Same(failure, Assert.Single(logger.Entries, e => e.EventId.Id == 2).Exception);
        Assert.All(_recorded.Texts, text => Assert.Contains("refused to read 'app'", text, StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AProtectedCachesFailedWrite(bool update)
    {
        var logger = new FakeLogger<ProtectedCache>();
        var cache = new ProtectedCache(new NamingRing("db-password"), logger);

        Assert.Throws<InvalidOperationException>(() =>
        {
            if (update)
                cache.AddOrUpdate("db-password", "x"u8.ToArray());
            else
                cache.Add("db-password", "x"u8.ToArray());
        });
        AssertNothingNames("db-password", 1, new(logger.Entries));
    }

    [Fact]
    public void AProtectedCachesFailedReEncryption()
    {
        var logger = new FakeLogger<ProtectedCache>();
        var ring = new NamingRing("db-password") { Failing = false };
        var cache = new ProtectedCache(ring, logger);
        cache.Add("db-password", "x"u8.ToArray());

        ring.Failing = true;
        ring.Rotate();

        AssertNothingNames("db-password", 1, new(logger.Entries));
    }

    [Fact]
    public void AFilePerSecretCachesFailure()
    {
        using var folder = new TrustedTempDirectory();
        File.WriteAllBytes(Path.Join(folder.Path, "db-password"), new byte[FilePerSecretCache.MaxFileLength + 1]);
        var cache = new FilePerSecretCache(folder.Path, folder.Trust, TestRing.For(NewKey()), new DefaultFormatProvider());

        // Names the file's whole path.
        var thrown = Assert.Throws<InvalidDataException>(() => new ProtectedCacheCollection().Add(cache).Decrypt("DB-password", new byte[16]));

        Assert.Contains("db-password", thrown.Message, StringComparison.Ordinal);
        AssertNothingNames("db-password", 3);
    }

    /// <summary>A ring whose failures name the secret, as a custom key provider's could.</summary>
    private sealed class NamingRing(string name) : IKeyRing
    {
        private readonly HkdfGuard.DataEncryptionKey.KeyRing _ring = TestRing.For(NewKey());

        public bool Failing { get; set; } = true;

        public int CurrentVersion => _ring.CurrentVersion;

        public (int Version, IDataEncryptionKey Key) GetCurrent() => Failing ? throw Failure() : _ring.GetCurrent();

        public IDataEncryptionKey Get(int version) => _ring.Get(version);

        public bool TryGet(int version, out IDataEncryptionKey? key) => _ring.TryGet(version, out key);

        public void AddRotationCallback(Action<int> onRotated) => _ring.AddRotationCallback(onRotated);

        public void Rotate() => _ring.Add(CurrentVersion + 1, NewKey());

        private InvalidOperationException Failure() => new($"can't encrypt '{name}'");
    }
}
