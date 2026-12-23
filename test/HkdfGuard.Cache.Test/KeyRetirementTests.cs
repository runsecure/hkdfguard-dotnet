using System.Text;
using HkdfGuard.Abstractions;
using HkdfGuard.Cache.Test.TestHelpers;

namespace HkdfGuard.Cache.Test;

/// <summary>
/// Once the ring retires the key a cached value was encrypted under, the value can never be decrypted
/// again. A remote cache drops it and fetches the secret again. ProtectedCache re-encrypts its values
/// when the ring rotates, before the old key can retire; on a ring that doesn't notify it of
/// rotation, it still throws KeyNotFoundException.
/// </summary>
public class KeyRetirementTests
{
    private static string DecryptString(IProtectedReadOnlyCache cache, string name)
    {
        var result = new char[256];
        return new string(result, 0, cache.Decrypt(name, result.AsSpan()));
    }

    private static async Task<string> DecryptStringAsync(IProtectedReadOnlyCache cache, string name)
    {
        var result = new char[256];
        return new string(result, 0, await cache.DecryptAsync(name, result.AsMemory()));
    }

    [Fact]
    public async Task RemoteCache_AValueUnderARetiredKey_IsFetchedAgain_UnderTheCurrentKey()
    {
        await using var ring = new RetiringRing();
        var cache = new FakeRemoteSecretCache(ring, SecretNameMatching.Exact);
        cache.Set("item", "value");
        Assert.Equal("value", DecryptString(cache, "item"));

        ring.Rotate();
        ring.RetireSuperseded();

        Assert.Equal("value", DecryptString(cache, "item"));
        Assert.Equal("value", DecryptString(cache, "item"));
        Assert.Equal(["item", "item"], cache.Fetches);
    }

    [Fact]
    public async Task RemoteCache_Async_AValueUnderARetiredKey_IsFetchedAgain()
    {
        await using var ring = new RetiringRing();
        var cache = new FakeRemoteSecretCache(ring, SecretNameMatching.Exact);
        cache.Set("item", "value");
        Assert.Equal("value", await DecryptStringAsync(cache, "item"));

        ring.Rotate();
        ring.RetireSuperseded();

        Assert.Equal("value", await DecryptStringAsync(cache, "item"));
        Assert.Equal(2, cache.AsyncFetches.Count);
    }

    [Fact]
    public async Task RemoteCache_TheLengthOfAValueUnderARetiredKey_IsThatOfTheValueFetchedAgain()
    {
        await using var ring = new RetiringRing();
        var cache = new FakeRemoteSecretCache(ring, SecretNameMatching.Exact);
        cache.Set("item", "short");
        Assert.Equal("short", DecryptString(cache, "item"));

        // Changed in the store: the cached value would otherwise be kept, but it can't be read now.
        cache.Set("item", new string('x', 200));
        ring.Rotate();
        ring.RetireSuperseded();

        Assert.True(cache.TryGetMaxDecryptedLength("item", out var maxLength));
        Assert.True(maxLength >= 200);
        Assert.Equal(new string('x', 200), DecryptString(cache, "item"));
        Assert.Equal(2, cache.Fetches.Count);
    }

    [Fact]
    public async Task RemoteCache_OneRefetch_RestoresEveryKeyOfTheSecret()
    {
        await using var ring = new RetiringRing();
        var cache = new FakeRemoteSecretCache(ring, SecretNameMatching.Exact)
        {
            OnFetch = (_, sink) => sink.SetBytesWithJsonKeys(Encoding.UTF8.GetBytes("""{"a":"one","b":"two"}""")),
        };
        Assert.Equal("one", DecryptString(cache, "app#a"));
        Assert.Equal("two", DecryptString(cache, "app#b"));
        Assert.Single(cache.Fetches);

        ring.Rotate();
        ring.RetireSuperseded();

        Assert.Equal("one", DecryptString(cache, "app#a"));
        Assert.Equal("two", DecryptString(cache, "app#b"));
        Assert.Equal(2, cache.Fetches.Count);
    }

    [Fact]
    public async Task RemoteCache_ASecretDeletedSinceItWasCached_IsReportedMissingOnceItsKeyRetires()
    {
        await using var ring = new RetiringRing();
        var cache = new FakeRemoteSecretCache(ring, SecretNameMatching.Exact);
        cache.Set("item", "value");
        Assert.Equal("value", DecryptString(cache, "item"));

        cache.OnFetch = (_, _) => { }; // the store no longer has it
        ring.Rotate();
        ring.RetireSuperseded();

        Assert.Equal("", DecryptString(cache, "item"));
        Assert.False(cache.TryGetMaxDecryptedLength("item", out _));
    }

    [Fact]
    public async Task RemoteCache_AFailedRefetch_Throws_AndTheNextLookupFetchesAgain()
    {
        await using var ring = new RetiringRing();
        var cache = new FakeRemoteSecretCache(ring, SecretNameMatching.Exact);
        cache.Set("item", "value");
        Assert.Equal("value", DecryptString(cache, "item"));

        ring.Rotate();
        ring.RetireSuperseded();
        cache.OnFetch = (_, _) => throw new HttpRequestException("store unavailable");

        Assert.Throws<HttpRequestException>(() => DecryptString(cache, "item"));

        cache.OnFetch = null;
        Assert.Equal("value", DecryptString(cache, "item"));
    }

    [Fact]
    public async Task Collection_ARemoteValueUnderARetiredKey_NoLongerFailsTheLookup()
    {
        await using var ring = new RetiringRing();
        var remote = new FakeRemoteSecretCache(ring, SecretNameMatching.Exact);
        remote.Set("item", "value");
        var collection = new ProtectedCacheCollection().Add(remote);
        Assert.Equal("value", DecryptString(collection, "item"));

        ring.Rotate();
        ring.RetireSuperseded();

        Assert.Equal("value", DecryptString(collection, "item"));
        Assert.Equal("value", await DecryptStringAsync(collection, "item"));
    }

    [Fact]
    public async Task ProtectedCache_ValuesAreReEncryptedOnRotation_AndOutliveTheOldKey()
    {
        await using var ring = new RetiringRing();
        var cache = new ProtectedCache(ring);
        cache.Add("chars", "value".ToCharArray());
        cache.Add("bytes", "other"u8.ToArray());

        ring.Rotate();
        ring.RetireSuperseded();

        Assert.Equal("value", DecryptString(cache, "chars"));
        var result = new byte[16];
        Assert.Equal("other", Encoding.UTF8.GetString(result, 0, cache.Decrypt("bytes", result)));
        Assert.Equal("value", await DecryptStringAsync(cache, "chars"));
    }

    [Fact]
    public async Task ProtectedCache_SurvivesManyRotations()
    {
        await using var ring = new RetiringRing();
        var cache = new ProtectedCache(ring);
        cache.Add("item", "value".ToCharArray());

        for (var i = 0; i < 5; i++)
        {
            ring.Rotate();
            ring.RetireSuperseded();
        }

        Assert.Equal("value", DecryptString(cache, "item"));
    }

    [Fact]
    public async Task ProtectedCache_AValueUpdatedAfterTheRotation_IsKept()
    {
        await using var ring = new RetiringRing();
        var cache = new ProtectedCache(ring);
        cache.Add("item", "first".ToCharArray());

        ring.Rotate();
        cache.AddOrUpdate("item", "second".ToCharArray());
        ring.Rotate();
        ring.RetireSuperseded();

        Assert.Equal("second", DecryptString(cache, "item"));
    }

    [Fact]
    public async Task ProtectedCache_OnARingThatDoesNotNotify_AValueUnderARetiredKey_StillThrowsKeyNotFound()
    {
        // Nothing tells the cache to re-encrypt, and it holds only what the application added, so
        // there is nowhere to get the value again.
        await using var ring = new RetiringRing { NotifiesRotation = false };
        var cache = new ProtectedCache(ring);
        cache.Add("item", "value".ToCharArray());

        ring.Rotate();
        ring.RetireSuperseded();

        Assert.Throws<KeyNotFoundException>(() => DecryptString(cache, "item"));
    }

    [Fact]
    public async Task ProtectedCache_IsNotKeptAliveByTheRing()
    {
        await using var ring = new RetiringRing();
        var reference = AddCache(ring);

        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();

        Assert.False(reference.TryGetTarget(out _));
        ring.Rotate(); // a callback whose cache is gone is dropped, not run
    }

    // Not inlined, so no local in the test keeps the cache reachable.
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static WeakReference<ProtectedCache> AddCache(IKeyRing ring)
    {
        var cache = new ProtectedCache(ring);
        cache.Add("item", "value".ToCharArray());
        return new WeakReference<ProtectedCache>(cache);
    }
}
