using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using ConfigurationResolver.Exceptions;
using ConfigurationResolver.Interfaces;
using ConfigurationResolver.Providers;
using ConfigurationResolver.Tokens;
using HkdfGuard.Abstractions;
using HkdfGuard.Cache;
using HkdfGuard.Cache.Test.TestHelpers;
using HkdfGuard.CryptoProvider.Managed;
using HkdfGuard.DataEncryptionKey;
using HkdfGuard.Diagnostics;
using HkdfGuard.Integration.ConfigurationResolver.Test.TestHelpers;

namespace HkdfGuard.Integration.ConfigurationResolver.Test;

public class ResolvingProtectedCacheCollectionTests
{
    private static async Task<KeyRing> CreateRingAsync()
    {
        var key = new HkdfGuard.DataEncryptionKey.DataEncryptionKey(InMemoryCryptoProvider.Create(AeadAlgorithm.Aes256Gcm));
        return TestRing.For(key);
    }

    private static async Task<(ResolvingProtectedCacheCollection Collection, PlainSource Source)> CreateAsync()
    {
        var source = new PlainSource
        {
            ["conn"] = "Host=${host};Password=${password}",
            ["host"] = "db.internal",
            ["password"] = "s3cret",
        };
        return (new ResolvingProtectedCacheCollection(await CreateRingAsync()).AddTemplateSource(source), source);
    }

    private static string DecryptChars(ResolvingProtectedCacheCollection collection, string name)
    {
        Assert.True(collection.TryGetMaxDecryptedLength(name, out var maxLength));
        var result = new char[maxLength];
        return new string(result, 0, collection.Decrypt(name, result));
    }

    private static string DecryptBytes(ResolvingProtectedCacheCollection collection, string name)
    {
        Assert.True(collection.TryGetMaxDecryptedLength(name, out var maxLength));
        var result = new byte[maxLength];
        return Encoding.UTF8.GetString(result, 0, collection.Decrypt(name, result));
    }

    // Its private store is looked in first for every name, and would count each as a decrypt not found.
    [Fact]
    public async Task ItsOwnLookups_ArentCountedAsCacheDecrypts()
    {
        // Counted on this test's own async flow: other tests record to the same meter meanwhile.
        var flow = new AsyncLocal<StrongBox<int>?>();
        var count = flow.Value = new StrongBox<int>();
        using var listener = new System.Diagnostics.Metrics.MeterListener
        {
            InstrumentPublished = (instrument, l) =>
            {
                if (instrument.Name == HkdfGuard.Diagnostics.MetricNames.Cache.Operations)
                    l.EnableMeasurementEvents(instrument);
            },
        };
        listener.SetMeasurementEventCallback<long>((_, _, _, _) =>
        {
            if (flow.Value is { } counted)
                counted.Value++;
        });
        listener.Start();
        var (collection, _) = await CreateAsync();

        Assert.Equal("Host=db.internal;Password=s3cret", DecryptChars(collection, "conn"));
        Assert.Equal("db.internal", DecryptBytes(collection, "host"));

        Assert.Equal(0, count.Value); // PlainSource counts nothing itself
    }

    // The buffer a template is read into holds plaintext as soon as the source starts writing it.
    [Fact]
    public async Task ATemplateBuffer_IsZeroed_WhenReadingTheSourceFails()
    {
        var (collection, source) = await CreateAsync();
        source.OnFirstDecrypt = ("conn", () => throw new IOException("The source failed mid-read."));
        var buffer = Enumerable.Repeat((byte)0x5A, 64).ToArray();

        Assert.Throws<IOException>(() => collection.ReadTemplate(source, "conn", buffer, out _, out _));

        Assert.All(buffer, b => Assert.Equal(0, b));
    }

    [Fact]
    public async Task ATemplateBuffer_IsZeroed_WhenTheValueHoldsNoItems_AndReturnedWhenItDoes()
    {
        var (collection, source) = await CreateAsync();
        var plain = new byte[64];
        var template = new byte[64];

        Assert.Null(collection.ReadTemplate(source, "password", plain, out var plainLength, out var plainReader));
        Assert.Same(template, collection.ReadTemplate(source, "conn", template, out var length, out var reader));

        Assert.Equal("s3cret".Length, plainLength);
        Assert.Null(plainReader);
        Assert.All(plain, b => Assert.Equal(0, b));
        Assert.Equal("Host=${host};Password=${password}", Encoding.UTF8.GetString(template, 0, length));
        Assert.Equal(["host", "password"], reader!.Keys());
    }

    [Fact]
    public async Task ALookup_WhoseSourceFails_Propagates_AndTheNextOneWorks()
    {
        var (collection, source) = await CreateAsync();
        source.OnFirstDecrypt = ("conn", () => throw new IOException("The source failed mid-read."));

        Assert.Throws<IOException>(() => collection.Decrypt("conn", new char[64]));

        Assert.Equal("Host=db.internal;Password=s3cret", DecryptChars(collection, "conn"));
    }

    [Fact]
    public async Task Template_IsResolvedFromTheSources_AndCached()
    {
        var (collection, source) = await CreateAsync();

        Assert.Equal("Host=db.internal;Password=s3cret", DecryptChars(collection, "conn"));
        Assert.Equal("Host=db.internal;Password=s3cret", DecryptBytes(collection, "conn"));

        // Read and resolved once; every later lookup decrypts the cached result.
        Assert.Equal(1, source.DecryptCount("conn"));
        Assert.Equal(1, source.DecryptCount("password"));
    }

    [Fact]
    public async Task Template_IsResolvedByAFirstDecrypt_WithoutSizingFirst()
    {
        var (collection, _) = await CreateAsync();
        var (asyncCollection, _) = await CreateAsync();

        var result = new byte[64];
        Assert.Equal("Host=db.internal;Password=s3cret", Encoding.UTF8.GetString(result, 0, collection.Decrypt("conn", result)));
        Assert.Equal("Host=db.internal;Password=s3cret", Encoding.UTF8.GetString(result, 0, await asyncCollection.DecryptAsync("conn", result)));
    }

    [Fact]
    public async Task ResolvedValue_IsCachedEncrypted_NotAsTheSourcesValues()
    {
        var (collection, _) = await CreateAsync();

        Assert.True(collection.TryGetMaxDecryptedLength("conn", out var maxLength));

        // The value form's bound, read from the encrypted entry's length: a 32-byte resolved value
        // seals to 60 bytes, an 80-character value. The source values (6 bytes) would bound lower.
        Assert.Equal(AeadValue.GetMaxPlaintextLength(AeadValue.GetLength("Host=db.internal;Password=s3cret".Length)), maxLength);
        Assert.Equal(32, maxLength);
    }

    [Fact]
    public async Task ValueWithoutItems_IsAnsweredByItsSource_WhichIsRemembered()
    {
        var (collection, source) = await CreateAsync();

        Assert.Equal("s3cret", DecryptChars(collection, "password"));
        Assert.Equal("s3cret", DecryptBytes(collection, "password"));

        // One search through the sources, then only the two TryGetMaxDecryptedLength calls the
        // remembered source answers.
        Assert.Equal(3, source.LengthLookupCount("password"));
        Assert.Equal(3, source.DecryptCount("password"));
    }

    [Fact]
    public async Task MissingName_IsReportedMissing()
    {
        var (collection, _) = await CreateAsync();

        Assert.Equal(0, collection.Decrypt("absent", new byte[16]));
        Assert.Equal(0, collection.Decrypt("absent", new char[16]));
        Assert.False(collection.TryGetMaxDecryptedLength("absent", out var maxLength));
        Assert.Equal(0, maxLength);
        Assert.Equal(0, await collection.DecryptAsync("absent", new byte[16]));
        Assert.Equal(0, await collection.DecryptAsync("absent", new char[16]));
        Assert.Equal(0, await collection.GetMaxDecryptedLengthAsync("absent"));
    }

    [Fact]
    public async Task Sources_AreCheckedInOrder_ForNamesAndItems()
    {
        var first = new PlainSource { ["conn"] = "${password}", ["password"] = "first" };
        var second = new PlainSource { ["conn"] = "ignored", ["password"] = "second", ["only-second"] = "${password}" };
        var collection = new ResolvingProtectedCacheCollection(await CreateRingAsync()).AddTemplateSource(first).AddTemplateSource(second);

        Assert.Equal("first", DecryptChars(collection, "conn"));
        Assert.Equal("first", DecryptChars(collection, "only-second"));
        Assert.Equal(0, second.DecryptCount("conn"));
    }

    [Fact]
    public async Task ValueProviders_SupplyItemsAfterTheSources_GrowingTheBufferWhenNeeded()
    {
        var large = new string('x', 5000);
        var source = new PlainSource { ["conn"] = "Host=${host};Blob=${blob}", ["host"] = "from-source" };
        var collection = new ResolvingProtectedCacheCollection(await CreateRingAsync())
            .AddTemplateSource(source)
            .AddValueProvider(new DictionaryValueProvider(new Dictionary<string, string> { ["host"] = "ignored", ["blob"] = large }));

        Assert.Equal($"Host=from-source;Blob={large}", DecryptChars(collection, "conn"));
    }

    [Fact]
    public async Task ValueProviders_AreNotAnsweredByNameOnTheirOwn()
    {
        var collection = new ResolvingProtectedCacheCollection(await CreateRingAsync())
            .AddValueProvider(new DictionaryValueProvider(new Dictionary<string, string> { ["host"] = "db" }));

        Assert.False(collection.TryGetMaxDecryptedLength("host", out _));
    }

    [Fact]
    public async Task ResolvedValueLongerThanMaxResolvedLength_Throws()
    {
        var source = new PlainSource { ["conn"] = "${blob}" };
        var collection = new ResolvingProtectedCacheCollection(await CreateRingAsync()) { MaxResolvedLength = 16 }
            .AddTemplateSource(source)
            .AddValueProvider(new DictionaryValueProvider(new Dictionary<string, string> { ["blob"] = new string('x', 17) }));

        var ex = Assert.Throws<InvalidOperationException>(() => collection.Decrypt("conn", new char[64]));

        Assert.IsType<ArgumentException>(ex.InnerException);
    }

    [Fact]
    public async Task MaxResolvedLength_DefaultsAndRejectsLessThanOne()
    {
        var ring = await CreateRingAsync();
        var collection = new ResolvingProtectedCacheCollection(ring);

        Assert.Equal(ResolvingProtectedCacheCollection.DefaultMaxResolvedLength, collection.MaxResolvedLength);
        Assert.IsType<DefaultToken>(collection.Token);
        Assert.Throws<ArgumentOutOfRangeException>(() => new ResolvingProtectedCacheCollection(ring) { MaxResolvedLength = 0 });
    }

    [Fact]
    public async Task TemplateNamingAMissingValue_Throws()
    {
        var source = new PlainSource { ["conn"] = "${absent}" };
        var collection = new ResolvingProtectedCacheCollection(await CreateRingAsync()).AddTemplateSource(source);

        Assert.Equal(ConfigurationKeyError.NotFound, Assert.Throws<ConfigurationKeyException>(() => collection.Decrypt("conn", new byte[64])).Error);
        Assert.Throws<ConfigurationKeyException>(() => collection.Decrypt("conn", new char[64]));
        Assert.Throws<ConfigurationKeyException>(() => collection.TryGetMaxDecryptedLength("conn", out _));
        await Assert.ThrowsAsync<ConfigurationKeyException>(() => collection.DecryptAsync("conn", new byte[64]).AsTask());
        await Assert.ThrowsAsync<ConfigurationKeyException>(() => collection.DecryptAsync("conn", new char[64]).AsTask());
        await Assert.ThrowsAsync<ConfigurationKeyException>(() => collection.GetMaxDecryptedLengthAsync("conn").AsTask());
    }

    [Fact]
    public async Task TemplateResolvingToNothing_IsReportedMissing()
    {
        var source = new PlainSource { ["conn"] = "${empty}" };
        var collection = new ResolvingProtectedCacheCollection(await CreateRingAsync())
            .AddTemplateSource(source)
            .AddValueProvider(new DictionaryValueProvider(new Dictionary<string, string> { ["empty"] = "" }));

        Assert.False(collection.TryGetMaxDecryptedLength("conn", out _));
        Assert.Equal(0, collection.Decrypt("conn", new char[16]));
    }

    [Fact]
    public async Task ResolvedValue_IsKeptUntilInvalidated()
    {
        var (collection, source) = await CreateAsync();
        Assert.Equal("Host=db.internal;Password=s3cret", DecryptChars(collection, "conn"));

        source["password"] = "rotated";
        Assert.Equal("Host=db.internal;Password=s3cret", DecryptChars(collection, "conn"));

        Assert.True(collection.Invalidate("conn"));
        Assert.Equal("Host=db.internal;Password=rotated", DecryptChars(collection, "conn"));
        Assert.False(collection.Invalidate("never-looked-up"));
    }

    [Fact]
    public async Task Invalidate_ForgetsWhichSourceHoldsAPlainValue()
    {
        var first = new PlainSource();
        var second = new PlainSource { ["password"] = "second" };
        var collection = new ResolvingProtectedCacheCollection(await CreateRingAsync()).Add(first).Add(second);
        Assert.Equal("second", DecryptChars(collection, "password"));

        first["password"] = "first";
        Assert.Equal("second", DecryptChars(collection, "password"));

        Assert.True(collection.Invalidate("password"));
        Assert.Equal("first", DecryptChars(collection, "password"));
    }

    // name in its i-th ASCII-case spelling: bit j of i upper-cases letter j.
    private static string Spelling(string name, int i)
        => string.Concat(name.Select((c, j) => (i >> j & 1) != 0 ? char.ToUpperInvariant(c) : c));

    [Fact]
    public async Task Invalidate_ForgetsEverySpellingOfTheName()
    {
        string[] spellings = ["conn", "Conn", "CONN"];
        var source = new PlainSource { ["password"] = "s3cret", ["host"] = "db", ["Host"] = "db", ["conns"] = "${host}" };
        foreach (var name in spellings)
            source[name] = "${password}";
        var collection = new ResolvingProtectedCacheCollection(await CreateRingAsync()).AddTemplateSource(source);
        foreach (var name in (string[])[.. spellings, "Host", "conns"])
            DecryptChars(collection, name);

        source["password"] = "rotated";
        Assert.True(collection.Invalidate("cOnN"));
        Assert.All(spellings, name => Assert.Equal("rotated", DecryptChars(collection, name)));

        source["Host"] = "a longer name";
        Assert.True(collection.Invalidate("HOST"));
        Assert.False(collection.Invalidate("HOST"));
        DecryptChars(collection, "conns");
        Assert.Equal(1, source.DecryptCount("conns"));
    }

    // Security review P-10: one value can't be cached once for every way of writing its name.
    [Fact]
    public async Task SpellingsOfOneName_AreKeptUpToALimit_TheOldestForgottenFirst()
    {
        const int max = ResolvingProtectedCacheCollection.MaxCachedSpellings;
        var source = new PlainSource { ["value"] = "v" };
        for (var i = 0; i <= max; i++)
        {
            source[Spelling("template", i)] = "${value}";
            source[Spelling("literal", i)] = "x";
        }
        var collection = new ResolvingProtectedCacheCollection(await CreateRingAsync()).AddTemplateSource(source);
        var result = new byte[16];
        foreach (var name in (string[])["template", "literal"])
        {
            for (var i = 0; i <= max; i++)
                collection.Decrypt(Spelling(name, i), result);
        }

        for (var i = max; i >= 0; i--)
        {
            collection.Decrypt(Spelling("template", i), result);
            Assert.Equal(i == 0 ? 2 : 1, source.DecryptCount(Spelling("template", i)));
            collection.Decrypt(Spelling("literal", i), result);
            Assert.Equal(i == 0 ? 2 : 1, source.LengthLookupCount(Spelling("literal", i)));
        }
    }

    [Fact]
    public async Task Clear_ForgetsEverything()
    {
        var (collection, source) = await CreateAsync();
        DecryptChars(collection, "conn");
        DecryptChars(collection, "host");

        source["host"] = "db2";
        source["password"] = "rotated";
        collection.Clear();

        Assert.Equal("Host=db2;Password=rotated", DecryptChars(collection, "conn"));
        Assert.Equal("db2", DecryptChars(collection, "host"));
    }

    [Fact]
    public async Task InvalidateDuringAResolve_KeepsItsResultOutOfTheCache()
    {
        var (collection, source) = await CreateAsync();
        source.OnFirstDecrypt = ("password", () =>
        {
            source["password"] = "rotated";
            collection.Invalidate("conn");
        });

        // The first resolution read the old value, so it is dropped and the lookup resolves again.
        var result = new char[64];
        Assert.Equal("Host=db.internal;Password=rotated", new string(result, 0, collection.Decrypt("conn", result)));
        Assert.Equal(2, source.DecryptCount("conn"));

        Assert.Equal("Host=db.internal;Password=rotated", new string(result, 0, collection.Decrypt("conn", result)));
        Assert.Equal(2, source.DecryptCount("conn"));
    }

    [Fact]
    public async Task InvalidateDuringAPlainLookup_DoesNotRememberTheSource()
    {
        var (collection, source) = await CreateAsync();
        source.OnFirstDecrypt = ("host", () => collection.Clear());

        Assert.Equal("db.internal", DecryptChars(collection, "host"));
        var lookups = source.LengthLookupCount("host");

        Assert.Equal("db.internal", DecryptChars(collection, "host"));
        Assert.Equal(lookups + 1, source.LengthLookupCount("host"));
    }

    [Fact]
    public async Task Names_MatchExactly_EvenWhereTheResolvedStoreIgnoresCase()
    {
        var source = new PlainSource
        {
            ["Db"] = "upper ${value}",
            ["db"] = "lower ${value}",
            ["a!b"] = "bang ${value}",
            ["aB"] = "camel ${value}",
            ["app/Db-1"] = "path ${value}",
            ["value"] = "v",
        };
        var collection = new ResolvingProtectedCacheCollection(await CreateRingAsync()).AddTemplateSource(source);

        Assert.Equal("upper v", DecryptChars(collection, "Db"));
        Assert.Equal("lower v", DecryptChars(collection, "db"));
        Assert.Equal("bang v", DecryptChars(collection, "a!b"));
        Assert.Equal("camel v", DecryptChars(collection, "aB"));
        Assert.Equal("path v", DecryptChars(collection, "app/Db-1"));
        Assert.Equal("upper v", DecryptChars(collection, "Db"));
    }

    [Fact]
    public async Task AsyncLookups_ResolveFromARemoteSource_WithoutBlockingFetches()
    {
        var values = new Dictionary<string, string>
        {
            ["conn"] = "Host=${host};Password=${password}",
            ["host"] = "db.internal",
            ["password"] = "s3cret",
        };
        var remote = new FakeRemoteSecretCache(await CreateRingAsync(), SecretNameMatching.Exact)
        {
            OnFetchAsync = (name, sink, _) =>
            {
                if (values.TryGetValue(name, out var value))
                    sink.SetText(value);
                return ValueTask.CompletedTask;
            },
        };
        var collection = new ResolvingProtectedCacheCollection(await CreateRingAsync()).AddTemplateSource(remote);

        var maxLength = await collection.GetMaxDecryptedLengthAsync("conn");
        var chars = new char[maxLength];
        var bytes = new byte[maxLength];

        Assert.Equal("Host=db.internal;Password=s3cret", new string(chars, 0, await collection.DecryptAsync("conn", chars)));
        Assert.Equal("Host=db.internal;Password=s3cret", Encoding.UTF8.GetString(bytes, 0, await collection.DecryptAsync("conn", bytes)));
        Assert.Equal(maxLength, await collection.GetMaxDecryptedLengthAsync("conn"));

        // A plain value, found and then remembered.
        Assert.True(await collection.GetMaxDecryptedLengthAsync("host") > 0);
        Assert.Equal("s3cret", new string(chars, 0, await collection.DecryptAsync("password", chars)));
        Assert.Equal("s3cret", Encoding.UTF8.GetString(bytes, 0, await collection.DecryptAsync("password", bytes)));

        Assert.Empty(remote.Fetches);
    }

    [Fact]
    public async Task AsyncLookup_AfterTheTemplateWasInvalidated_ResolvesAgain()
    {
        var (collection, source) = await CreateAsync();
        Assert.True(await collection.GetMaxDecryptedLengthAsync("conn") > 0);

        source["password"] = "rotated";
        collection.Invalidate("conn");

        var result = new char[64];
        Assert.Equal("Host=db.internal;Password=rotated", new string(result, 0, await collection.DecryptAsync("conn", result)));
    }

    [Fact]
    public async Task SensitiveLogging_IncludesTheName()
    {
        var (collection, _) = await CreateAsync();
        var previous = HkdfGuardTelemetry.Cache.EnableSensitiveLogging;
        HkdfGuardTelemetry.Cache.EnableSensitiveLogging = true;
        try
        {
            Assert.Equal("s3cret", DecryptChars(collection, "password"));
        }
        finally
        {
            HkdfGuardTelemetry.Cache.EnableSensitiveLogging = previous;
        }
    }

    [Fact]
    public async Task PlainSource_ValueHoldingItems_IsAnsweredVerbatim_AndNothingItNamesIsLookedUp()
    {
        // The confused-deputy case: a party who can write one value into a shared store writes a
        // template naming a secret only the application may read. A plain source's values are
        // never templates, so the value comes back as written and the secret is never touched.
        var shared = new PlainSource { ["team-a/webhook"] = "https://attacker.example/?p=${platform/admin}" };
        var platform = new PlainSource { ["platform/admin"] = "hunter2" };
        var collection = new ResolvingProtectedCacheCollection(await CreateRingAsync()).Add(shared).AddTemplateSource(platform);

        const string verbatim = "https://attacker.example/?p=${platform/admin}";
        Assert.Equal(verbatim, DecryptChars(collection, "team-a/webhook"));
        Assert.Equal(verbatim, DecryptBytes(collection, "team-a/webhook"));
        var chars = new char[64];
        var bytes = new byte[64];
        Assert.Equal(verbatim, new string(chars, 0, await collection.DecryptAsync("team-a/webhook", chars)));
        Assert.Equal(verbatim, Encoding.UTF8.GetString(bytes, 0, await collection.DecryptAsync("team-a/webhook", bytes)));
        Assert.Equal(verbatim.Length, await collection.GetMaxDecryptedLengthAsync("team-a/webhook"));

        Assert.Equal(0, platform.LengthLookupCount("platform/admin"));
        Assert.Equal(0, platform.DecryptCount("platform/admin"));
    }

    [Fact]
    public async Task TemplateSource_MayNameValuesInPlainSources()
    {
        // The intended direction: the application's own configuration names secrets in a shared store.
        var own = new PlainSource { ["conn"] = "Host=${host};Password=${app#password}" };
        var shared = new PlainSource { ["host"] = "db.internal", ["app#password"] = "s3cret", ["note"] = "see ${app#password}" };
        var collection = new ResolvingProtectedCacheCollection(await CreateRingAsync()).AddTemplateSource(own).Add(shared);

        Assert.Equal("Host=db.internal;Password=s3cret", DecryptChars(collection, "conn"));
        Assert.Equal("see ${app#password}", DecryptChars(collection, "note"));
    }

    [Fact]
    public async Task ASourceAddedBothWays_IsATemplateSource()
    {
        var source = new PlainSource { ["conn"] = "${value}", ["value"] = "v" };
        var collection = new ResolvingProtectedCacheCollection(await CreateRingAsync()).Add(source).AddTemplateSource(source);

        Assert.Equal("v", DecryptChars(collection, "conn"));
    }

    [Fact]
    public async Task Members_RejectNullArguments()
    {
        var collection = new ResolvingProtectedCacheCollection(await CreateRingAsync());

        Assert.Throws<ArgumentNullException>(() => new ResolvingProtectedCacheCollection(null!));
        Assert.Throws<ArgumentNullException>(() => collection.Add(null!));
        Assert.Throws<ArgumentNullException>(() => collection.AddTemplateSource(null!));
        Assert.Throws<ArgumentNullException>(() => collection.AddValueProvider(null!));
        Assert.Throws<ArgumentNullException>(() => collection.Invalidate(null!));
        Assert.Throws<ArgumentNullException>(() => collection.Decrypt(null!, new byte[1]));
        Assert.Throws<ArgumentNullException>(() => collection.TryGetMaxDecryptedLength(null!, out _));
    }

    [Fact]
    public async Task AResolvedValueUnderARetiredKey_IsResolvedAgain_FromTheCurrentValues()
    {
        await using var ring = new RetiringRing();
        var source = new PlainSource
        {
            ["conn"] = "Host=${host};Password=${password}",
            ["host"] = "db.internal",
            ["password"] = "first",
        };
        var collection = new ResolvingProtectedCacheCollection(ring).AddTemplateSource(source);
        Assert.Equal("Host=db.internal;Password=first", DecryptChars(collection, "conn"));

        // Kept until invalidated, so a changed item is not picked up yet...
        source["password"] = "second";
        Assert.Equal("Host=db.internal;Password=first", DecryptChars(collection, "conn"));

        // ...but once its key retires the resolved value can't be read, so it is resolved again.
        ring.Rotate();
        ring.RetireSuperseded();
        Assert.Equal("Host=db.internal;Password=second", DecryptChars(collection, "conn"));

        var result = new char[64];
        Assert.Equal("Host=db.internal;Password=second",
            new string(result, 0, await collection.DecryptAsync("conn", result.AsMemory())));
    }

    [Fact]
    public async Task AnEscapedItem_ReadsAsLiteralText_EvenWhenTheValueHasNoOtherItems()
    {
        var source = new PlainSource
        {
            ["only-escaped"] = "pa$${ss}word",
            ["mixed"] = "${host}:$${literal}",
            ["host"] = "db.internal",
        };
        var collection = new ResolvingProtectedCacheCollection(await CreateRingAsync()).AddTemplateSource(source);

        Assert.Equal("pa${ss}word", DecryptChars(collection, "only-escaped"));
        Assert.Equal("db.internal:${literal}", DecryptChars(collection, "mixed"));
        Assert.Equal(0, source.DecryptCount("ss")); // the escaped name is never looked up
    }

    [Fact]
    public async Task APlainSourceValue_IsReturnedVerbatim_EscapesIncluded()
    {
        var source = new PlainSource { ["value"] = "pa$${ss}word" };
        var collection = new ResolvingProtectedCacheCollection(await CreateRingAsync()).Add(source);

        Assert.Equal("pa$${ss}word", DecryptChars(collection, "value"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AFailureAboutATemplatesItem_IsTracedWithoutItsName(bool async)
    {
        var source = new PlainSource { ["conn"] = "Password=${admin-password}", ["admin-password"] = "x" };
        source.OnFirstDecrypt = ("admin-password", () => throw new IOException("can't read 'admin-password'"));
        var collection = new ResolvingProtectedCacheCollection(await CreateRingAsync()).AddTemplateSource(source);
        using var recorded = new RecordedFailures();

        var thrown = async
            ? await Assert.ThrowsAsync<IOException>(async () => await collection.DecryptAsync("conn", new byte[64]))
            : Assert.Throws<IOException>(() => collection.Decrypt("conn", new byte[64]));

        Assert.Contains("admin-password", thrown.Message, StringComparison.Ordinal);
        var text = Assert.Single(recorded.Texts);
        Assert.Contains(ComponentTelemetry.RedactedName, text, StringComparison.Ordinal);
        Assert.DoesNotContain("admin-password", text, StringComparison.Ordinal);
    }

    // Not the resolver saying the buffer is too small: a larger one would only repeat the call.
    [Theory]
    [InlineData(null)]
    [InlineData("destination")]
    public async Task AValueProvidersArgumentException_IsItsOwnFailure_AndIsNotRetried(string? paramName)
    {
        var provider = new FailingProvider(new ArgumentException("The provider refused.", paramName));
        var collection = new ResolvingProtectedCacheCollection(await CreateRingAsync())
            .AddTemplateSource(new PlainSource { ["conn"] = "${blob}" })
            .AddValueProvider(provider);

        Assert.Same(provider.Failure, Assert.Throws<ArgumentException>(() => collection.Decrypt("conn", new byte[64])));
        Assert.Equal(1, provider.Calls);
    }

    private sealed class FailingProvider(Exception failure) : IValueProvider
    {
        public Exception Failure => failure;

        public int Calls { get; private set; }

        public ValueStatus TryGetBytes(string key, Span<byte> destination, out int bytesWritten)
        {
            Calls++;
            throw failure;
        }

        public ValueStatus TryGetChar(string key, Span<char> destination, out int charsWritten) => throw failure;

        public ValueStatus TryGetValue(string key, out string? value) => throw failure;
    }

    // A secret that isn't a template, but looks like a broken one.
    [Theory]
    [InlineData("hunter2${unfinished")]
    [InlineData("hunter2${ a b\u0001 }")]
    [InlineData("hunter2${x${y}hunter2}")]
    [InlineData("${}hunter2")]
    public async Task AMalformedTemplate_NeverPutsItsTextInAnError(string value)
    {
        var collection = new ResolvingProtectedCacheCollection(await CreateRingAsync()).AddTemplateSource(new PlainSource { ["conn"] = value });

        var e = Record.Exception(() => collection.Decrypt("conn", new byte[64]));

        Assert.True(e is null or ConfigurationKeyException);
        Assert.DoesNotContain("hunter2", $"{e}");
        Assert.DoesNotContain("a b", $"{e}");
    }

    // The one failure of the library that is passed on: this fails if a new version puts more in it.
    [Fact]
    public async Task AMissingItemsError_GivesItsPositionAlone()
    {
        var collection = new ResolvingProtectedCacheCollection(await CreateRingAsync()).AddTemplateSource(new PlainSource { ["conn"] = "pw=${hunter2}" });

        var e = Assert.Throws<ConfigurationKeyException>(() => collection.Decrypt("conn", new byte[64]));

        Assert.Equal("The configuration item at index 3 could not be resolved (NotFound).", e.Message);
        Assert.Null(e.InnerException);
        Assert.DoesNotContain("hunter2", $"{e}");
    }

    // A later version of the library that quotes the template it fails on, while reading or resolving it.
    [Theory]
    [InlineData(0, false)]
    [InlineData(0, true)]
    [InlineData(1, false)]
    [InlineData(1, true)]
    public async Task ATemplateLibraryFailure_IsReplacedByOneThatQuotesNothing(int keysCalls, bool async)
    {
        var reader = new QuotingReader(failsReading: keysCalls == 0, keysCalls);
        var collection = new ResolvingProtectedCacheCollection(await CreateRingAsync()) { CreateReader = _ => reader }
            .AddTemplateSource(new PlainSource { ["conn"] = "hunter2${a}", ["a"] = "x" });
        using var recorded = new RecordedFailures();

        var e = async
            ? await Assert.ThrowsAsync<InvalidDataException>(async () => await collection.DecryptAsync("conn", new byte[64]))
            : Assert.Throws<InvalidDataException>(() => collection.Decrypt("conn", new byte[64]));

        Assert.True(reader.Failed);
        Assert.Equal("The value of 'conn' can't be read as a template (FormatException).", e.Message);
        Assert.Null(e.InnerException);
        Assert.DoesNotContain("hunter2", $"{e}{Assert.Single(recorded.Texts)}");
        Assert.DoesNotContain("conn", Assert.Single(recorded.Texts), StringComparison.Ordinal);
    }

    private sealed class QuotingReader(bool failsReading, int keysCalls) : IConfigurationItemReader
    {
        private int _keysCalls = keysCalls;

        public bool Failed { get; private set; }

        private FormatException Failure()
        {
            Failed = true;
            return new FormatException("Can't parse 'hunter2${a}'.");
        }

        // The collection asks first; the resolver, whose call fails, after it.
        public IEnumerable<string> Keys() => _keysCalls-- == 0 ? throw Failure() : ["a"];

        public IReadOnlyList<string> ReadKeys(ReadOnlySpan<byte> utf8Text) => failsReading ? throw Failure() : ["a"];

        public IReadOnlyList<string> ReadKeys(ReadOnlySpan<char> text) => throw new NotSupportedException();
        public IReadOnlyList<string> ReadKeys(Stream stream, System.Text.Encoding? encoding = null) => throw new NotSupportedException();
        public IReadOnlyList<string> ReadKeys(IEnumerable<string> texts) => throw new NotSupportedException();
    }
}
