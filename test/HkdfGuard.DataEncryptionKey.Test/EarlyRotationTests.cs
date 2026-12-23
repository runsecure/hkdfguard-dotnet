using System.Diagnostics;
using HkdfGuard.Abstractions;
using HkdfGuard.DataEncryptionKey.Test.TestHelpers;
using HkdfGuard.Diagnostics;
using Microsoft.Extensions.Logging;

namespace HkdfGuard.DataEncryptionKey.Test;

/// <summary>
/// Early rotation (spec §8.3): an Encrypt on the current ephemeral version refused with
/// EncryptionLimitReachedException starts one rotation on the thread pool. The failing call still
/// throws; reports are merged and rate limited; key files never rotate early.
/// </summary>
public class EarlyRotationTests
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(10);

    private static KeyRingBuilder Builder(ICryptoProviderFactory factory) => new KeyRingBuilder()
        .WithServiceName("my.service")
        .WithCryptoProviderFactory(factory);

    private static string Encrypt(KeyRing ring, string text) => ring.CreateProtector("early").Encrypt(text);

    private static string Decrypt(KeyRing ring, string formatted)
    {
        var protector = ring.CreateProtector("early");
        var result = new char[protector.GetMaxDecryptedLength(formatted)];
        return new string(result, 0, protector.Decrypt(formatted, result));
    }

    // Waits for an early rotation running on the thread pool.
    private static async Task WaitForCurrentVersionAsync(KeyRing ring, int version)
    {
        var deadline = Stopwatch.StartNew();
        while (ring.CurrentVersion != version)
        {
            Assert.True(deadline.Elapsed < Patience, $"CurrentVersion stayed {ring.CurrentVersion}, expected {version}.");
            await Task.Delay(20);
        }
    }

    [Fact]
    public async Task AnEphemeralKeyAtItsLimit_RotatesEarly_EvenWithoutScheduledRotation_AndTheFailingCallStillThrows()
    {
        var logger = new RecordingLogger<KeyRing>();
        var factory = new RecordingCryptoProviderFactory { EncryptionLimit = 2 };
        await using var ring = await Builder(factory)
            .WithEphemeralKey(1)
            .WithoutEphemeralKeyRotation()
            .WithLogger(logger)
            .BuildAsync();
        var first = Encrypt(ring, "one");
        Encrypt(ring, "two");

        Assert.Throws<EncryptionLimitReachedException>(() => Encrypt(ring, "three"));
        await WaitForCurrentVersionAsync(ring, 2);

        Assert.Equal("enc::v2::", Encrypt(ring, "after")[..9]);
        Assert.Equal("one", Decrypt(ring, first));
        Assert.Null(ring.EphemeralKeyRotationInterval); // the schedule stays off
        var entries = logger.Entries;
        var started = Assert.Single(entries, e => e.EventId == 14);
        Assert.Equal(LogLevel.Information, started.Level);
        Assert.StartsWith("Early ephemeral key rotation started: version 1 can no longer encrypt", started.Message);
        Assert.True(entries.ToList().FindIndex(e => e.EventId == 14) < entries.ToList().FindIndex(e => e.EventId == 6));
    }

    [Fact]
    public async Task ManyRefusedEncrypts_AtOnce_StartOneRotation()
    {
        var factory = new RecordingCryptoProviderFactory { EncryptionLimit = 1 };
        await using var ring = await Builder(factory).WithEphemeralKey(1).WithoutEphemeralKeyRotation().BuildAsync();
        Encrypt(ring, "uses the one encryption");

        // The rotation may land mid-burst, letting one call through on version 2 (its own limit is
        // one too); every other call is refused, and version 2 running out falls inside the gap.
        var failures = new System.Collections.Concurrent.ConcurrentBag<Exception?>();
        Parallel.For(0, 64, _ => failures.Add(Record.Exception(() => Encrypt(ring, "refused"))));
        await WaitForCurrentVersionAsync(ring, 2);
        await Task.Delay(200);

        Assert.All(failures.Where(f => f is not null), f => Assert.IsType<EncryptionLimitReachedException>(f));
        Assert.InRange(failures.Count(f => f is null), 0, 1);
        Assert.Equal(2, ring.CurrentVersion);
        Assert.Equal(2, factory.CreateEphemeralCalls.Count); // startup, and one rotation
    }

    [Fact]
    public async Task EarlyRotations_StartAtMostOncePerMinimumGap()
    {
        var factory = new RecordingCryptoProviderFactory { EncryptionLimit = 1 };
        await using var ring = await Builder(factory).WithEphemeralKey(1).WithoutEphemeralKeyRotation().BuildAsync();
        Encrypt(ring, "x");
        Assert.Throws<EncryptionLimitReachedException>(() => Encrypt(ring, "x"));
        await WaitForCurrentVersionAsync(ring, 2);

        // Version 2 runs out at once: within the gap, nothing starts.
        Encrypt(ring, "x");
        Assert.Throws<EncryptionLimitReachedException>(() => Encrypt(ring, "x"));
        await Task.Delay(300);
        Assert.Equal(2, ring.CurrentVersion);

        // Past the gap, the next refusal starts one.
        ring.EarlyRotationMinimumGap = TimeSpan.Zero;
        Assert.Throws<EncryptionLimitReachedException>(() => Encrypt(ring, "x"));
        await WaitForCurrentVersionAsync(ring, 3);
    }

    [Fact]
    public async Task AKeyFileAtItsLimit_NeverRotates()
    {
        var factory = new RecordingCryptoProviderFactory { EncryptionLimit = 1 };
        await using var ring = await Builder(factory)
            .WithKeyFile(1, Path.Combine(Path.GetTempPath(), $"hkdfguard-absent-{Guid.NewGuid():N}.key"))
            .BuildAsync();
        Encrypt(ring, "x");

        Assert.Throws<EncryptionLimitReachedException>(() => Encrypt(ring, "x"));
        await Task.Delay(300);

        Assert.Equal(1, ring.CurrentVersion);
        Assert.Empty(factory.CreateEphemeralCalls);
    }

    [Fact]
    public async Task AKeyFileBelowACurrentEphemeralKey_StillNeverRotates_ButTheEphemeralKeyDoes()
    {
        var factory = new RecordingCryptoProviderFactory { EncryptionLimit = 1 };
        await using var ring = await Builder(factory)
            .WithKeyFile(1, Path.Combine(Path.GetTempPath(), $"hkdfguard-absent-{Guid.NewGuid():N}.key"))
            .WithEphemeralKey(2)
            .WithoutEphemeralKeyRotation()
            .BuildAsync();

        // The key file's own refusal is not a report about the current version.
        var keyFile = ring.Get(1);
        keyFile.Encrypt("x"u8.ToArray());
        Assert.Throws<EncryptionLimitReachedException>(() => keyFile.Encrypt("x"u8.ToArray()));
        await Task.Delay(300);
        Assert.Equal(2, ring.CurrentVersion);

        Encrypt(ring, "x");
        Assert.Throws<EncryptionLimitReachedException>(() => Encrypt(ring, "x"));
        await WaitForCurrentVersionAsync(ring, 3);
    }

    [Fact]
    public async Task AReportAboutAVersionNoLongerCurrent_IsIgnored()
    {
        var factory = new RecordingCryptoProviderFactory();
        await using var ring = await Builder(factory).WithEphemeralKey(1).WithEphemeralKey(2).WithoutEphemeralKeyRotation().BuildAsync();

        ring.ReportEncryptionLimitReached(1, new EncryptionLimitReachedException("budget"));
        await Task.Delay(300);

        Assert.Equal(2, ring.CurrentVersion);
        Assert.Equal(2, factory.CreateEphemeralCalls.Count);
    }

    [Fact]
    public async Task AFailedEarlyRotation_KeepsTheCurrentKey_LogsIt_AndTheNextReportTriesAgain()
    {
        var logger = new RecordingLogger<KeyRing>();
        var factory = new FailingOnceFactory();
        await using var ring = await Builder(factory).WithEphemeralKey(1).WithoutEphemeralKeyRotation().WithLogger(logger).BuildAsync();
        ring.EarlyRotationMinimumGap = TimeSpan.Zero;
        factory.FailNext = true;

        ring.ReportEncryptionLimitReached(1, new EncryptionLimitReachedException("budget"));
        var deadline = Stopwatch.StartNew();
        while (!logger.Entries.Any(e => e.EventId == 7))
        {
            Assert.True(deadline.Elapsed < Patience, "the failure was never logged");
            await Task.Delay(20);
        }
        Assert.Equal(1, ring.CurrentVersion);

        ring.ReportEncryptionLimitReached(1, new EncryptionLimitReachedException("budget"));
        await WaitForCurrentVersionAsync(ring, 2);
    }

    [Fact]
    public async Task ARotatedKey_KeepsTheAlgorithmOfTheVersionItReplaces()
    {
        var factory = new RecordingCryptoProviderFactory { EncryptionLimit = 1 };
        await using var ring = await Builder(factory)
            .WithEphemeralKey(1, AeadAlgorithm.ChaCha20Poly1305)
            .WithoutEphemeralKeyRotation()
            .BuildAsync();
        Encrypt(ring, "x");

        Assert.Throws<EncryptionLimitReachedException>(() => Encrypt(ring, "x"));
        await WaitForCurrentVersionAsync(ring, 2);

        Assert.Equal([AeadAlgorithm.ChaCha20Poly1305, AeadAlgorithm.ChaCha20Poly1305], factory.CreateEphemeralCalls);
        Assert.Equal(AeadAlgorithm.ChaCha20Poly1305, ring.Get(2).Algorithm);
    }

    [Fact]
    public async Task NativeEphemeralKeys_RotateEarlyThroughTheNativePath()
    {
        var factory = new RecordingCryptoProviderFactory { EncryptionLimit = 1 };
        await using var ring = await Builder(factory)
            .WithEphemeralKeyStorage(EphemeralKeyStorage.Native)
            .WithEphemeralKey(1)
            .WithoutEphemeralKeyRotation()
            .BuildAsync();
        Encrypt(ring, "x");

        Assert.Throws<EncryptionLimitReachedException>(() => Encrypt(ring, "x"));
        await WaitForCurrentVersionAsync(ring, 2);

        Assert.Equal([("my.service", AeadAlgorithm.Aes256Gcm), ("my.service", AeadAlgorithm.Aes256Gcm)], factory.CreateNativeEphemeralCalls);
        Assert.Empty(factory.CreateEphemeralCalls);
    }

    [Fact]
    public async Task AnEarlyRotation_TagsItsActivityWithTheLimitTrigger()
    {
        var triggers = new List<object?>();
        using var listener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == "HkdfGuard.DataEncryptionKey",
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = activity =>
            {
                if (activity.OperationName == ActivityNames.DataProtection.KeyRingRotateEphemeral)
                    lock (triggers)
                        triggers.Add(activity.GetTagItem(AttributeNames.Trigger));
            },
        };
        ActivitySource.AddActivityListener(listener);
        var factory = new RecordingCryptoProviderFactory { EncryptionLimit = 1 };
        await using var ring = await Builder(factory).WithEphemeralKey(1).WithoutEphemeralKeyRotation().BuildAsync();
        Encrypt(ring, "x");

        Assert.Throws<EncryptionLimitReachedException>(() => Encrypt(ring, "x"));
        await WaitForCurrentVersionAsync(ring, 2);
        await Task.Delay(100); // the activity stops just after the key is added

        lock (triggers)
            Assert.Contains("limit", triggers);
    }

    [Fact]
    public async Task AfterDispose_AReportStartsNothing_AndDoesNotThrow()
    {
        var factory = new RecordingCryptoProviderFactory();
        var ring = await Builder(factory).WithEphemeralKey(1).WithoutEphemeralKeyRotation().BuildAsync();
        await ring.DisposeAsync();

        ring.ReportEncryptionLimitReached(1, new EncryptionLimitReachedException("budget"));
        await Task.Delay(200);

        Assert.Single(factory.CreateEphemeralCalls);
    }

    [Fact]
    public async Task Dispose_WhileAnEarlyRotationRuns_WaitsForIt_AndDoesNotThrow()
    {
        var factory = new RecordingCryptoProviderFactory { EncryptionLimit = 1 };
        var ring = await Builder(factory).WithEphemeralKey(1).WithoutEphemeralKeyRotation().BuildAsync();
        Encrypt(ring, "x");
        Assert.Throws<EncryptionLimitReachedException>(() => Encrypt(ring, "x"));

        var exception = await Record.ExceptionAsync(async () => await ring.DisposeAsync());

        Assert.Null(exception);
        lock (factory.CreatedProviders)
            Assert.All(factory.CreatedProviders, provider =>
                Assert.Throws<ObjectDisposedException>(() => provider.Encrypt(new byte[1], default, new byte[64])));
    }

    // Managed keys, but the next ephemeral key fails when armed.
    private sealed class FailingOnceFactory : ICryptoProviderFactory
    {
        private readonly CryptoProvider.Managed.ManagedCryptoProviderFactory _inner = new();

        public volatile bool FailNext;

        public ValueTask<ICryptoProvider> OpenKeyFileAsync(string serviceName, string keyFilePath, AeadAlgorithm algorithm,
            CancellationToken cancellationToken = default)
            => _inner.OpenKeyFileAsync(serviceName, keyFilePath, algorithm, cancellationToken);

        public ValueTask<ICryptoProvider> CreateNativeEphemeralAsync(string serviceName, AeadAlgorithm algorithm,
            CancellationToken cancellationToken = default)
            => _inner.CreateNativeEphemeralAsync(serviceName, algorithm, cancellationToken);

        public ICryptoProvider CreateEphemeral(AeadAlgorithm algorithm)
        {
            if (FailNext)
            {
                FailNext = false;
                throw new System.Security.Cryptography.CryptographicException("KEK unavailable");
            }

            return _inner.CreateEphemeral(algorithm);
        }
    }
}
