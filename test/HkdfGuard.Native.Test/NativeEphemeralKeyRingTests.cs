using System.Diagnostics;
using HkdfGuard.Abstractions;
using HkdfGuard.DataEncryptionKey;
using HkdfGuard.Native.Interop;
using HkdfGuard.Native.Test.TestHelpers;

namespace HkdfGuard.Native.Test;

/// <summary>
/// Native ephemeral keys in a KeyRing (spec §8.5): the ring reaches CreateNativeEphemeralAsync for
/// registered and rotated versions, never falls back to a managed key, and rotates early when the
/// library says a key must rotate.
/// </summary>
public class NativeEphemeralKeyRingTests
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(10);

    private static KeyRingBuilder Builder(RecordingFactory factory) => new KeyRingBuilder()
        .WithServiceName(NativeTestKeys.Service)
        .WithCryptoProviderFactory(factory)
        .WithEphemeralKeyStorage(EphemeralKeyStorage.Native);

    private static string Encrypt(KeyRing ring, string text) => ring.CreateProtector("native").Encrypt(text);

    private static string Decrypt(KeyRing ring, string formatted)
    {
        var protector = ring.CreateProtector("native");
        var result = new char[protector.GetMaxDecryptedLength(formatted)];
        return new string(result, 0, protector.Decrypt(formatted, result));
    }

    private static async Task WaitForCurrentVersionAsync(KeyRing ring, int version)
    {
        var deadline = Stopwatch.StartNew();
        while (ring.CurrentVersion != version)
        {
            Assert.True(deadline.Elapsed < Patience, $"CurrentVersion stayed {ring.CurrentVersion}, expected {version}.");
            await Task.Delay(20);
        }
    }

    [Theory]
    [MemberData(nameof(NativeTestKeys.Algorithms), MemberType = typeof(NativeTestKeys))]
    public async Task RegisteredVersions_AreNativeEphemeralKeys(AeadAlgorithm algorithm)
    {
        var native = new FakeNativeAead();
        var factory = new RecordingFactory(new NativeCryptoProviderFactory(native));
        await using var ring = await Builder(factory).WithAlgorithm(algorithm).WithEphemeralKey(1).WithEphemeralKey(2).BuildAsync();

        var formatted = Encrypt(ring, "hello");

        Assert.Equal("hello", Decrypt(ring, formatted));
        Assert.Equal(2, factory.NativeEphemeralCalls);
        Assert.Equal(0, factory.ManagedEphemeralCalls);
        Assert.Equal(2, native.CallCount(NativeCallKind.GenerateAndWrapDek));
        Assert.All(factory.Providers, p => Assert.Equal(algorithm, Assert.IsType<NativeCryptoProvider>(p).Algorithm));
    }

    [Fact]
    public async Task NativeStorage_WithoutAServiceName_IsRefused()
    {
        var factory = new RecordingFactory(new NativeCryptoProviderFactory(new FakeNativeAead()));

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => new KeyRingBuilder()
            .WithCryptoProviderFactory(factory)
            .WithEphemeralKeyStorage(EphemeralKeyStorage.Native)
            .WithEphemeralKey(1)
            .BuildAsync());

        Assert.Contains("service name is required with native ephemeral keys", ex.Message);
        Assert.Equal(0, factory.NativeEphemeralCalls);
    }

    [Fact]
    public async Task ALibraryWithoutWrappedKeys_FailsTheBuild_WithNoManagedFallback()
    {
        var native = new FakeNativeAead { Capabilities = NativeCapabilities.Aead };
        var factory = new RecordingFactory(new NativeCryptoProviderFactory(native));

        await Assert.ThrowsAsync<PlatformNotSupportedException>(() => Builder(factory).WithEphemeralKey(1).BuildAsync());

        Assert.Equal(0, factory.ManagedEphemeralCalls);
        Assert.Empty(native.Calls);
    }

    [Fact]
    public async Task EveryCall_HandsTheLibraryTheSamePayload()
    {
        var native = new FakeNativeAead();
        var factory = new RecordingFactory(new NativeCryptoProviderFactory(native));
        await using var ring = await Builder(factory).WithEphemeralKey(1).BuildAsync();

        for (var i = 0; i < 4; i++)
            Decrypt(ring, Encrypt(ring, $"value {i}"));

        var payload = native.GeneratedPayloads.Single();
        var uses = native.Calls.Where(c => c.Kind is NativeCallKind.Encrypt or NativeCallKind.Decrypt).ToList();
        Assert.Equal(9, uses.Count); // the probe, then four of each
        Assert.All(uses, c => Assert.Equal(payload, c.Payload));
        Assert.Single(uses.Select(c => c.PayloadAddress).Distinct());
    }

    [Fact]
    public async Task DisposingTheRing_ReleasesEachKeyOnce_AndZeroesItsPayload()
    {
        var native = new FakeNativeAead();
        var factory = new RecordingFactory(new NativeCryptoProviderFactory(native));
        var ring = await Builder(factory).WithEphemeralKey(1).WithEphemeralKey(2).BuildAsync();
        Encrypt(ring, "x");

        await ring.DisposeAsync();
        ring.Dispose();

        Assert.Equal(2, native.CallCount(NativeCallKind.ReleaseWrappedKey));
        Assert.All(factory.Providers, p => Assert.True(((NativeCryptoProvider)p).PayloadIsZeroed));
    }

    [Fact]
    public async Task KeyRotationRequired_RotatesEarly_ToANewNativeKey()
    {
        var native = new FakeNativeAead();
        var factory = new RecordingFactory(new NativeCryptoProviderFactory(native));
        await using var ring = await Builder(factory).WithEphemeralKey(1).WithoutEphemeralKeyRotation().BuildAsync();
        var first = Encrypt(ring, "before");
        var firstPayload = native.GeneratedPayloads.Single();
        native.Intercept = c => c.Kind == NativeCallKind.Encrypt && !c.IsProbe && c.Payload!.AsSpan().SequenceEqual(firstPayload)
            ? NativeStatus.KeyRotationRequired
            : null;

        Assert.Throws<EncryptionLimitReachedException>(() => Encrypt(ring, "refused"));
        await WaitForCurrentVersionAsync(ring, 2);

        Assert.Equal("enc::v2::", Encrypt(ring, "after")[..9]);
        Assert.Equal("before", Decrypt(ring, first));
        Assert.Equal(2, factory.NativeEphemeralCalls);
        Assert.Equal(0, factory.ManagedEphemeralCalls);
    }

    [Fact]
    public async Task AFailedRotation_KeepsTheCurrentKey()
    {
        var native = new FakeNativeAead();
        var factory = new RecordingFactory(new NativeCryptoProviderFactory(native));
        await using var ring = await Builder(factory).WithEphemeralKey(1).WithoutEphemeralKeyRotation().BuildAsync();
        var first = Encrypt(ring, "before");
        native.Intercept = c => c.Kind switch
        {
            NativeCallKind.GenerateAndWrapDek => NativeStatus.KekAccessDenied,
            NativeCallKind.Encrypt when !c.IsProbe => NativeStatus.KeyRotationRequired,
            _ => null,
        };

        Assert.Throws<EncryptionLimitReachedException>(() => Encrypt(ring, "refused"));
        var deadline = Stopwatch.StartNew();
        while (native.CallCount(NativeCallKind.GenerateAndWrapDek) < 2)
        {
            Assert.True(deadline.Elapsed < Patience, "The rotation was never attempted.");
            await Task.Delay(20);
        }

        await Task.Delay(200);
        Assert.Equal(1, ring.CurrentVersion);
        Assert.Equal("before", Decrypt(ring, first));
        Assert.Equal(0, factory.ManagedEphemeralCalls);
    }
}
