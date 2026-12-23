using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using HkdfGuard.Abstractions;
using HkdfGuard.Native.Interop;
using HkdfGuard.Native.Test.TestHelpers;
using Microsoft.Extensions.Logging;

namespace HkdfGuard.Native.Test;

/// <summary>
/// NativeCryptoProvider over a fake native table (spec §6.3, §14.3): plaintext zeroed on every
/// path, pre-checks that never reach native code, refused written counts, spans passed straight
/// through, and the §12 one-time logs.
/// </summary>
public class NativeCryptoProviderTests
{
    private static readonly byte[] Aad = "purpose"u8.ToArray();

    private static byte[] Plaintext() => Encoding.UTF8.GetBytes("a secret worth keeping");

    private static bool IsZero(ReadOnlySpan<byte> span) => span.IndexOfAnyExcept((byte)0) < 0;

    private static int CountNativeOperations(FakeNativeAead native)
        => native.Calls.Count(c => c.Kind is NativeCallKind.Encrypt or NativeCallKind.Decrypt && !c.IsProbe);

    [Theory]
    [MemberData(nameof(NativeTestKeys.AlgorithmsAndStorage), MemberType = typeof(NativeTestKeys))]
    public async Task Values_RoundTrip_InTheValueForm_WithTheLibrarysNulAfterThem(AeadAlgorithm algorithm, bool wrapped)
    {
        var native = new FakeNativeAead();
        using var provider = await NativeTestKeys.OpenAsync(native, algorithm, wrapped);
        var plaintext = Plaintext();
        var length = plaintext.Length;
        var value = new byte[provider.GetValueBufferLength(length)];

        var written = provider.Encrypt(plaintext, Aad, value);

        Assert.Equal(HkdfGuardNative.AeadValueLength(length), written);
        Assert.Equal(written + 1, value.Length);
        Assert.Equal(0, value[written]);
        Assert.True(AeadValue.IsCanonical(value.AsSpan(0, written)));

        var result = new byte[provider.GetMaxPlaintextLength(written)];
        var read = provider.Decrypt(value.AsSpan(0, written), Aad, result);
        Assert.Equal(Plaintext(), result[..read]);
        Assert.Equal(algorithm, provider.Algorithm);
        Assert.Equal(NativeTestKeys.Service, provider.ServiceName);
        Assert.Equal(wrapped, provider.KeyFilePath is null);
    }

    [Theory]
    [MemberData(nameof(NativeTestKeys.AlgorithmsAndStorage), MemberType = typeof(NativeTestKeys))]
    public async Task Plaintext_IsZeroed_OnEveryEncryptPath(AeadAlgorithm algorithm, bool wrapped)
    {
        var native = new FakeNativeAead();
        var provider = await NativeTestKeys.OpenAsync(native, algorithm, wrapped);
        var length = Plaintext().Length;

        // Success.
        var plaintext = Plaintext();
        provider.Encrypt(plaintext, Aad, new byte[provider.GetValueBufferLength(length)]);
        Assert.True(IsZero(plaintext));

        // A value buffer too small: refused before the library.
        plaintext = Plaintext();
        Assert.Throws<ArgumentException>(() => provider.Encrypt(plaintext, Aad, new byte[provider.GetValueBufferLength(length) - 1]));
        Assert.True(IsZero(plaintext));

        // The library refuses.
        native.Intercept = c => c.Kind == NativeCallKind.Encrypt ? NativeStatus.SessionSuspended : null;
        plaintext = Plaintext();
        Assert.Throws<CryptographicException>(() => provider.Encrypt(plaintext, Aad, new byte[provider.GetValueBufferLength(length)]));
        Assert.True(IsZero(plaintext));
        native.Intercept = null;

        // The library reports a written count that can't be right.
        native.OverrideWritten = (_, w) => w - 4;
        plaintext = Plaintext();
        Assert.Throws<CryptographicException>(() => provider.Encrypt(plaintext, Aad, new byte[provider.GetValueBufferLength(length)]));
        Assert.True(IsZero(plaintext));
        native.OverrideWritten = null;

        // The library throws.
        native.Intercept = _ => throw new InvalidOperationException("boom");
        plaintext = Plaintext();
        Assert.Throws<InvalidOperationException>(() => provider.Encrypt(plaintext, Aad, new byte[provider.GetValueBufferLength(length)]));
        Assert.True(IsZero(plaintext));
        native.Intercept = null;

        // Disposed.
        provider.Dispose();
        plaintext = Plaintext();
        Assert.Throws<ObjectDisposedException>(() => provider.Encrypt(plaintext, Aad, new byte[provider.GetValueBufferLength(length)]));
        Assert.True(IsZero(plaintext));
    }

    [Theory]
    [MemberData(nameof(NativeTestKeys.AlgorithmsAndStorage), MemberType = typeof(NativeTestKeys))]
    public async Task PreChecks_NeverReachTheLibrary(AeadAlgorithm algorithm, bool wrapped)
    {
        var native = new FakeNativeAead();
        var provider = await NativeTestKeys.OpenAsync(native, algorithm, wrapped);
        var value = new byte[provider.GetValueBufferLength(Plaintext().Length)];
        var written = provider.Encrypt(Plaintext(), Aad, value);
        var before = CountNativeOperations(native);

        Assert.Throws<ArgumentException>(() => provider.Encrypt(Plaintext(), Aad, new byte[written])); // no room for the NUL
        Assert.Throws<ArgumentException>(() => provider.Decrypt(value.AsSpan(0, written - 1), Aad, new byte[64])); // not a multiple of 4
        Assert.Throws<ArgumentException>(() => provider.Decrypt(new byte[36], Aad, new byte[64])); // under 40
        Assert.Throws<ArgumentException>(() => provider.Decrypt(value.AsSpan(0, written), Aad,
            new byte[provider.GetMaxPlaintextLength(written) - 1])); // result too small

        provider.Dispose();
        Assert.Throws<ObjectDisposedException>(() => provider.Encrypt(Plaintext(), Aad, value));
        Assert.Throws<ObjectDisposedException>(() => provider.Decrypt(value.AsSpan(0, written), Aad, new byte[64]));

        Assert.Equal(before, CountNativeOperations(native));
    }

    [Theory]
    [MemberData(nameof(NativeTestKeys.AlgorithmsAndStorage), MemberType = typeof(NativeTestKeys))]
    public async Task AWrittenCount_OtherThanTheValuesLength_IsRefused_AndTheValueZeroed(AeadAlgorithm algorithm, bool wrapped)
    {
        var native = new FakeNativeAead();
        using var provider = await NativeTestKeys.OpenAsync(native, algorithm, wrapped);
        var value = new byte[provider.GetValueBufferLength(Plaintext().Length)];

        foreach (var delta in new[] { -4, -1, 1, 4 })
        {
            native.OverrideWritten = (_, w) => w + delta;
            var ex = Assert.Throws<CryptographicException>(() => provider.Encrypt(Plaintext(), Aad, value));
            Assert.Contains("reported writing", ex.Message);
            Assert.True(IsZero(value));
        }
    }

    [Theory]
    [MemberData(nameof(NativeTestKeys.AlgorithmsAndStorage), MemberType = typeof(NativeTestKeys))]
    public async Task APlaintextCount_OutsideWhatTheValueHolds_IsRefused_AndTheResultZeroed(AeadAlgorithm algorithm, bool wrapped)
    {
        var native = new FakeNativeAead();
        using var provider = await NativeTestKeys.OpenAsync(native, algorithm, wrapped);
        var value = new byte[provider.GetValueBufferLength(Plaintext().Length)];
        var written = provider.Encrypt(Plaintext(), Aad, value);
        var max = provider.GetMaxPlaintextLength(written);

        foreach (var reported in new[] { -1, max + 1 })
        {
            native.OverrideWritten = (_, _) => reported;
            var result = new byte[max + 8];
            var ex = Assert.Throws<CryptographicException>(() => provider.Decrypt(value.AsSpan(0, written), Aad, result));
            Assert.Contains("bytes of plaintext", ex.Message);
            Assert.True(IsZero(result));
        }
    }

    [Theory]
    [MemberData(nameof(NativeTestKeys.AlgorithmsAndStorage), MemberType = typeof(NativeTestKeys))]
    public async Task Spans_ArePassedStraightThrough_NeitherRentedNorCopied(AeadAlgorithm algorithm, bool wrapped)
    {
        var native = new FakeNativeAead();
        using var provider = await NativeTestKeys.OpenAsync(native, algorithm, wrapped);
        var plaintext = GC.AllocateArray<byte>(32, pinned: true);
        var value = GC.AllocateArray<byte>(provider.GetValueBufferLength(plaintext.Length), pinned: true);
        var written = provider.Encrypt(plaintext, Aad, value);
        var result = GC.AllocateArray<byte>(provider.GetMaxPlaintextLength(written), pinned: true);

        provider.Decrypt(value.AsSpan(0, written), Aad, result);

        var calls = native.Calls.Where(c => !c.IsProbe && c.Kind is NativeCallKind.Encrypt or NativeCallKind.Decrypt).ToList();
        Assert.Equal(2, calls.Count);
        Assert.Equal((Address(plaintext), plaintext.Length), (calls[0].InputAddress, calls[0].InputLength));
        Assert.Equal((Address(value), value.Length), (calls[0].OutputAddress, calls[0].OutputLength));
        Assert.Equal((Address(value), written), (calls[1].InputAddress, calls[1].InputLength));
        Assert.Equal((Address(result), result.Length), (calls[1].OutputAddress, calls[1].OutputLength));

        if (wrapped)
        {
            // The same pinned payload on every call: the probe's, the encrypt's and the decrypt's.
            Assert.Single(native.Calls.Where(c => c.Kind != NativeCallKind.GenerateAndWrapDek).Select(c => c.PayloadAddress).Distinct());
        }
    }

    private static unsafe nint Address(byte[] array) => (nint)Unsafe.AsPointer(ref MemoryMarshal.GetArrayDataReference(array));

    [Theory]
    [MemberData(nameof(NativeTestKeys.AlgorithmsAndStorage), MemberType = typeof(NativeTestKeys))]
    public async Task AWrongAad_FailsAuthentication_NamingTheKeysAlgorithm(AeadAlgorithm algorithm, bool wrapped)
    {
        var native = new FakeNativeAead();
        using var provider = await NativeTestKeys.OpenAsync(native, algorithm, wrapped);
        var value = new byte[provider.GetValueBufferLength(Plaintext().Length)];
        var written = provider.Encrypt(Plaintext(), Aad, value);

        var ex = Assert.Throws<AuthenticationTagMismatchException>(
            () => provider.Decrypt(value.AsSpan(0, written), "other"u8, new byte[provider.GetMaxPlaintextLength(written)]));
        Assert.Contains(algorithm.ToString(), ex.Message);
    }

    [Fact]
    public async Task GetValueBufferLength_LeavesRoomForTheNul()
    {
        using var provider = await NativeTestKeys.OpenAsync(new FakeNativeAead(), AeadAlgorithm.Aes256Gcm, wrapped: false);

        foreach (var n in new[] { 0, 1, 2, 3, 100 })
            Assert.Equal(AeadValue.GetLength(n) + 1, provider.GetValueBufferLength(n));
        Assert.Equal(AeadValue.GetMaxPlaintextLength(44), provider.GetMaxPlaintextLength(44));
    }

    [Fact]
    public async Task Dispose_OfAKeyFile_ReleasesNothingNative_AndIsIdempotent()
    {
        var native = new FakeNativeAead();
        var provider = await NativeTestKeys.OpenAsync(native, AeadAlgorithm.Aes256Gcm, wrapped: false);

        provider.Dispose();
        await provider.DisposeAsync();

        Assert.Equal(0, native.CallCount(NativeCallKind.ReleaseWrappedKey));
    }

    [Fact]
    public async Task Dispose_OfANativeEphemeralKey_ReleasesItOnce_ThenZeroesThePayload()
    {
        var native = new FakeNativeAead();
        var provider = await NativeTestKeys.OpenAsync(native, AeadAlgorithm.ChaCha20Poly1305, wrapped: true);
        Assert.False(provider.PayloadIsZeroed);

        provider.Dispose();
        provider.Dispose();
        await provider.DisposeAsync();

        var release = Assert.Single(native.Calls, c => c.Kind == NativeCallKind.ReleaseWrappedKey);
        Assert.True(native.GeneratedPayloads.Single().AsSpan().SequenceEqual(release.Payload)); // released before zeroing
        Assert.True(provider.PayloadIsZeroed);
    }

    [Fact]
    public async Task AFailedRelease_IsLogged_AndThePayloadStillZeroed()
    {
        var native = new FakeNativeAead { ReleaseStatus = NativeStatus.InternalError };
        var logger = new RecordingLogger<NativeCryptoProvider>();
        var provider = await NativeTestKeys.OpenAsync(native, AeadAlgorithm.Aes256Gcm, wrapped: true, logger);

        provider.Dispose();

        var entry = Assert.Single(logger.Entries);
        Assert.Equal(2, entry.EventId);
        Assert.IsType<CryptographicException>(entry.Exception);
        Assert.True(provider.PayloadIsZeroed);
    }

    [Fact]
    public async Task AReleaseThatThrows_IsLogged_AndThePayloadStillZeroed()
    {
        var native = new ThrowingReleaseNativeAead();
        var logger = new RecordingLogger<NativeCryptoProvider>();
        var provider = (NativeCryptoProvider)await new NativeCryptoProviderFactory(native, logger)
            .CreateNativeEphemeralAsync(NativeTestKeys.Service, AeadAlgorithm.Aes256Gcm);

        provider.Dispose();

        Assert.IsType<DllNotFoundException>(Assert.Single(logger.Entries).Exception);
        Assert.True(provider.PayloadIsZeroed);
    }

    private sealed class ThrowingReleaseNativeAead : INativeAead
    {
        private readonly FakeNativeAead _inner = new();
        public NativeCapabilities Capabilities => _inner.Capabilities;
        public NativeStatus Encrypt(string service, string keyFilePath, AeadAlgorithm algorithm, ReadOnlySpan<byte> aad,
            ReadOnlySpan<byte> plaintext, Span<byte> value, out int written)
            => _inner.Encrypt(service, keyFilePath, algorithm, aad, plaintext, value, out written);
        public NativeStatus Decrypt(string service, string keyFilePath, AeadAlgorithm algorithm, ReadOnlySpan<byte> aad,
            ReadOnlySpan<byte> value, Span<byte> plaintext, out int written)
            => _inner.Decrypt(service, keyFilePath, algorithm, aad, value, plaintext, out written);
        public NativeStatus GenerateAndWrapDek(string service, Span<byte> payload, out int written)
            => _inner.GenerateAndWrapDek(service, payload, out written);
        public NativeStatus EncryptWrapped(string service, ReadOnlySpan<byte> payload, AeadAlgorithm algorithm, ReadOnlySpan<byte> aad,
            ReadOnlySpan<byte> plaintext, Span<byte> value, out int written)
            => _inner.EncryptWrapped(service, payload, algorithm, aad, plaintext, value, out written);
        public NativeStatus DecryptWrapped(string service, ReadOnlySpan<byte> payload, AeadAlgorithm algorithm, ReadOnlySpan<byte> aad,
            ReadOnlySpan<byte> value, Span<byte> plaintext, out int written)
            => _inner.DecryptWrapped(service, payload, algorithm, aad, value, plaintext, out written);
        public NativeStatus ReleaseWrappedKey(string service, ReadOnlySpan<byte> payload) => throw new DllNotFoundException("gone");
        public NativeStatus OpenSecretFile(string path, Span<byte> wrapped, out int written) => _inner.OpenSecretFile(path, wrapped, out written);
        public NativeStatus UnwrapSecret(string service, string secretName, ReadOnlySpan<byte> wrapped, Span<byte> secret, out int written)
            => _inner.UnwrapSecret(service, secretName, wrapped, secret, out written);
        public string? Describe(NativeStatus status) => _inner.Describe(status);
    }

    [Fact]
    public async Task ACallInFlight_KeepsThePayload_UntilItFinishes()
    {
        var native = new FakeNativeAead();
        NativeCryptoProvider? provider = null;
        var disposedDuringCall = false;
        native.Intercept = c =>
        {
            if (!c.IsProbe && c.Kind == NativeCallKind.Encrypt && provider is not null && !disposedDuringCall)
            {
                disposedDuringCall = true;
                provider.Dispose();
                Assert.False(provider.PayloadIsZeroed); // the call still holds it
                Assert.Equal(0, native.CallCount(NativeCallKind.ReleaseWrappedKey));
            }

            return null;
        };
        provider = await NativeTestKeys.OpenAsync(native, AeadAlgorithm.Aes256Gcm, wrapped: true);

        provider.Encrypt(Plaintext(), Aad, new byte[provider.GetValueBufferLength(Plaintext().Length)]);

        Assert.True(disposedDuringCall);
        Assert.Equal(1, native.CallCount(NativeCallKind.ReleaseWrappedKey));
        Assert.True(provider.PayloadIsZeroed);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ACallStartedAfterDispose_IsRefused_EvenWithAnotherCallInFlight(bool wrapped)
    {
        // A call in flight holds a reference; one that starts after Dispose must not be admitted on
        // it, or steady overlapping traffic would keep a disposed key working indefinitely.
        var native = new FakeNativeAead();
        NativeCryptoProvider? provider = null;
        Exception? encryptAfterDispose = null, decryptAfterDispose = null;
        var disposed = false;
        var value = new byte[64];
        native.Intercept = c =>
        {
            if (!c.IsProbe && c.Kind == NativeCallKind.Encrypt && provider is not null && !disposed)
            {
                disposed = true;
                provider.Dispose();
                encryptAfterDispose = Record.Exception(() => provider.Encrypt(Plaintext(), Aad, new byte[provider.GetValueBufferLength(Plaintext().Length)]));
                decryptAfterDispose = Record.Exception(() => provider.Decrypt(value, Aad, new byte[64]));
            }

            return null;
        };
        provider = await NativeTestKeys.OpenAsync(native, AeadAlgorithm.Aes256Gcm, wrapped);

        provider.Encrypt(Plaintext(), Aad, new byte[provider.GetValueBufferLength(Plaintext().Length)]);

        Assert.IsType<ObjectDisposedException>(encryptAfterDispose);
        Assert.IsType<ObjectDisposedException>(decryptAfterDispose);
    }

    [Theory]
    [MemberData(nameof(NativeTestKeys.Algorithms), MemberType = typeof(NativeTestKeys))]
    public async Task Suspension_IsLoggedOnce_ThenResumption_Once(AeadAlgorithm algorithm)
    {
        var native = new FakeNativeAead();
        var logger = new RecordingLogger<NativeCryptoProvider>();
        using var provider = await NativeTestKeys.OpenAsync(native, algorithm, wrapped: false, logger);
        var value = new byte[provider.GetValueBufferLength(Plaintext().Length)];

        native.Intercept = _ => NativeStatus.SessionSuspended;
        for (var i = 0; i < 3; i++)
        {
            var ex = Assert.Throws<CryptographicException>(() => provider.Encrypt(Plaintext(), Aad, value));
            Assert.Contains("suspended", ex.Message);
        }

        native.Intercept = null;
        provider.Encrypt(Plaintext(), Aad, value);
        provider.Encrypt(Plaintext(), Aad, value);

        Assert.Collection(logger.Entries,
            e => Assert.Equal((LogLevel.Critical, 15), (e.Level, e.EventId)),
            e => Assert.Equal((LogLevel.Information, 16), (e.Level, e.EventId)));
        Assert.All(logger.Entries, e => Assert.Contains(provider.KeyFilePath!, e.Message));
    }

    [Theory]
    [InlineData(NativeStatus.EncryptionLimitReached, 17, LogLevel.Error, false)]
    [InlineData(NativeStatus.EncryptionLimitReached, 17, LogLevel.Error, true)]
    [InlineData(NativeStatus.KeyRotationRequired, 18, LogLevel.Critical, false)]
    [InlineData(NativeStatus.KeyRotationRequired, 18, LogLevel.Critical, true)]
    [InlineData(NativeStatus.PayloadExpired, 19, LogLevel.Critical, false)]
    [InlineData(NativeStatus.PayloadExpired, 19, LogLevel.Critical, true)]
    public async Task KeyLimits_AreLoggedOnce_AtTheirLevel(NativeStatus status, int eventId, LogLevel level, bool wrapped)
    {
        var native = new FakeNativeAead();
        var logger = new RecordingLogger<NativeCryptoProvider>();
        using var provider = await NativeTestKeys.OpenAsync(native, AeadAlgorithm.Aes256Gcm, wrapped, logger);
        var value = new byte[provider.GetValueBufferLength(Plaintext().Length)];
        native.Intercept = _ => status;

        for (var i = 0; i < 3; i++)
            Assert.ThrowsAny<CryptographicException>(() => provider.Encrypt(Plaintext(), Aad, value));

        var entry = Assert.Single(logger.Entries);
        Assert.Equal((level, eventId), (entry.Level, entry.EventId));
        if (status == NativeStatus.KeyRotationRequired)
            Assert.Contains(wrapped ? "rotates to a new ephemeral key" : "new key file", entry.Message);
    }

    [Fact]
    public async Task ALoggerThatThrows_NeverReplacesTheCallsException_NorFailsASuccess()
    {
        var native = new FakeNativeAead();
        using var provider = await NativeTestKeys.OpenAsync(native, AeadAlgorithm.Aes256Gcm, wrapped: false, new ThrowingLogger());
        var value = new byte[provider.GetValueBufferLength(Plaintext().Length)];

        native.Intercept = _ => NativeStatus.SessionSuspended;
        Assert.Throws<CryptographicException>(() => provider.Encrypt(Plaintext(), Aad, value));
        native.Intercept = null;

        Assert.Equal(value.Length - 1, provider.Encrypt(Plaintext(), Aad, value)); // logs Resumed, which throws
    }

    private sealed class ThrowingLogger : ILogger<NativeCryptoProvider>
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter) => throw new InvalidOperationException("logger failed");
    }

    [Fact]
    public async Task ThePayload_AppearsInNoMember_LogOrMessage()
    {
        var native = new FakeNativeAead();
        var logger = new RecordingLogger<NativeCryptoProvider>();
        var provider = await NativeTestKeys.OpenAsync(native, AeadAlgorithm.Aes256Gcm, wrapped: true, logger);
        var payload = native.GeneratedPayloads.Single();
        var forms = new[] { Convert.ToHexString(payload), Convert.ToBase64String(payload), Convert.ToHexString(payload).ToLowerInvariant() };
        var value = new byte[provider.GetValueBufferLength(Plaintext().Length)];
        var texts = new List<string?> { provider.ToString() };

        foreach (var status in Enum.GetValues<NativeStatus>().Where(s => s != NativeStatus.Ok))
        {
            native.Intercept = _ => status;
            texts.Add(Record.Exception(() => provider.Encrypt(Plaintext(), Aad, value))?.ToString());
        }

        native.Intercept = null;
        native.ReleaseStatus = NativeStatus.PayloadMalformed;
        provider.Dispose();
        texts.AddRange(logger.Entries.Select(e => e.Message + e.Exception));

        // No public or internal member hands the payload out.
        foreach (var property in typeof(NativeCryptoProvider).GetProperties(System.Reflection.BindingFlags.Instance
                     | System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.NonPublic))
        {
            Assert.NotEqual(typeof(byte[]), property.PropertyType);
            Assert.False(property.PropertyType.IsGenericType && property.PropertyType.GetGenericArguments().Contains(typeof(byte)),
                property.Name);
            texts.Add(property.GetValue(provider)?.ToString());
        }

        Assert.All(texts, t => Assert.All(forms, f => Assert.DoesNotContain(f, t ?? "")));
    }
}
