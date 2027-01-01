using System.Security.Cryptography;
using HkdfGuard.Abstractions;
using HkdfGuard.Cache.Test.TestHelpers;
using HkdfGuard.DataEncryptionKey;
using HkdfGuard.DataEncryptionKey.FormatProvider;
using HkdfGuard.Diagnostics;

namespace HkdfGuard.CryptoProvider.Managed.Test;

public class PipelineDataProtectorTests
{
    private const string Id = "Pipeline:Secret";
    private const int Version = 3;

    private static PipelineDataProtector Create(int version = Version)
        => new(new DefaultFormatProvider(), version);

    private static string Decrypt(IPipelineDataProtector protector, string formatted, string secretIdentifier)
    {
        Span<char> result = new char[protector.GetMaxDecryptedLength(formatted)];
        var written = protector.Decrypt(formatted, secretIdentifier, result);
        return new string(result[..written]);
    }

    private static string Decrypt(IDataProtector protector, string formatted)
    {
        Span<char> result = new char[protector.GetMaxDecryptedLength(formatted)];
        var written = protector.Decrypt(formatted, result);
        return new string(result[..written]);
    }

    [Fact]
    public void ImplementsIPipelineDataProtector()
    {
        using var protector = Create();

        Assert.IsAssignableFrom<IPipelineDataProtector>(protector);
    }

    [Theory]
    [InlineData("hello")]
    [InlineData("héllo wörld ✓ 🔐")]
    [InlineData("")]
    public void EncryptDecrypt_RoundTrips(string plaintext)
    {
        using var protector = Create();

        var formatted = protector.Encrypt(plaintext, Id);

        Assert.Equal(plaintext, Decrypt(protector, formatted, Id));
    }

    [Fact]
    public void EncryptAndDecrypt_WithAnEmptySecretIdentifier_Throw()
    {
        using var protector = Create();
        var formatted = protector.Encrypt("hello", Id);

        Assert.Throws<ArgumentException>(() => protector.Encrypt("hello", ReadOnlySpan<char>.Empty));
        Assert.Throws<ArgumentException>(() => protector.Decrypt(formatted, "", new char[16]));
    }

    [Fact]
    public void EncryptAndDecrypt_WithASecretIdentifierThatIsNotValidUtf16_Throw()
    {
        // The reading side, ProtectedConfigurationRoot, refuses such a key too, so nothing written
        // here could ever be read back.
        using var protector = Create();
        var formatted = protector.Encrypt("hello", Id);

        Assert.ThrowsAny<ArgumentException>(() => protector.Encrypt("hello", "Key\uD800"));
        Assert.ThrowsAny<ArgumentException>(() => protector.Decrypt(formatted, "Key\uD800", new char[16]));
    }

    [Theory]
    [InlineData("pipeline:secret")]
    [InlineData("PIPELINE:SECRET")]
    public void SecretIdentifiers_AreCaseInsensitive_LikeConfigurationKeys(string lookup)
    {
        using var protector = Create();

        var formatted = protector.Encrypt("hello", Id);

        Assert.Equal("hello", Decrypt(protector, formatted, lookup));
    }

    [Fact]
    public void ALongSecretIdentifier_RoundTrips()
    {
        using var protector = Create();
        var longId = string.Join(':', Enumerable.Range(0, 60).Select(i => $"Section{i}"));

        var formatted = protector.Encrypt("hello", longId);

        Assert.Equal("hello", Decrypt(protector, formatted, longId));
        Assert.ThrowsAny<CryptographicException>(() => protector.Decrypt(formatted, longId + "X", new char[16]));
    }

    [Fact]
    public void KeyVersion_IsStampedOnEveryValue()
    {
        using var protector = Create(version: 42);

        var formatted = protector.Encrypt("hello", Id);

        Assert.Equal(42, protector.KeyVersion);
        Assert.StartsWith("enc::v42::", formatted);
        Assert.DoesNotContain("hello", formatted);
    }

    [Fact]
    public void Encrypt_SameValueTwice_ProducesDifferentOutput()
    {
        using var protector = Create();

        Assert.NotEqual(protector.Encrypt("hello", Id), protector.Encrypt("hello", Id));
    }

    [Fact]
    public void GetMaxDecryptedLength_IsAnUpperBoundOnTheDecryptedLength()
    {
        using var protector = Create();
        var formatted = protector.Encrypt("hello", Id);

        Assert.True(protector.GetMaxDecryptedLength(formatted) >= "hello".Length);
    }

    [Fact]
    public void OneKey_ProtectsManySecrets_EachBoundToItsOwnIdentifier()
    {
        using var protector = Create();
        const string admin = "ConnectionStrings:Admin";
        const string reporting = "ConnectionStrings:Reporting";

        var adminValue = protector.Encrypt("admin-secret", admin);
        var reportingValue = protector.Encrypt("reporting-secret", reporting);

        Assert.Equal("admin-secret", Decrypt(protector, adminValue, admin));
        Assert.Equal("reporting-secret", Decrypt(protector, reportingValue, reporting));
    }

    [Fact]
    public void Decrypt_AValueMovedToAnotherIdentifier_FailsAuthentication()
    {
        using var protector = Create();
        const string admin = "ConnectionStrings:Admin";
        const string reporting = "ConnectionStrings:Reporting";
        var adminValue = protector.Encrypt("admin-secret", admin);

        // The substitution finding 3 is about: an admin value presented under the reporting key.
        Assert.Throws<AuthenticationTagMismatchException>(() => protector.Decrypt(adminValue, reporting, new char[32]));
    }

    [Fact]
    public void Decrypt_OfAValueStampedWithAnotherVersion_ThrowsKeyNotFound()
    {
        using var protector = Create();
        var formatted = protector.Encrypt("hello", Id).Replace($"::v{Version}::", "::v99::");

        Assert.Throws<KeyNotFoundException>(() => protector.Decrypt(formatted, Id, new char[16]));
    }

    [Fact]
    public void Decrypt_UnderADifferentInstance_Fails()
    {
        using var writer = Create();
        using var reader = Create();

        var formatted = writer.Encrypt("hello", Id);

        Assert.ThrowsAny<CryptographicException>(() => reader.Decrypt(formatted, Id, new char[16]));
    }

    [Fact]
    public void Decrypt_WithMalformedInput_ThrowsFormatException()
    {
        using var protector = Create();

        Assert.Throws<FormatException>(() => protector.Decrypt("not-a-valid-format", Id, new char[16]));
    }

    [Fact]
    public void EncryptDecrypt_WithSensitiveLoggingEnabled_StillRoundTrips()
    {
        var original = HkdfGuardTelemetry.DataProtection.EnableSensitiveLogging;
        HkdfGuardTelemetry.DataProtection.EnableSensitiveLogging = true;
        try
        {
            using var protector = Create();

            Assert.Equal("hello", Decrypt(protector, protector.Encrypt("hello", Id), Id));
        }
        finally
        {
            HkdfGuardTelemetry.DataProtection.EnableSensitiveLogging = original;
        }
    }

    [Fact]
    public async Task PipelineValues_DecryptThroughAKeyRingProtectorForTheIdentifiersPurpose()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        using var pipeline = new PipelineDataProtector(new DefaultFormatProvider(), Version, (byte[])key.Clone());
        var formatted = pipeline.Encrypt("hello", Id);

        using var ring = await RingHoldingAsync(key, Version);

        Assert.Equal("hello", Decrypt(ring.CreateProtector(ProtectedConfigurationPurpose.For(Id)), formatted));
    }

    [Fact]
    public async Task KeyRingValues_ForTheIdentifiersPurpose_DecryptThroughThePipelineProtector()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        using var ring = await RingHoldingAsync((byte[])key.Clone(), Version);
        var formatted = ring.CreateProtector(ProtectedConfigurationPurpose.For(Id)).Encrypt("hello");

        using var pipeline = new PipelineDataProtector(new DefaultFormatProvider(), Version, key);

        Assert.Equal("hello", Decrypt(pipeline, formatted, Id));
    }

    [Fact]
    public async Task PipelineValues_DoNotDecryptUnderAPlainPurposeOfTheSameName()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        using var pipeline = new PipelineDataProtector(new DefaultFormatProvider(), Version, (byte[])key.Clone());
        var formatted = pipeline.Encrypt("hello", Id);

        using var ring = await RingHoldingAsync(key, Version);

        Assert.Throws<AuthenticationTagMismatchException>(() => ring.CreateProtector(Id).Decrypt(formatted, new char[16]));
    }

    [Fact]
    public void GetKeyAsBase64_EncodesTheKey()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        using var protector = new PipelineDataProtector(new DefaultFormatProvider(), Version, (byte[])key.Clone());

        Assert.Equal(Convert.ToBase64String(key), new string(protector.GetKeyAsBase64()));
    }

    [Fact]
    public void GetKeyAsBase64_ReusesOneBuffer()
    {
        using var protector = Create();

        var first = protector.GetKeyAsBase64();
        var second = protector.GetKeyAsBase64();

        Assert.True(first.Overlaps(second, out var offset));
        Assert.Equal(0, offset);
    }

    [Fact]
    public async Task GetKeyAsBase64_IsTheKeyThatDecryptsThroughAKeyRing()
    {
        using var pipeline = Create();
        var formatted = pipeline.Encrypt("hello", Id);
        var key = Convert.FromBase64String(new string(pipeline.GetKeyAsBase64()));

        using var ring = await RingHoldingAsync(key, Version);

        Assert.Equal("hello", Decrypt(ring.CreateProtector(ProtectedConfigurationPurpose.For(Id)), formatted));
    }

    [Fact]
    public async Task WriteDekAsync_WritesTheBase64KeyAsAscii_WithoutALineEnding_AndLeavesTheStreamOpen()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        using var protector = new PipelineDataProtector(new DefaultFormatProvider(), Version, (byte[])key.Clone());
        using var stdin = new FlushRecordingStream();

        await protector.WriteDekAsync(stdin);

        Assert.Equal(System.Text.Encoding.ASCII.GetBytes(Convert.ToBase64String(key)), stdin.ToArray());
        Assert.Equal(44, stdin.Length);
        Assert.True(stdin.Flushed);
        Assert.True(stdin.CanWrite);
    }

    [Fact]
    public async Task WriteDekAsync_RefusesNoStream_AndADisposedProtector()
    {
        var protector = Create();
        await Assert.ThrowsAsync<ArgumentNullException>(() => protector.WriteDekAsync(null!));

        protector.Dispose();

        using var stdin = new MemoryStream();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => protector.WriteDekAsync(stdin));
        Assert.Equal(0, stdin.Length);
    }

    [Fact]
    public async Task WriteDekAsync_HonoursCancellation()
    {
        using var protector = Create();
        using var stdin = new MemoryStream();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => protector.WriteDekAsync(stdin, new CancellationToken(canceled: true)));
    }

    private sealed class FlushRecordingStream : MemoryStream
    {
        public bool Flushed { get; private set; }

        public override Task FlushAsync(CancellationToken cancellationToken)
        {
            Flushed = true;
            return base.FlushAsync(cancellationToken);
        }
    }

    [Fact]
    public void Encrypt_CountsAgainstTheKeysBudgetAndStopsAtTheLimit()
    {
        using var protector = new PipelineDataProtector(new DefaultFormatProvider(), Version,
            RandomNumberGenerator.GetBytes(32), budget: new EncryptionBudget(warningThreshold: 1, limit: 2));

        var formatted = protector.Encrypt("one", Id);
        protector.Encrypt("two", Id);

        Assert.Equal(2, protector.EncryptionCount);
        Assert.Throws<EncryptionLimitReachedException>(() => protector.Encrypt("three", Id));
        Assert.Equal("one", Decrypt(protector, formatted, Id));
    }

    [Fact]
    public void Dispose_ZeroesTheKey()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var protector = new PipelineDataProtector(new DefaultFormatProvider(), Version, key);

        protector.Dispose();

        Assert.All(key, b => Assert.Equal(0, b));
    }

    [Fact]
    public void Dispose_ZeroesTheBase64Buffer()
    {
        var protector = Create();
        var base64 = protector.GetKeyAsBase64();

        protector.Dispose();

        foreach (var c in base64)
            Assert.Equal('\0', c);
    }

    [Fact]
    public void Dispose_CalledTwice_DoesNotThrow()
    {
        var protector = Create();

        protector.Dispose();
        protector.Dispose();
    }

    [Fact]
    public void AfterDispose_EveryOperationThrowsObjectDisposedException()
    {
        var protector = Create();
        var formatted = protector.Encrypt("hello", Id);
        protector.Dispose();

        Assert.Throws<ObjectDisposedException>(() => protector.Encrypt("hello", Id));
        Assert.Throws<ObjectDisposedException>(() => protector.Decrypt(formatted, Id, new char[16]));
        Assert.Throws<ObjectDisposedException>(() => protector.GetKeyAsBase64().Length);
    }

    [Fact]
    public void Constructor_WithNullFormatProvider_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => new PipelineDataProtector(null!, Version));
    }

    // A KeyRing whose only key, at `version`, is `key` - what the ring looks like once the
    // pipeline's key has been wrapped on the host and its key file opened.
    private static Task<KeyRing> RingHoldingAsync(byte[] key, int version, AeadAlgorithm algorithm = AeadAlgorithm.Aes256Gcm)
    {
        var ring = new KeyRing(new DefaultFormatProvider());
        ring.Add(version, new HkdfGuard.DataEncryptionKey.DataEncryptionKey(InMemoryCryptoProvider.FromDek(algorithm, key)));
        return Task.FromResult(ring);
    }

    public static readonly TheoryData<AeadAlgorithm> Algorithms = new() { AeadAlgorithm.Aes256Gcm, AeadAlgorithm.ChaCha20Poly1305 };

    private static AeadAlgorithm Other(AeadAlgorithm algorithm)
        => algorithm == AeadAlgorithm.Aes256Gcm ? AeadAlgorithm.ChaCha20Poly1305 : AeadAlgorithm.Aes256Gcm;

    [Fact]
    public void TheDefaultAlgorithm_IsAes256Gcm()
    {
        using var protector = Create();

        Assert.Equal(AeadAlgorithm.Aes256Gcm, protector.Algorithm);
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void EachAlgorithm_RoundTrips(AeadAlgorithm algorithm)
    {
        using var protector = new PipelineDataProtector(new DefaultFormatProvider(), Version, algorithm);

        var formatted = protector.Encrypt("hello, pipeline", Id);

        Assert.Equal(algorithm, protector.Algorithm);
        Assert.StartsWith("enc::v3::", formatted);
        Assert.Equal("hello, pipeline", Decrypt(protector, formatted, Id));
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public async Task EachAlgorithmsValues_DecryptOnTheHost_UnderTheSameAlgorithmOnly(AeadAlgorithm algorithm)
    {
        using var pipeline = new PipelineDataProtector(new DefaultFormatProvider(), Version, algorithm);
        var formatted = pipeline.Encrypt("hello", Id);
        var dek = Convert.FromBase64String(new string(pipeline.GetKeyAsBase64()));

        using var host = await RingHoldingAsync((byte[])dek.Clone(), Version, algorithm);
        using var misconfigured = await RingHoldingAsync(dek, Version, Other(algorithm));

        Assert.Equal("hello", Decrypt(host.CreateProtector(ProtectedConfigurationPurpose.For(Id)), formatted));
        Assert.Throws<AuthenticationTagMismatchException>(
            () => misconfigured.CreateProtector(ProtectedConfigurationPurpose.For(Id)).Decrypt(formatted, new char[16]));
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public async Task EachAlgorithm_ReadsTheHostsValues(AeadAlgorithm algorithm)
    {
        var dek = RandomNumberGenerator.GetBytes(32);
        using var host = await RingHoldingAsync((byte[])dek.Clone(), Version, algorithm);
        var formatted = host.CreateProtector(ProtectedConfigurationPurpose.For(Id)).Encrypt("from the host");

        using var pipeline = new PipelineDataProtector(new DefaultFormatProvider(), Version, dek, algorithm);

        Assert.Equal("from the host", Decrypt(pipeline, formatted, Id));
    }

    [Fact]
    public async Task ChaCha20Poly1305_HandsOverTheDek_NeverItsDerivedKey()
    {
        var dek = RandomNumberGenerator.GetBytes(32);
        // K_chacha, derived independently: one HMAC-SHA256 block over the vectors' KDF input
        // ([1]_32 || "hkdfguard-aead-v1" || 0x00 || context || [256]_32), as AeadVectorTests checks.
        var kdfInput = Convert.FromHexString("00000001686b646667756172642d616561642d7631000200000100");
        var kChacha = HMACSHA256.HashData(dek, kdfInput);
        using var protector = new PipelineDataProtector(new DefaultFormatProvider(), Version, (byte[])dek.Clone(), AeadAlgorithm.ChaCha20Poly1305);
        using var stdin = new MemoryStream();

        await protector.WriteDekAsync(stdin);

        Assert.Equal(kChacha, protector.SessionKey); // the session holds K_chacha...
        Assert.Equal(System.Text.Encoding.ASCII.GetBytes(Convert.ToBase64String(dek)), stdin.ToArray()); // ...and hands over the DEK
        Assert.Equal(Convert.ToBase64String(dek), new string(protector.GetKeyAsBase64()));
        Assert.NotEqual(Convert.ToBase64String(kChacha), new string(protector.GetKeyAsBase64()));
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Dispose_ZeroesTheDek_TheSessionKey_AndTheBase64Buffer(AeadAlgorithm algorithm)
    {
        var protector = new PipelineDataProtector(new DefaultFormatProvider(), Version, algorithm);
        _ = protector.GetKeyAsBase64();
        var dek = protector.Key;
        var sessionKey = protector.SessionKey;
        var base64 = protector.Base64Buffer!;
        Assert.False(dek.All(b => b == 0));
        Assert.False(sessionKey.All(b => b == 0));

        protector.Dispose();

        Assert.All(dek, b => Assert.Equal(0, b));
        Assert.All(sessionKey, b => Assert.Equal(0, b));
        Assert.All(base64, c => Assert.Equal('\0', c));
    }

    [Fact]
    public void AnUnknownAlgorithm_IsRefused()
        => Assert.Throws<ArgumentOutOfRangeException>(() => new PipelineDataProtector(new DefaultFormatProvider(), Version, (AeadAlgorithm)7));

    [Fact]
    public void ThePublicSurface_OffersNoWayToSupplyADek()
    {
        var type = typeof(PipelineDataProtector);
        var constructor = Assert.Single(type.GetConstructors());
        Assert.Equal([typeof(IEncryptedFormatProvider), typeof(int), typeof(AeadAlgorithm)],
            constructor.GetParameters().Select(p => p.ParameterType));

        // No public method or property takes key material: nothing byte-shaped goes in.
        var keyShaped = new[] { typeof(byte[]), typeof(Span<byte>), typeof(ReadOnlySpan<byte>), typeof(Memory<byte>),
            typeof(ReadOnlyMemory<byte>), typeof(char[]), typeof(string) };
        foreach (var method in type.GetMethods(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Instance
                     | System.Reflection.BindingFlags.Static | System.Reflection.BindingFlags.DeclaredOnly))
        {
            foreach (var parameter in method.GetParameters())
            {
                // Encrypt's plaintext and Decrypt's value and result are char spans, never a key.
                Assert.False(keyShaped.Contains(parameter.ParameterType), $"{method.Name}({parameter.Name}) could take a DEK.");
            }
        }

        Assert.All(type.GetProperties(), p => Assert.Null(p.GetSetMethod()));
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void TwoProtectors_NeverShareADek(AeadAlgorithm algorithm)
    {
        using var first = new PipelineDataProtector(new DefaultFormatProvider(), Version, algorithm);
        using var second = new PipelineDataProtector(new DefaultFormatProvider(), Version, algorithm);

        Assert.NotEqual(new string(first.GetKeyAsBase64()), new string(second.GetKeyAsBase64()));
        Assert.Throws<AuthenticationTagMismatchException>(() => second.Decrypt(first.Encrypt("x", Id), Id, new char[16]));
    }

    [Fact]
    public void AFailure_IsTracedWithoutTheSecretsName()
    {
        using var protector = new PipelineDataProtector(new NamingFormatProvider(), 1);
        using var recorded = new RecordedFailures();

        Assert.Throws<IOException>(() => protector.Encrypt("value", "admin-password"));
        Assert.Throws<IOException>(() => protector.Decrypt("value", "admin-password", new char[16]));

        Assert.Equal(2, recorded.Texts.Count);
        Assert.All(recorded.Texts, text => Assert.DoesNotContain("admin-password", text, StringComparison.Ordinal));
        Assert.All(recorded.Texts, text => Assert.Contains(ComponentTelemetry.RedactedName, text, StringComparison.Ordinal));
    }

    private sealed class NamingFormatProvider : IEncryptedFormatProvider
    {
        private static IOException Failure() => new("can't format 'admin-password'");

        public string Format(int version, ReadOnlySpan<byte> value) => throw Failure();
        public KeyTrackingValue Parse(ReadOnlySpan<char> encrypted) => throw Failure();
        public int Parse(ReadOnlySpan<char> encrypted, Span<byte> value, out int version) => throw Failure();
        public int GetMaxDecryptedLength(ReadOnlySpan<char> encrypted) => throw Failure();
    }

    // Encoded as U+FFFD it would decrypt to something else, and "a\uD800" and "a\uD801" to the same.
    [Theory]
    [InlineData("s3cret<")]
    [InlineData(">s3cret")]
    public void Encrypt_RefusesTextWithHalfASurrogatePair_WithoutQuotingIt(string text)
    {
        // An attribute can't hold half a pair: it is stored as UTF-8.
        text = text.Replace('<', '\uD800').Replace('>', '\uDC00');
        using var protector = Create();

        var e = Assert.Throws<ArgumentException>("plaintext", () => protector.Encrypt(text, Id));

        Assert.DoesNotContain("s3cret", e.Message);
        Assert.Null(e.InnerException);
    }
}
