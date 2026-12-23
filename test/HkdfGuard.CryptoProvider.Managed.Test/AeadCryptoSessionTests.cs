using System.Collections.Concurrent;
using System.Security.Cryptography;
using HkdfGuard.Abstractions;
using HkdfGuard.CryptoProvider.Managed;

namespace HkdfGuard.CryptoProvider.Managed.Test;

public class AeadCryptoSessionTests
{
    public static TheoryData<AeadAlgorithm> Algorithms => [AeadAlgorithm.Aes256Gcm, AeadAlgorithm.ChaCha20Poly1305];

    private static AeadCryptoSession NewSession(AeadAlgorithm algorithm, byte[]? key = null, EncryptionBudget? budget = null)
        => AeadCryptoSession.Create(algorithm, key ?? RandomNumberGenerator.GetBytes(32), budget ?? new EncryptionBudget());

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void EncryptDecrypt_RoundTrips(AeadAlgorithm algorithm)
    {
        using var cipher = NewSession(algorithm);
        var plaintext = "hello world"u8.ToArray();
        var expectedPlaintext = (byte[])plaintext.Clone();
        var encrypted = new byte[plaintext.Length + 28];

        var written = cipher.Encrypt(plaintext, encrypted);
        Assert.Equal(encrypted.Length, written);

        var decrypted = new byte[expectedPlaintext.Length];
        var decryptedLength = cipher.Decrypt(encrypted, decrypted);

        Assert.Equal(expectedPlaintext.Length, decryptedLength);
        Assert.Equal(expectedPlaintext, decrypted);
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Encrypt_IntoATooSmallBuffer_IsRefused_WithoutSpendingTheBudget(AeadAlgorithm algorithm)
    {
        var budget = new EncryptionBudget();
        using var cipher = NewSession(algorithm, budget: budget);
        var plaintext = "hello world"u8.ToArray();

        // One byte short of nonce + ciphertext + tag.
        Assert.Throws<ArgumentException>(() => cipher.Encrypt(plaintext, new byte[plaintext.Length + 27]));
        Assert.Equal(0, budget.Count);
        Assert.All(plaintext, b => Assert.Equal(0, b)); // zeroed on this path too, as on every other

        cipher.Encrypt("hello world"u8.ToArray(), new byte[plaintext.Length + 28]);
        Assert.Equal(1, budget.Count);
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void EncryptDecrypt_RoundTrips_WithAad(AeadAlgorithm algorithm)
    {
        using var cipher = NewSession(algorithm);
        var plaintext = "hello world"u8.ToArray();
        var expectedPlaintext = (byte[])plaintext.Clone();
        var aad = "context"u8.ToArray();
        var encrypted = new byte[plaintext.Length + 28];

        cipher.Encrypt(plaintext, aad, encrypted);

        var decrypted = new byte[expectedPlaintext.Length];
        cipher.Decrypt(encrypted, aad, decrypted);

        Assert.Equal(expectedPlaintext, decrypted);
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Decrypt_WithWrongAad_Throws(AeadAlgorithm algorithm)
    {
        using var cipher = NewSession(algorithm);
        var plaintext = "hello world"u8.ToArray();
        var encrypted = new byte[plaintext.Length + 28];
        cipher.Encrypt(plaintext, "correct-aad"u8.ToArray(), encrypted);

        var decrypted = new byte[11];
        Assert.Throws<AuthenticationTagMismatchException>(() =>
            cipher.Decrypt(encrypted, "wrong-aad"u8.ToArray(), decrypted));
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Decrypt_WithTamperedCiphertext_Throws(AeadAlgorithm algorithm)
    {
        using var cipher = NewSession(algorithm);
        var plaintext = "hello world"u8.ToArray();
        var encrypted = new byte[plaintext.Length + 28];
        cipher.Encrypt(plaintext, encrypted);
        encrypted[15] ^= 0xFF;

        var decrypted = new byte[11];
        Assert.Throws<AuthenticationTagMismatchException>(() => cipher.Decrypt(encrypted, decrypted));
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Encrypt_WithTooSmallResultBuffer_Throws(AeadAlgorithm algorithm)
    {
        using var cipher = NewSession(algorithm);
        var plaintext = "hello world"u8.ToArray();
        var tooSmall = new byte[plaintext.Length];

        Assert.Throws<ArgumentException>(() => cipher.Encrypt(plaintext, tooSmall));
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Decrypt_WithTooShortCiphertext_Throws(AeadAlgorithm algorithm)
    {
        using var cipher = NewSession(algorithm);
        var tooShort = new byte[10];
        var result = new byte[4];

        Assert.Throws<ArgumentException>(() => cipher.Decrypt(tooShort, result));
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Constructor_WithInvalidKeySize_Throws(AeadAlgorithm algorithm)
    {
        var invalidKey = RandomNumberGenerator.GetBytes(10);

        Assert.Throws<ArgumentException>(() => NewSession(algorithm, invalidKey));
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Constructor_WithAllZeroKey_Throws(AeadAlgorithm algorithm)
    {
        var zeroKey = new byte[32];

        Assert.Throws<ArgumentException>(() => NewSession(algorithm, zeroKey));
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Encrypt_WithAllZeroPlaintext_RoundTrips(AeadAlgorithm algorithm)
    {
        using var cipher = NewSession(algorithm);
        var encrypted = new byte[11 + 28];

        var written = cipher.Encrypt(new byte[11], encrypted);
        var decrypted = new byte[11];
        var decryptedLength = cipher.Decrypt(encrypted.AsSpan(0, written), decrypted);

        Assert.Equal(11, decryptedLength);
        Assert.All(decrypted, b => Assert.Equal(0, b));
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Encrypt_WithEmptyPlaintext_RoundTripsToAnAuthenticatedEmptyMessage(AeadAlgorithm algorithm)
    {
        using var cipher = NewSession(algorithm);
        var encrypted = new byte[28];

        var written = cipher.Encrypt(Span<byte>.Empty, "aad"u8, encrypted);

        Assert.Equal(28, written);
        Assert.Equal(0, cipher.Decrypt(encrypted, "aad"u8, Span<byte>.Empty));
        Assert.Throws<AuthenticationTagMismatchException>(() => cipher.Decrypt(encrypted, "other"u8, Span<byte>.Empty));
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Decrypt_WithEmptyCiphertext_Throws(AeadAlgorithm algorithm)
    {
        using var cipher = NewSession(algorithm);

        Assert.Throws<ArgumentException>(() => cipher.Decrypt(ReadOnlySpan<byte>.Empty, new byte[4]));
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Decrypt_WithNonZeroButTooShortCiphertext_Throws(AeadAlgorithm algorithm)
    {
        using var cipher = NewSession(algorithm);
        var tooShort = RandomNumberGenerator.GetBytes(10); // non-zero, but shorter than nonce + tag
        var result = new byte[4];

        Assert.Throws<ArgumentException>(() => cipher.Decrypt(tooShort, result));
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Decrypt_WithTooSmallResultBuffer_Throws(AeadAlgorithm algorithm)
    {
        using var cipher = NewSession(algorithm);
        var plaintext = "hello world"u8.ToArray();
        var encrypted = new byte[plaintext.Length + 28];
        cipher.Encrypt(plaintext, encrypted);

        var tooSmall = new byte[plaintext.Length - 1];
        Assert.Throws<ArgumentException>(() => cipher.Decrypt(encrypted, tooSmall));
    }

    [Fact]
    public void Dispose_ZeroesTheKey()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var keyClone = (byte[])key.Clone();
        var cipher = new AesGcmCryptoSession(key);

        cipher.Dispose();

        Assert.Equal(new byte[32], key);
        Assert.NotEqual(keyClone, key);
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Dispose_ThenEncrypt_Throws(AeadAlgorithm algorithm)
    {
        var cipher = NewSession(algorithm);
        cipher.Dispose();

        Assert.Throws<ObjectDisposedException>(() => cipher.Encrypt("hello"u8.ToArray(), new byte[33]));
    }

    [Fact]
    public void SequentialOperations_ReuseTheOneAesGcmInstance()
    {
        using var cipher = new AesGcmCryptoSession(RandomNumberGenerator.GetBytes(32));
        var encrypted = new byte[11 + 28];
        var decrypted = new byte[11];

        for (var i = 0; i < 50; i++)
        {
            cipher.Encrypt("hello world"u8.ToArray(), encrypted);
            cipher.Decrypt(encrypted, decrypted);
        }

        Assert.Equal(1, cipher.InstanceCount);
        Assert.Equal(1, cipher.IdleInstanceCount);
    }

    [Fact]
    public void Rent_WhenNoInstanceIsIdle_BuildsAnotherAndReturnPoolsIt()
    {
        using var cipher = new AesGcmCryptoSession(RandomNumberGenerator.GetBytes(32));

        var first = cipher.Rent();
        var second = cipher.Rent();

        Assert.NotSame(first, second);
        Assert.Equal(2, cipher.InstanceCount);
        Assert.Equal(0, cipher.IdleInstanceCount);

        cipher.Return(first);
        cipher.Return(second);

        Assert.Equal(2, cipher.IdleInstanceCount);
    }

    [Fact]
    public async Task ConcurrentOperations_EachUseTheirOwnInstance_AndEveryResultRoundTripsUnderItsOwnNonce()
    {
        const int workers = 8;
        const int perWorker = 500;
        using var cipher = new AesGcmCryptoSession(RandomNumberGenerator.GetBytes(32));
        var nonces = new ConcurrentDictionary<string, byte>();
        using var start = new ManualResetEventSlim();

        var tasks = Enumerable.Range(0, workers).Select(worker => Task.Run(() =>
        {
            start.Wait();
            var encrypted = new byte[4 + 28];
            var decrypted = new byte[4];
            for (var i = 0; i < perWorker; i++)
            {
                var value = worker * perWorker + i;
                var plaintext = BitConverter.GetBytes(value);
                var aad = BitConverter.GetBytes(worker);

                cipher.Encrypt(plaintext, aad, encrypted);
                Assert.True(nonces.TryAdd(Convert.ToHexString(encrypted.AsSpan(0, 12)), 0), "nonce repeated");

                cipher.Decrypt(encrypted, aad, decrypted);
                Assert.Equal(value, BitConverter.ToInt32(decrypted));
            }
        })).ToArray();

        start.Set();
        await Task.WhenAll(tasks);

        Assert.Equal(workers * perWorker, nonces.Count);
        Assert.InRange(cipher.InstanceCount, 1, workers);
        Assert.Equal(cipher.InstanceCount, cipher.IdleInstanceCount);
    }

    [Fact]
    public void Dispose_WhileAnInstanceIsRented_LetsThatOperationFinish_ThenReleasesItOnReturn()
    {
        var cipher = new AesGcmCryptoSession(RandomNumberGenerator.GetBytes(32));
        var rented = cipher.Rent();

        cipher.Dispose();

        // The rented instance is untouched by Dispose, so the operation holding it completes.
        var nonce = new byte[12];
        var ciphertext = new byte[4];
        var tag = new byte[16];
        rented.Encrypt(nonce, new byte[4], ciphertext, tag);

        cipher.Return(rented);

        Assert.Equal(0, cipher.IdleInstanceCount);
        Assert.Throws<ObjectDisposedException>(() => rented.Encrypt(nonce, new byte[4], ciphertext, tag));
    }

    [Fact]
    public void AfterDispose_AnInstanceReturnedLate_IsNeverRentedAgain()
    {
        var cipher = new AesGcmCryptoSession(RandomNumberGenerator.GetBytes(32));
        var rented = cipher.Rent();
        cipher.Dispose();

        // Return pushes the instance back before it notices the dispose and drains the pool; even
        // if another thread pops it in that window, it must not get a usable instance.
        cipher.Return(rented);

        Assert.False(cipher.TryRent(out _));
        Assert.Throws<ObjectDisposedException>(() => cipher.Rent());
        Assert.Equal(0, cipher.IdleInstanceCount);
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void TryEncrypt_OnADisposedSession_ReturnsFalse_LeavingPlaintextAndTheCountUntouched(AeadAlgorithm algorithm)
    {
        var budget = new EncryptionBudget();
        var cipher = NewSession(algorithm, budget: budget);
        cipher.Dispose();
        var plaintext = "still here"u8.ToArray();

        Assert.False(cipher.TryEncrypt(plaintext, ReadOnlySpan<byte>.Empty, new byte[64], out var written));

        Assert.Equal(0, written);
        Assert.Equal("still here"u8.ToArray(), plaintext); // intact, so a caller can retry on the current session
        Assert.Equal(0, budget.Count);
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Encrypt_OnADisposedSession_Throws_AndStillZeroesThePlaintext(AeadAlgorithm algorithm)
    {
        var cipher = NewSession(algorithm);
        cipher.Dispose();
        var plaintext = "secret"u8.ToArray();

        Assert.Throws<ObjectDisposedException>(() => cipher.Encrypt(plaintext, new byte[64]));

        Assert.All(plaintext, b => Assert.Equal(0, b));
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void TryDecrypt_OnADisposedSession_ReturnsFalse_AndDecryptThrows(AeadAlgorithm algorithm)
    {
        var cipher = NewSession(algorithm);
        var ciphertext = new byte[4 + 28];
        cipher.Encrypt("abcd"u8.ToArray(), ciphertext);
        cipher.Dispose();

        Assert.False(cipher.TryDecrypt(ciphertext, ReadOnlySpan<byte>.Empty, new byte[4], out _));
        Assert.Throws<ObjectDisposedException>(() => cipher.Decrypt(ciphertext, new byte[4]));
    }

    [Fact]
    public void Dispose_Twice_IsSafe()
    {
        var cipher = new AesGcmCryptoSession(RandomNumberGenerator.GetBytes(32));

        cipher.Dispose();
        cipher.Dispose();

        Assert.Throws<ObjectDisposedException>(() => cipher.Rent());
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void EncryptDecrypt_WithSensitiveLoggingEnabled_StillRoundTrips(AeadAlgorithm algorithm)
    {
        var original = HkdfGuard.Diagnostics.HkdfGuardTelemetry.CryptoProviderManaged.EnableSensitiveLogging;
        HkdfGuard.Diagnostics.HkdfGuardTelemetry.CryptoProviderManaged.EnableSensitiveLogging = true;
        try
        {
            using var cipher = NewSession(algorithm);
            var plaintext = "hello world"u8.ToArray();
            var encrypted = new byte[plaintext.Length + 28];
            var written = cipher.Encrypt((byte[])plaintext.Clone(), "aad"u8, encrypted);

            var decrypted = new byte[plaintext.Length];
            cipher.Decrypt(encrypted.AsSpan(0, written), "aad"u8, decrypted);

            Assert.Equal(plaintext, decrypted);
        }
        finally
        {
            HkdfGuard.Diagnostics.HkdfGuardTelemetry.CryptoProviderManaged.EnableSensitiveLogging = original;
        }
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Create_GivesASessionForTheAlgorithm(AeadAlgorithm algorithm)
    {
        using var cipher = NewSession(algorithm);

        Assert.Equal(algorithm, cipher.Algorithm);
        Assert.IsType(algorithm == AeadAlgorithm.Aes256Gcm ? typeof(AesGcmCryptoSession) : typeof(ChaCha20Poly1305CryptoSession), cipher);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(3)]
    public void Create_WithAnUnassignedAlgorithm_Throws(int algorithm)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => NewSession((AeadAlgorithm)algorithm));
    }

    [Fact]
    public void TheTwoAlgorithms_UnderOneDek_NeverOpenEachOthersValues()
    {
        var dek = RandomNumberGenerator.GetBytes(32);
        using var aes = NewSession(AeadAlgorithm.Aes256Gcm, (byte[])dek.Clone());
        using var chacha = NewSession(AeadAlgorithm.ChaCha20Poly1305, dek);
        var fromAes = new byte[5 + 28];
        var fromChaCha = new byte[5 + 28];
        aes.Encrypt("hello"u8.ToArray(), fromAes);
        chacha.Encrypt("hello"u8.ToArray(), fromChaCha);

        Assert.ThrowsAny<CryptographicException>(() => chacha.Decrypt(fromAes, new byte[5]));
        Assert.ThrowsAny<CryptographicException>(() => aes.Decrypt(fromChaCha, new byte[5]));
    }

    [Fact]
    public void ChaCha_FromDek_ZeroesTheDek_AndHoldsOnlyKChachaInPinnedMemory()
    {
        var dek = RandomNumberGenerator.GetBytes(32);
        var expected = new byte[32];
        AeadKeys.DeriveChaCha20Poly1305Key(dek, expected);

        var cipher = ChaCha20Poly1305CryptoSession.FromDek(dek, new EncryptionBudget());

        Assert.All(dek, b => Assert.Equal(0, b));
        Assert.Equal(expected, cipher.Key);
        Assert.Equal(GC.MaxGeneration, GC.GetGeneration(cipher.Key));

        cipher.Dispose();

        Assert.All(cipher.Key, b => Assert.Equal(0, b));
    }

    [Theory]
    [InlineData(10)]
    [InlineData(0)]
    public void ChaCha_FromDek_WithABadDek_Throws_AndStillZeroesIt(int zeroOrShort)
    {
        var dek = zeroOrShort == 0 ? new byte[32] : RandomNumberGenerator.GetBytes(zeroOrShort);

        Assert.Throws<ArgumentException>(() => ChaCha20Poly1305CryptoSession.FromDek(dek, new EncryptionBudget()));

        Assert.All(dek, b => Assert.Equal(0, b));
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Encrypt_PastTheBudget_ThrowsEncryptionLimitReached_AndDecryptStillWorks(AeadAlgorithm algorithm)
    {
        using var cipher = NewSession(algorithm, budget: new EncryptionBudget(warningThreshold: 1, limit: 1));
        var encrypted = new byte[5 + 28];
        cipher.Encrypt("hello"u8.ToArray(), encrypted);

        Assert.Throws<EncryptionLimitReachedException>(() => cipher.Encrypt("again"u8.ToArray(), new byte[5 + 28]));

        var decrypted = new byte[5];
        cipher.Decrypt(encrypted, decrypted);
        Assert.Equal("hello"u8.ToArray(), decrypted);
    }

    [Fact]
    public void ChaCha_Pool_BuildsAnotherInstanceWhenNoneIsIdle()
    {
        using var cipher = ChaCha20Poly1305CryptoSession.FromDek(RandomNumberGenerator.GetBytes(32), new EncryptionBudget());

        var first = cipher.Rent();
        var second = cipher.Rent();

        Assert.NotSame(first, second);
        Assert.Equal(2, cipher.InstanceCount);
        cipher.Return(first);
        cipher.Return(second);
        Assert.Equal(2, cipher.IdleInstanceCount);
    }
}
