using System.Security.Cryptography;
using System.Text;
using HkdfGuard.Abstractions;

namespace HkdfGuard.CryptoProvider.Managed.Test;

public class InMemoryCryptoProviderTests
{
    public static TheoryData<AeadAlgorithm> Algorithms => [AeadAlgorithm.Aes256Gcm, AeadAlgorithm.ChaCha20Poly1305];

    private static byte[] EncryptText(ICryptoProvider provider, string text, ReadOnlySpan<byte> aad)
    {
        var plaintext = Encoding.UTF8.GetBytes(text);
        var value = new byte[provider.GetValueBufferLength(plaintext.Length)];
        var written = provider.Encrypt(plaintext, aad, value);
        return value[..written];
    }

    private static string DecryptText(ICryptoProvider provider, byte[] value, ReadOnlySpan<byte> aad)
    {
        var result = new byte[provider.GetMaxPlaintextLength(value.Length)];
        var written = provider.Decrypt(value, aad, result);
        return Encoding.UTF8.GetString(result, 0, written);
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Encrypt_WritesACanonicalValueOfTheExpectedLength_ThatDecrypts(AeadAlgorithm algorithm)
    {
        using var provider = InMemoryCryptoProvider.Create(algorithm);

        var value = EncryptText(provider, "hello", "aad"u8);

        Assert.Equal(algorithm, provider.Algorithm);
        Assert.Equal(AeadValue.GetLength(5), value.Length);
        Assert.True(AeadValue.IsCanonical(value));
        Assert.Equal("hello", DecryptText(provider, value, "aad"u8));
        Assert.Equal(1, provider.EncryptionCount);
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Encrypt_DrawsAFreshNonceEachTime(AeadAlgorithm algorithm)
    {
        using var provider = InMemoryCryptoProvider.Create(algorithm);

        Assert.NotEqual(EncryptText(provider, "same", default), EncryptText(provider, "same", default));
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void Decrypt_WithOtherAad_FailsAuthentication(AeadAlgorithm algorithm)
    {
        using var provider = InMemoryCryptoProvider.Create(algorithm);
        var value = EncryptText(provider, "hello", "a"u8);

        Assert.ThrowsAny<CryptographicException>(() => DecryptText(provider, value, "b"u8));
    }

    [Fact]
    public void Decrypt_UnderTheSameDekButTheOtherAlgorithm_FailsAuthentication()
    {
        var dek = RandomNumberGenerator.GetBytes(32);
        using var aes = InMemoryCryptoProvider.FromDek(AeadAlgorithm.Aes256Gcm, dek.ToArray());
        using var chacha = InMemoryCryptoProvider.FromDek(AeadAlgorithm.ChaCha20Poly1305, dek.ToArray());

        Assert.ThrowsAny<CryptographicException>(() => DecryptText(chacha, EncryptText(aes, "x", default), default));
        Assert.ThrowsAny<CryptographicException>(() => DecryptText(aes, EncryptText(chacha, "x", default), default));
    }

    [Fact]
    public void Decrypt_OfANonCanonicalValue_ThrowsArgumentException()
    {
        using var provider = InMemoryCryptoProvider.Create(AeadAlgorithm.Aes256Gcm);
        var value = EncryptText(provider, "hello", default);
        var withNewline = value.Append((byte)'\n').ToArray();

        Assert.Throws<ArgumentException>(() => provider.Decrypt(withNewline, default, new byte[64]));
    }

    [Fact]
    public void Decrypt_AfterDispose_Throws()
    {
        var provider = InMemoryCryptoProvider.Create(AeadAlgorithm.Aes256Gcm);
        var value = EncryptText(provider, "hello", default);
        provider.Dispose();
        provider.Dispose(); // idempotent

        Assert.Throws<ObjectDisposedException>(() => provider.Decrypt(value, default, new byte[64]));
    }

    [Fact]
    public void Create_WithAnUnassignedAlgorithm_Throws()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => InMemoryCryptoProvider.Create((AeadAlgorithm)3));
    }

    [Fact]
    public void TwoProviders_HaveDifferentKeys()
    {
        using var a = InMemoryCryptoProvider.Create(AeadAlgorithm.Aes256Gcm);
        using var b = InMemoryCryptoProvider.Create(AeadAlgorithm.Aes256Gcm);

        Assert.ThrowsAny<CryptographicException>(() => DecryptText(b, EncryptText(a, "x", default), default));
    }
}

public class ManagedCryptoProviderFactoryTests
{
    [Fact]
    public async Task OnlyManagedEphemeralKeys_AreSupported()
    {
        var factory = new ManagedCryptoProviderFactory();

        await Assert.ThrowsAsync<PlatformNotSupportedException>(async () =>
            await factory.OpenKeyFileAsync("my.service", "/nonexistent/v1.key", AeadAlgorithm.Aes256Gcm));
        await Assert.ThrowsAsync<PlatformNotSupportedException>(async () =>
            await factory.CreateNativeEphemeralAsync("my.service", AeadAlgorithm.Aes256Gcm));

        using var provider = factory.CreateEphemeral(AeadAlgorithm.ChaCha20Poly1305);
        Assert.IsType<InMemoryCryptoProvider>(provider);
        Assert.Equal(AeadAlgorithm.ChaCha20Poly1305, provider.Algorithm);
    }
}
