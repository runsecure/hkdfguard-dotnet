using HkdfGuard.Abstractions;

namespace HkdfGuard.CryptoProvider.Managed.Test;

/// <summary>
/// ICryptoProvider's contract, which IDataEncryptionKey passes on to its callers: Encrypt zeroes
/// the caller's plaintext before it returns, and on every path where it throws - including when
/// the key can no longer encrypt at all.
/// </summary>
public class PlaintextZeroingContractTests
{
    private static byte[] Secret() => "top secret"u8.ToArray();

    [Fact]
    public void Encrypt_ZeroesThePlaintext_OnSuccess()
    {
        using var provider = InMemoryCryptoProvider.Create(AeadAlgorithm.Aes256Gcm);
        var plaintext = Secret();

        provider.Encrypt(plaintext, "aad"u8, new byte[provider.GetValueBufferLength(plaintext.Length)]);

        Assert.All(plaintext, b => Assert.Equal(0, b));
    }

    [Fact]
    public void Encrypt_ZeroesThePlaintext_WhenTheValueBufferIsTooSmall()
    {
        using var provider = InMemoryCryptoProvider.Create(AeadAlgorithm.Aes256Gcm);
        var plaintext = Secret();

        Assert.Throws<ArgumentException>(() => provider.Encrypt(plaintext, "aad"u8, new byte[1]));

        Assert.All(plaintext, b => Assert.Equal(0, b));
    }

    [Fact]
    public void Encrypt_ZeroesThePlaintext_WhenTheEncryptionLimitIsReached()
    {
        using var provider = new InMemoryCryptoProvider(AeadAlgorithm.Aes256Gcm, RandomDek(), new EncryptionBudget(warningThreshold: 1, limit: 1));
        provider.Encrypt(Secret(), "aad"u8, new byte[64]);
        var plaintext = Secret();

        Assert.Throws<EncryptionLimitReachedException>(() => provider.Encrypt(plaintext, "aad"u8, new byte[64]));

        Assert.All(plaintext, b => Assert.Equal(0, b));
    }

    [Fact]
    public async Task Encrypt_ZeroesThePlaintext_AfterDispose()
    {
        var provider = InMemoryCryptoProvider.Create(AeadAlgorithm.ChaCha20Poly1305);
        await provider.DisposeAsync();
        var plaintext = Secret();

        Assert.Throws<ObjectDisposedException>(() => provider.Encrypt(plaintext, "aad"u8, new byte[64]));

        Assert.All(plaintext, b => Assert.Equal(0, b));
    }

    [Fact]
    public void DataEncryptionKey_PassesTheContractThrough()
    {
        using var key = new HkdfGuard.DataEncryptionKey.DataEncryptionKey(InMemoryCryptoProvider.Create(AeadAlgorithm.Aes256Gcm));
        var plaintext = Secret();

        key.Encrypt(plaintext, "aad"u8);

        Assert.All(plaintext, b => Assert.Equal(0, b));
    }

    private static byte[] RandomDek() => System.Security.Cryptography.RandomNumberGenerator.GetBytes(AeadCryptoSession.KeyLength);
}
