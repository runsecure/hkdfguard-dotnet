using System.Security.Cryptography;
using HkdfGuard.Abstractions;
using HkdfGuard.CryptoProvider.Managed;
using HkdfGuard.DataEncryptionKey.Test.TestHelpers;

namespace HkdfGuard.DataEncryptionKey.Test;

public class DataEncryptionKeyTests
{
    public static TheoryData<AeadAlgorithm> Algorithms => [AeadAlgorithm.Aes256Gcm, AeadAlgorithm.ChaCha20Poly1305];

    private static DataEncryptionKey CreateKey(AeadAlgorithm algorithm = AeadAlgorithm.Aes256Gcm)
        => new(InMemoryCryptoProvider.Create(algorithm));

    private static byte[] Decrypt(DataEncryptionKey key, byte[] value, ReadOnlySpan<byte> aad = default)
    {
        var result = new byte[AeadValue.GetMaxPlaintextLength(value.Length)];
        return result[..key.Decrypt(value, aad, result)];
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void EncryptDecrypt_RoundTrips_AndTheKeyReportsItsProvidersAlgorithm(AeadAlgorithm algorithm)
    {
        using var key = CreateKey(algorithm);
        var plaintext = "top secret"u8.ToArray();
        var expected = (byte[])plaintext.Clone(); // Encrypt zeroes the plaintext it's given

        var value = key.Encrypt(plaintext);

        Assert.Equal(algorithm, key.Algorithm);
        Assert.Equal(AeadValue.GetLength(expected.Length), value.Length);
        Assert.True(AeadValue.IsCanonical(value));
        var result = new byte[AeadValue.GetMaxPlaintextLength(value.Length)];
        Assert.Equal(expected, result[..key.Decrypt(value, result)]);
    }

    [Fact]
    public void EncryptDecrypt_WithAad_RoundTrips()
    {
        using var key = CreateKey();
        var aad = "context"u8.ToArray();

        var value = key.Encrypt("top secret"u8.ToArray(), aad);

        Assert.Equal("top secret"u8.ToArray(), Decrypt(key, value, aad));
    }

    [Fact]
    public void Decrypt_WithMismatchedAad_Throws()
    {
        using var key = CreateKey();
        var value = key.Encrypt("top secret"u8.ToArray(), "context-a"u8.ToArray());

        Assert.Throws<AuthenticationTagMismatchException>(() => Decrypt(key, value, "context-b"u8));
    }

    [Fact]
    public void Decrypt_OfANonCanonicalValue_ThrowsArgumentException()
    {
        using var key = CreateKey();
        var value = key.Encrypt("top secret"u8.ToArray());
        value[^1] = (byte)'\n';

        Assert.Throws<ArgumentException>(() => key.Decrypt(value, new byte[64]));
    }

    [Fact]
    public void EncryptDecrypt_WithSensitiveLoggingEnabled_StillRoundTrips()
    {
        using var loggingScope = new SensitiveLoggingScope(true);
        using var key = CreateKey();

        var value = key.Encrypt("top secret"u8.ToArray());

        Assert.Equal("top secret"u8.ToArray(), Decrypt(key, value));
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void SpanAndArrayOverloads_WriteTheSameValueForm_AndEachDecryptsTheOther(AeadAlgorithm algorithm)
    {
        using var key = CreateKey(algorithm);
        var aad = "aad"u8.ToArray();
        var text = "a longer plaintext value to encrypt"u8.ToArray();

        var fromArray = key.Encrypt(text.ToArray(), aad);
        var buffer = new byte[key.GetValueBufferLength(text.Length) + 7];
        var written = key.Encrypt(text.ToArray(), aad, buffer);
        var fromSpan = buffer[..written];

        Assert.Equal(key.GetValueBufferLength(text.Length), written);
        Assert.Equal(fromArray.Length, fromSpan.Length);
        Assert.NotEqual(fromArray, fromSpan); // fresh nonce each time
        Assert.Equal(text, Decrypt(key, fromArray, aad));
        Assert.Equal(text, Decrypt(key, fromSpan, aad));
    }

    [Fact]
    public void Encrypt_IntoATooSmallBuffer_ThrowsAndZeroesThePlaintext()
    {
        using var key = CreateKey();
        var plaintext = "top secret"u8.ToArray();

        Assert.Throws<ArgumentException>(() => key.Encrypt(plaintext, default, new byte[10]));
        Assert.All(plaintext, b => Assert.Equal(0, b));
    }

    [Fact]
    public void Dispose_DisposesTheProvider()
    {
        var key = CreateKey();

        key.Dispose();

        Assert.Throws<ObjectDisposedException>(() => key.Encrypt("top secret"u8.ToArray()));
    }

    [Fact]
    public void Dispose_CalledTwice_DisposesTheProviderOnce()
    {
        var provider = new CountingDisposeProvider();
        var key = new DataEncryptionKey(provider);

        key.Dispose();
        key.Dispose();

        Assert.Equal(1, provider.DisposeCount);
    }

    [Fact]
    public async Task DisposeAsync_DisposesTheProviderAsynchronously()
    {
        var key = CreateKey();

        await key.DisposeAsync();

        Assert.Throws<ObjectDisposedException>(() => key.Encrypt("top secret"u8.ToArray()));
    }

    [Fact]
    public async Task DisposeAsync_CalledTwiceOrAfterDispose_DisposesTheProviderOnce()
    {
        var provider = new CountingDisposeProvider();
        var key = new DataEncryptionKey(provider);

        await key.DisposeAsync();
        await key.DisposeAsync();
        key.Dispose();

        Assert.Equal(1, provider.DisposeAsyncCount);
        Assert.Equal(0, provider.DisposeCount);
    }

    private sealed class CountingDisposeProvider : ICryptoProvider
    {
        public AeadAlgorithm Algorithm => AeadAlgorithm.Aes256Gcm;
        public int DisposeCount { get; private set; }
        public int DisposeAsyncCount { get; private set; }
        public int Encrypt(Span<byte> plaintext, ReadOnlySpan<byte> aad, Span<byte> value) => throw new NotSupportedException();
        public int Decrypt(ReadOnlySpan<byte> value, ReadOnlySpan<byte> aad, Span<byte> result) => throw new NotSupportedException();
        public int GetValueBufferLength(int plaintextLength) => AeadValue.GetLength(plaintextLength);
        public int GetMaxPlaintextLength(int valueLength) => AeadValue.GetMaxPlaintextLength(valueLength);
        public void Dispose() => DisposeCount++;
        public ValueTask DisposeAsync()
        {
            DisposeAsyncCount++;
            return ValueTask.CompletedTask;
        }
    }

    [Fact]
    public void Encrypt_WhenTheProviderOverAllocates_TrimsToWhatWasWritten()
    {
        using var key = new DataEncryptionKey(new OverAllocatingProvider());

        var value = key.Encrypt("abc"u8.ToArray());

        Assert.Equal("abc"u8.ToArray(), value);
    }

    // Asks for 10 spare bytes and "encrypts" by copying - stands in for a provider whose exact
    // value size isn't known up front.
    private sealed class OverAllocatingProvider : ICryptoProvider
    {
        public AeadAlgorithm Algorithm => AeadAlgorithm.Aes256Gcm;
        public int Encrypt(Span<byte> plaintext, ReadOnlySpan<byte> aad, Span<byte> value)
        {
            plaintext.CopyTo(value);
            return plaintext.Length;
        }
        public int Decrypt(ReadOnlySpan<byte> value, ReadOnlySpan<byte> aad, Span<byte> result) => throw new NotSupportedException();
        public int GetValueBufferLength(int plaintextLength) => plaintextLength + 10;
        public int GetMaxPlaintextLength(int valueLength) => valueLength;
        public void Dispose() { }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
