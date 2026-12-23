using System.Security.Cryptography;
using HkdfGuard.Abstractions;
using Microsoft.Extensions.Logging;

namespace HkdfGuard.CryptoProvider.Managed;

/// <summary>
/// AES-256-GCM keyed by the DEK itself (native §3.2), over a pool of <see cref="AesGcm"/>
/// instances. See <see cref="AeadCryptoSession{TCipher}"/> for the pooling and thread-safety rules.
/// </summary>
internal sealed class AesGcmCryptoSession : AeadCryptoSession<AesGcm>
{
    /// <param name="key">The 32-byte DEK - ownership transfers to this instance, which zeroes it on Dispose.</param>
    /// <exception cref="ArgumentException">key is empty/all-zero, or not exactly 32 bytes</exception>
    internal AesGcmCryptoSession(byte[] key)
        : this(key, new EncryptionBudget())
    {
    }

    /// <param name="key">See the single-argument constructor.</param>
    /// <param name="budget">The encryption count for this key, shared by every session on it.</param>
    /// <param name="logger">Receives a warning when the budget's warning threshold is crossed. Optional.</param>
    internal AesGcmCryptoSession(byte[] key, EncryptionBudget budget, ILogger? logger = null)
        : base(key, budget, logger, AesGcm.IsSupported)
    {
    }

    internal override AeadAlgorithm Algorithm => AeadAlgorithm.Aes256Gcm;

    private protected override string AlgorithmName => nameof(AeadAlgorithm.Aes256Gcm);

    private protected override AesGcm CreateCipher(byte[] key) => new(key, TagSize);

    private protected override void Seal(AesGcm cipher, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext,
        Span<byte> ciphertext, Span<byte> tag, ReadOnlySpan<byte> aad)
        => cipher.Encrypt(nonce, plaintext, ciphertext, tag, aad);

    private protected override void Open(AesGcm cipher, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag, Span<byte> plaintext, ReadOnlySpan<byte> aad)
        => cipher.Decrypt(nonce, ciphertext, tag, plaintext, aad);
}
