using System.Security.Cryptography;
using HkdfGuard.Abstractions;
using Microsoft.Extensions.Logging;

namespace HkdfGuard.CryptoProvider.Managed;

/// <summary>
/// ChaCha20-Poly1305 keyed by K_chacha, a subkey derived from the DEK (native §3.2,
/// <see cref="AeadKeys.DeriveChaCha20Poly1305Key"/>), over a pool of <see cref="ChaCha20Poly1305"/>
/// instances. See <see cref="AeadCryptoSession{TCipher}"/> for the pooling and thread-safety rules.
/// The session holds K_chacha only, in pinned memory, zeroed on Dispose; the DEK it came from is
/// never kept.
/// </summary>
internal sealed class ChaCha20Poly1305CryptoSession : AeadCryptoSession<ChaCha20Poly1305>
{
    /// <param name="chaChaKey">K_chacha, already derived - ownership transfers to this instance,
    /// which zeroes it on Dispose. Use <see cref="FromDek"/> to start from a DEK.</param>
    /// <param name="budget">The encryption count for the DEK, shared by every session on it.</param>
    /// <param name="logger">Receives a warning when the budget's warning threshold is crossed. Optional.</param>
    /// <exception cref="ArgumentException">chaChaKey is empty/all-zero, or not exactly 32 bytes</exception>
    private ChaCha20Poly1305CryptoSession(byte[] chaChaKey, EncryptionBudget budget, ILogger? logger)
        : base(chaChaKey, budget, logger, ChaCha20Poly1305.IsSupported)
    {
    }

    /// <summary>
    /// A session over the K_chacha derived from <paramref name="dek"/>. Takes ownership of
    /// <paramref name="dek"/> and zeroes it before returning or throwing: the session needs only
    /// K_chacha, and a caller that must keep the DEK (the pipeline, to deliver it) passes a copy.
    /// </summary>
    /// <exception cref="ArgumentException">dek is empty/all-zero, or not exactly 32 bytes</exception>
    /// <exception cref="PlatformNotSupportedException">this platform has no ChaCha20-Poly1305</exception>
    internal static ChaCha20Poly1305CryptoSession FromDek(byte[] dek, EncryptionBudget budget, ILogger? logger = null)
    {
        ArgumentNullException.ThrowIfNull(dek);

        // Pinned: K_chacha lives as long as the session, and a movable array could leave copies
        // of it behind in memory the GC has moved it out of.
        var chaChaKey = ArrayUtility.AllocatePinned<byte>(KeyLength);
        try
        {
            if (ArrayUtility.IsNullOrEmpty(dek))
                throw new ArgumentException("The key must not be empty or all zero.", nameof(dek));
            if (dek.Length != KeyLength)
                throw new ArgumentException($"The key must be exactly {KeyLength} bytes.", nameof(dek));

            AeadKeys.DeriveChaCha20Poly1305Key(dek, chaChaKey);
            return new ChaCha20Poly1305CryptoSession(chaChaKey, budget, logger);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(chaChaKey);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
        }
    }

    internal override AeadAlgorithm Algorithm => AeadAlgorithm.ChaCha20Poly1305;

    private protected override string AlgorithmName => nameof(AeadAlgorithm.ChaCha20Poly1305);

    private protected override ChaCha20Poly1305 CreateCipher(byte[] key) => new(key);

    private protected override void Seal(ChaCha20Poly1305 cipher, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext,
        Span<byte> ciphertext, Span<byte> tag, ReadOnlySpan<byte> aad)
        => cipher.Encrypt(nonce, plaintext, ciphertext, tag, aad);

    private protected override void Open(ChaCha20Poly1305 cipher, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag, Span<byte> plaintext, ReadOnlySpan<byte> aad)
        => cipher.Decrypt(nonce, ciphertext, tag, plaintext, aad);
}
