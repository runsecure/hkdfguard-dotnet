using System.Security.Cryptography;

namespace HkdfGuard.CryptoProvider.Managed;

/// <summary>
/// The keys each AEAD uses, from a DEK (native §3.2). AES-256-GCM uses the DEK itself;
/// ChaCha20-Poly1305 uses K_chacha, derived here.
/// </summary>
internal static class AeadKeys
{
    private const int KeyLength = 32;

    /// <summary>
    /// K_chacha = SP 800-108 HMAC-SHA256 counter-mode KDF of the DEK, label "hkdfguard-aead-v1",
    /// context { 0x02 }, 32 bytes. .NET's input encoding, [1]_32 ‖ label ‖ 0x00 ‖ context ‖
    /// [256]_32, is the 27-byte input native §3.2 specifies; the vectors' chachapoly_key confirms it.
    /// </summary>
    /// <exception cref="ArgumentException">dek or destination is not exactly 32 bytes</exception>
    internal static void DeriveChaCha20Poly1305Key(ReadOnlySpan<byte> dek, Span<byte> destination)
    {
        if (dek.Length != KeyLength)
            throw new ArgumentException($"The DEK must be exactly {KeyLength} bytes.", nameof(dek));
        if (destination.Length != KeyLength)
            throw new ArgumentException($"The destination must be exactly {KeyLength} bytes.", nameof(destination));

        SP800108HmacCounterKdf.DeriveBytes(dek, HashAlgorithmName.SHA256,
            label: "hkdfguard-aead-v1"u8, context: [0x02], destination);
    }
}
