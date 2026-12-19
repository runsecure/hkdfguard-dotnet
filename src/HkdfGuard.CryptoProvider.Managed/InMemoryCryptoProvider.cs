using System.Security.Cryptography;
using HkdfGuard.Abstractions;
using Microsoft.Extensions.Logging;

namespace HkdfGuard.CryptoProvider.Managed;

/// <summary>
/// A managed ephemeral key: a random 32-byte DEK generated in pinned managed memory, with no KEK
/// and no refresh, used with one <see cref="AeadAlgorithm"/>. It counts its encryptions with an
/// encryption budget (Encrypt throws EncryptionLimitReachedException past it), and zeroes the DEK
/// - and K_chacha, for ChaCha20-Poly1305 - on Dispose.
/// <para>
/// Unlike a key file's key, it is protected only by the process's memory: anything that can read
/// that memory can read the DEK. Where that matters, use native ephemeral keys
/// (EphemeralKeyStorage.Native), whose DEK never leaves the native library's protected memory.
/// </para>
/// <para>
/// It speaks the value form (<see cref="AeadValue"/>): it seals into a pinned scratch buffer and
/// encodes that into the value, and on decrypt it decodes the value strictly into pinned scratch
/// before opening it. The scratch is zeroed after each call. Thread-safe.
/// </para>
/// </summary>
public sealed class InMemoryCryptoProvider : ICryptoProvider
{
    private AeadCryptoSession? _session;
    private readonly EncryptionBudget _budget;

    /// <summary>A provider over a fresh random DEK, for <paramref name="algorithm"/>.</summary>
    /// <param name="algorithm">The one algorithm the DEK is used with</param>
    /// <param name="logger">Receives a warning when the key nears its encryption limit. Optional.</param>
    /// <exception cref="ArgumentOutOfRangeException">algorithm is not an <see cref="AeadAlgorithm"/></exception>
    /// <exception cref="PlatformNotSupportedException">this platform has no managed implementation of the algorithm</exception>
    public static InMemoryCryptoProvider Create(AeadAlgorithm algorithm, ILogger? logger = null)
    {
        // Pinned: the DEK lives as long as the provider; a movable array could leave copies behind.
        var dek = ArrayUtility.AllocatePinned<byte>(AeadCryptoSession.KeyLength);
        RandomNumberGenerator.Fill(dek);
        return new InMemoryCryptoProvider(algorithm, dek, new EncryptionBudget(), logger);
    }

    /// <summary>
    /// Tests only: a provider over a given DEK, as a key file's provider would be - so a test can
    /// read what a pipeline protector wrote. Ownership of <paramref name="dek"/> transfers.
    /// </summary>
    internal static InMemoryCryptoProvider FromDek(AeadAlgorithm algorithm, byte[] dek)
        => new(algorithm, dek, new EncryptionBudget());

    /// <param name="dek">The 32-byte DEK - ownership transfers to this instance (see AeadCryptoSession.Create).</param>
    internal InMemoryCryptoProvider(AeadAlgorithm algorithm, byte[] dek, EncryptionBudget budget, ILogger? logger = null)
    {
        _budget = budget;
        _session = AeadCryptoSession.Create(algorithm, dek, budget, logger);
        Algorithm = algorithm;
    }

    /// <inheritdoc/>
    public AeadAlgorithm Algorithm { get; }

    /// <summary>Encryptions performed under this key so far.</summary>
    internal long EncryptionCount => _budget.Count;

    /// <summary>The session, for tests to check its key is pinned and zeroed; null once disposed.</summary>
    internal AeadCryptoSession? Session => _session;

    /// <inheritdoc/>
    /// <exception cref="ObjectDisposedException">This provider has been disposed; plaintext is still zeroed</exception>
    /// <exception cref="ArgumentException">value is smaller than <see cref="GetValueBufferLength"/></exception>
    /// <exception cref="EncryptionLimitReachedException">The key has reached its encryption limit</exception>
    public int Encrypt(Span<byte> plaintext, ReadOnlySpan<byte> aad, Span<byte> value)
    {
        var session = _session;
        if (session is not null && AeadValueCodec.TrySeal(session, plaintext, aad, value, out var written))
            return written;

        ArrayUtility.ZeroMemory(plaintext);
        throw new ObjectDisposedException(GetType().FullName);
    }

    /// <inheritdoc/>
    /// <exception cref="ObjectDisposedException">This provider has been disposed</exception>
    /// <exception cref="ArgumentException">value isn't a canonical value, or result is too small for its plaintext</exception>
    /// <exception cref="AuthenticationTagMismatchException">The value was altered, its AAD differs, or it
    /// was encrypted under another algorithm or DEK</exception>
    public int Decrypt(ReadOnlySpan<byte> value, ReadOnlySpan<byte> aad, Span<byte> result)
    {
        var session = _session;
        if (session is not null && AeadValueCodec.TryOpen(session, value, aad, result, out var written))
            return written;

        throw new ObjectDisposedException(GetType().FullName);
    }

    /// <inheritdoc/>
    public int GetValueBufferLength(int plaintextLength) => AeadValue.GetLength(plaintextLength);

    /// <inheritdoc/>
    public int GetMaxPlaintextLength(int valueLength) => AeadValue.GetMaxPlaintextLength(valueLength);

    /// <summary>Zeroes the DEK (and K_chacha). Safe to call more than once.</summary>
    public void Dispose() => Interlocked.Exchange(ref _session, null)?.Dispose();

    /// <inheritdoc cref="Dispose"/>
    public ValueTask DisposeAsync()
    {
        Dispose();
        return ValueTask.CompletedTask;
    }
}
