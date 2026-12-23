using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Cryptography;
using HkdfGuard.Abstractions;
using HkdfGuard.Diagnostics;
using Microsoft.Extensions.Logging;

namespace HkdfGuard.CryptoProvider.Managed;

/// <summary>
/// A managed AEAD cipher bound to one data encryption key for its whole life: AES-256-GCM
/// (<see cref="AesGcmCryptoSession"/>) or ChaCha20-Poly1305 (<see cref="ChaCha20Poly1305CryptoSession"/>).
/// Both seal into the same layout, nonce(12) ‖ ciphertext ‖ tag(16), with a random nonce per
/// encryption. Meant to be held for a while and Disposed (releasing every cipher instance and
/// zeroing the key) once no longer needed, rather than rebuilt per operation. Thread-safe.
/// </summary>
internal abstract class AeadCryptoSession : IDisposable
{
    internal const int TagSize = 16;
    internal const int NonceSize = 12;
    internal const int KeyLength = 32;

    /// <summary>
    /// A session for <paramref name="algorithm"/> over <paramref name="dek"/>, which this call
    /// takes ownership of: an AES-256-GCM session keeps it and zeroes it on Dispose; a
    /// ChaCha20-Poly1305 session derives K_chacha from it and zeroes it before returning.
    /// </summary>
    /// <exception cref="ArgumentException">dek is empty, all zero, or not exactly 32 bytes</exception>
    /// <exception cref="ArgumentOutOfRangeException">algorithm is not an <see cref="AeadAlgorithm"/></exception>
    /// <exception cref="PlatformNotSupportedException">this platform has no implementation of the algorithm</exception>
    internal static AeadCryptoSession Create(AeadAlgorithm algorithm, byte[] dek, EncryptionBudget budget, ILogger? logger = null)
        => algorithm switch
        {
            AeadAlgorithm.Aes256Gcm => new AesGcmCryptoSession(dek, budget, logger),
            AeadAlgorithm.ChaCha20Poly1305 => ChaCha20Poly1305CryptoSession.FromDek(dek, budget, logger),
            _ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "Not a supported AEAD algorithm."),
        };

    /// <summary>The one algorithm this session encrypts and decrypts with.</summary>
    internal abstract AeadAlgorithm Algorithm { get; }

    /// <summary>The key array the cipher is built from, for tests to check it is pinned and zeroed.</summary>
    internal abstract byte[] Key { get; }

    /// <summary>The encryption count this session draws on - the same one every session on this key shares.</summary>
    internal abstract EncryptionBudget Budget { get; }

    internal int Encrypt(Span<byte> plaintext, Span<byte> result)
        => Encrypt(plaintext, ReadOnlySpan<byte>.Empty, result);

    internal int Encrypt(Span<byte> plaintext, ReadOnlySpan<byte> aad, Span<byte> result)
    {
        if (TryEncrypt(plaintext, aad, result, out var written))
            return written;

        ArrayUtility.ZeroMemory(plaintext);
        throw new ObjectDisposedException(GetType().FullName);
    }

    /// <summary>
    /// Encrypts, unless this session has been disposed - then returns false having touched
    /// nothing: no encryption counted, and <paramref name="plaintext"/> still intact, so a caller
    /// holding a session that was retired under it can retry on the current one. Once it starts,
    /// it zeroes plaintext on success and on every failure, as Encrypt does.
    /// </summary>
    internal abstract bool TryEncrypt(Span<byte> plaintext, ReadOnlySpan<byte> aad, Span<byte> result, out int written);

    internal int Decrypt(ReadOnlySpan<byte> ciphertext, Span<byte> result)
        => Decrypt(ciphertext, ReadOnlySpan<byte>.Empty, result);

    internal int Decrypt(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> aad, Span<byte> result)
        => TryDecrypt(ciphertext, aad, result, out var written)
            ? written
            : throw new ObjectDisposedException(GetType().FullName);

    /// <summary>Decrypts, unless this session has been disposed - then returns false, having done nothing.</summary>
    internal abstract bool TryDecrypt(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> aad, Span<byte> result, out int written);

    /// <summary>
    /// Releases every pooled cipher instance and zeroes the key. An instance an in-flight
    /// operation holds is released when that operation returns it. Safe to call more than once.
    /// </summary>
    public abstract void Dispose();
}

/// <summary>
/// The pool behind both sessions. Neither <see cref="AesGcm"/> nor <see cref="ChaCha20Poly1305"/>
/// is thread-safe: on the OpenSSL backend (Linux) one instance owns a single cipher context that
/// every call mutates - the nonce is set, then the data run through it - so two threads sharing an
/// instance can encrypt one plaintext under the other's nonce, a nonce reuse that breaks both
/// ciphers. Every Encrypt/Decrypt therefore takes an instance for its exclusive use from a small
/// per-session pool and returns it after. The pool grows to the peak number of concurrent
/// operations and no further; each pooled instance holds its own copy of the key in native crypto
/// state, all released on Dispose.
/// </summary>
internal abstract class AeadCryptoSession<TCipher> : AeadCryptoSession
    where TCipher : class, IDisposable
{
    private readonly byte[] _key;
    private readonly EncryptionBudget _budget;
    private readonly ILogger? _logger;
    // Instances not currently in use by an operation. Rent pops one (or builds one if empty),
    // Return pushes it back - so an instance is only ever touched by one thread at a time.
    private readonly ConcurrentStack<TCipher> _idle = new();
    // Serializes building a new instance from _key against Dispose zeroing _key.
    private readonly Lock _gate = new();
    private int _instanceCount;
    private volatile bool _disposed;

    /// <param name="key">The 32-byte key the cipher is built from - ownership transfers to this
    /// instance, which zeroes it on Dispose.</param>
    /// <param name="budget">The encryption count for this key - shared across every session built
    /// on the same key, since the nonce-reuse limit applies to the key, not the session.</param>
    /// <param name="logger">Receives a warning when the budget's warning threshold is crossed. Optional.</param>
    /// <param name="isSupported">Whether this platform implements the cipher; checked here, so an
    /// unsupported algorithm fails when the session is created, not at the first encrypt.</param>
    /// <exception cref="ArgumentException">key is empty/all-zero, or not exactly 32 bytes</exception>
    /// <exception cref="PlatformNotSupportedException">isSupported is false; the key is zeroed</exception>
    private protected AeadCryptoSession(byte[] key, EncryptionBudget budget, ILogger? logger, bool isSupported)
    {
        ArgumentNullException.ThrowIfNull(budget);

        if (ArrayUtility.IsNullOrEmpty(key))
            throw new ArgumentException("The key must not be empty or all zero.", nameof(key));

        if (key.Length != KeyLength)
            throw new ArgumentException($"The key must be exactly {KeyLength} bytes.", nameof(key));

        if (!isSupported)
        {
            CryptographicOperations.ZeroMemory(key);
            throw new PlatformNotSupportedException($"{Algorithm} is not supported on this platform.");
        }

        _key = key;
        _budget = budget;
        _logger = logger;

        // Build the first instance eagerly so a bad key fails here, and the first operation
        // never takes the construction lock.
        _idle.Push(CreateCipher(key));
        _instanceCount = 1;
    }

    /// <summary>The algorithm's name as the activities' algorithm attribute carries it.</summary>
    private protected abstract string AlgorithmName { get; }

    private protected abstract TCipher CreateCipher(byte[] key);

    private protected abstract void Seal(TCipher cipher, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext,
        Span<byte> ciphertext, Span<byte> tag, ReadOnlySpan<byte> aad);

    private protected abstract void Open(TCipher cipher, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag, Span<byte> plaintext, ReadOnlySpan<byte> aad);

    internal sealed override byte[] Key => _key;

    internal sealed override EncryptionBudget Budget => _budget;

    /// <summary>How many cipher instances this session has built so far - the peak concurrency it has seen.</summary>
    internal int InstanceCount => Volatile.Read(ref _instanceCount);

    /// <summary>How many cipher instances are pooled and not in use by an operation right now.</summary>
    internal int IdleInstanceCount => _idle.Count;

    internal sealed override bool TryEncrypt(Span<byte> plaintext, ReadOnlySpan<byte> aad, Span<byte> result, out int written)
    {
        if (!TryRent(out var cipher))
        {
            written = 0;
            return false;
        }

        // Everything from here is inside the try: starting the activity runs the application's
        // telemetry listeners, and an exception from one must still return the instance and zero
        // the plaintext, as every other failure does.
        Activity? activity = null;
        try
        {
            activity = HkdfGuardTelemetry.CryptoProviderManaged.ActivitySource.StartActivity(ActivityNames.CryptoProviderManaged.Encrypt);
            activity?.SetTag(AttributeNames.Algorithm, AlgorithmName);
            if (HkdfGuardTelemetry.CryptoProviderManaged.EnableSensitiveLogging)
                HkdfGuardTelemetry.CryptoProviderManaged.LogSensitiveOperation(activity, ActivityNames.CryptoProviderManaged.Encrypt,
                    (AttributeNames.PlaintextLength, plaintext.Length), (AttributeNames.AadLength, aad.Length));

            // Before the budget: a call refused for its buffer encrypts nothing, so it must not
            // count against the key's limit.
            if (result.Length < NonceSize + plaintext.Length + TagSize)
                throw new ArgumentException("Result buffer too small.", nameof(result));

            if (_budget.Consume())
            {
                activity?.AddEvent(new ActivityEvent(EventNames.EncryptionBudgetWarning, tags: new ActivityTagsCollection
                {
                    [AttributeNames.EncryptionCount] = _budget.Count,
                    [AttributeNames.EncryptionLimit] = _budget.Limit,
                }));
                // An Activity event alone is lost without a listener; the log is not.
                _logger?.EncryptionBudgetWarning(_budget.Count, _budget.Limit);
            }

            written = CoreEncrypt(cipher, plaintext, aad, result);
            return true;
        }
        catch (Exception ex)
        {
            ComponentTelemetry.RecordException(activity, ex);
            throw;
        }
        finally
        {
            Return(cipher);
            ArrayUtility.ZeroMemory(plaintext);
            activity?.Dispose();
        }
    }

    private int CoreEncrypt(TCipher cipher, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad, Span<byte> result)
    {
        if (result.Length < NonceSize + plaintext.Length + TagSize)
            throw new ArgumentException("Result buffer too small.", nameof(result));

        // Layout: [nonce | ciphertext | tag]
        var nonce = result[..NonceSize];
        var ciphertext = result.Slice(NonceSize, plaintext.Length);
        var tag = result.Slice(NonceSize + plaintext.Length, TagSize);

        RandomNumberGenerator.Fill(nonce);

        Seal(cipher, nonce, plaintext, ciphertext, tag, aad);

        return NonceSize + plaintext.Length + TagSize;
    }

    internal sealed override bool TryDecrypt(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> aad, Span<byte> result, out int written)
    {
        if (!TryRent(out var cipher))
        {
            written = 0;
            return false;
        }

        // As TryEncrypt: a telemetry listener that throws must still return the instance.
        Activity? activity = null;
        try
        {
            activity = HkdfGuardTelemetry.CryptoProviderManaged.ActivitySource.StartActivity(ActivityNames.CryptoProviderManaged.Decrypt);
            activity?.SetTag(AttributeNames.Algorithm, AlgorithmName);
            if (HkdfGuardTelemetry.CryptoProviderManaged.EnableSensitiveLogging)
                HkdfGuardTelemetry.CryptoProviderManaged.LogSensitiveOperation(activity, ActivityNames.CryptoProviderManaged.Decrypt,
                    (AttributeNames.CiphertextLength, ciphertext.Length), (AttributeNames.AadLength, aad.Length));

            written = CoreDecrypt(cipher, ciphertext, aad, result);
            return true;
        }
        catch (Exception ex)
        {
            ComponentTelemetry.RecordException(activity, ex);
            throw;
        }
        finally
        {
            Return(cipher);
            activity?.Dispose();
        }
    }

    private int CoreDecrypt(TCipher cipher, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> aad, Span<byte> result)
    {
        if (ciphertext.Length < NonceSize + TagSize)
            throw new ArgumentException("Ciphertext too short.", nameof(ciphertext));

        var resultLength = ciphertext.Length - NonceSize - TagSize;

        if (result.Length < resultLength)
            throw new ArgumentException("Result buffer too small.", nameof(result));

        var nonce = ciphertext[..NonceSize];
        var ct = ciphertext.Slice(NonceSize, resultLength);
        var tag = ciphertext.Slice(NonceSize + resultLength, TagSize);

        Open(cipher, nonce, ct, tag, result[..resultLength], aad);

        return resultLength;
    }

    /// <summary>
    /// Takes an instance for the calling operation's exclusive use: an idle one if there is one,
    /// otherwise a new one built from the key. Pair with <see cref="Return"/>.
    /// </summary>
    /// <exception cref="ObjectDisposedException">This session has been disposed</exception>
    internal TCipher Rent()
    {
        ObjectDisposedException.ThrowIf(!TryRent(out var cipher), this);
        return cipher;
    }

    /// <summary>
    /// <see cref="Rent"/> without throwing: false once this session has been disposed - including
    /// when an instance an in-flight operation returned after Dispose is still briefly in the pool,
    /// so a disposed session never runs another operation.
    /// </summary>
    internal bool TryRent(out TCipher cipher)
    {
        if (_idle.TryPop(out cipher!))
        {
            if (!_disposed)
                return true;

            // Pushed back by an operation finishing after Dispose drained the pool: release it.
            cipher.Dispose();
            cipher = null!;
            return false;
        }

        lock (_gate)
        {
            // Dispose drains the pool and zeroes the key under this same lock, so a session that
            // is disposed can't hand out an instance built from a zeroed key.
            if (_disposed)
            {
                cipher = null!;
                return false;
            }

            Interlocked.Increment(ref _instanceCount);
            cipher = CreateCipher(_key);
            return true;
        }
    }

    /// <summary>
    /// Gives an instance taken by <see cref="Rent"/> back to the pool. If the session was disposed
    /// in the meantime the instance is released instead of pooled.
    /// </summary>
    internal void Return(TCipher cipher)
    {
        _idle.Push(cipher);

        // Dispose may have drained the pool before this push landed; if so, drain it again so no
        // instance (and its copy of the key) outlives the session.
        if (_disposed)
            DrainIdle();
    }

    private void DrainIdle()
    {
        while (_idle.TryPop(out var cipher))
            cipher.Dispose();
    }

    public sealed override void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
                return;

            _disposed = true;
            try
            {
                DrainIdle();
            }
            finally
            {
                // The key is zeroed whether or not every pooled instance was released.
                CryptographicOperations.ZeroMemory(_key);
            }
        }
    }
}
