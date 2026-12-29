using System.Buffers;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using HkdfGuard.Abstractions;
using HkdfGuard.Diagnostics;
using HkdfGuard.Internal;

namespace HkdfGuard.CryptoProvider.Managed;

/// <summary>
/// The deployment pipeline's IPipelineDataProtector (spec §9.1): generates one random 32-byte DEK
/// in memory at construction and encrypts every value with it under one algorithm, AES-256-GCM or
/// ChaCha20-Poly1305 - no KEK, no KeyRing, no refresh. Each Encrypt/Decrypt binds the secret
/// identifier as AAD (via ProtectedConfigurationPurpose); output is formatted via the supplied
/// IEncryptedFormatProvider and tagged with <c>keyVersion</c>.
/// <para>
/// <b>The DEK exists in memory only, and is persisted only on the host.</b> It is generated here,
/// and no public API accepts one: no public constructor, method or option supplies one, so every
/// run, and every protector, has its own. (The internal constructor that takes a DEK is for this
/// library's tests. Internals are no barrier against code already in the process, which can reach
/// them by reflection; the guarantee is the public API's.) It leaves the process only through
/// <see cref="WriteDekAsync"/> or <see cref="GetKeyAsBase64"/>, to the hkdfguard CLI that wraps it
/// on the host (<c>hkdfguard wrap --dek-stdin</c>) or seals it for the host
/// (<c>hkdfguard seal-dek --dek-stdin</c>). Never write it to a secret store, a pipeline variable,
/// an artifact, a cache or a log. Both hand over the DEK itself, never ChaCha20-Poly1305's derived
/// key: the host derives that itself.
/// </para>
/// <para>
/// The host must register the resulting key file at <see cref="KeyVersion"/> with the same
/// <see cref="Algorithm"/>: neither the key file nor the DEK records it, so the pipeline delivers
/// both with the key file's deployment settings (the host's KeyFiles entry: Version, Path,
/// Algorithm).
/// </para>
/// Dispose zeroes the DEK, ChaCha20-Poly1305's derived key and the base64 buffer; any use
/// afterwards throws ObjectDisposedException.
/// </summary>
public sealed class PipelineDataProtector : IPipelineDataProtector
{
    private const int KeyLength = 32;

    private readonly IEncryptedFormatProvider _formatProvider;
    private readonly int _keyVersion;
    private readonly Lock _gate = new();
    private readonly byte[] _dek;
    private readonly EncryptionBudget _budget;
    private char[]? _base64;
    private AeadCryptoSession? _session;

    /// <param name="formatProvider">Formats/parses the protected values, e.g. DefaultFormatProvider.</param>
    /// <param name="keyVersion">The version stamped on every value - the version this key will be
    /// registered under once wrapped.</param>
    /// <param name="algorithm">The one algorithm every value is encrypted with. The host's key
    /// file entry for this DEK must name the same one.</param>
    /// <exception cref="ArgumentNullException">formatProvider is null</exception>
    /// <exception cref="ArgumentOutOfRangeException">algorithm is not an AeadAlgorithm</exception>
    /// <exception cref="PlatformNotSupportedException">this platform has no managed implementation of the algorithm</exception>
    public PipelineDataProtector(IEncryptedFormatProvider formatProvider, int keyVersion,
        AeadAlgorithm algorithm = AeadAlgorithm.Aes256Gcm)
        : this(formatProvider, keyVersion, NewPinnedKey(), algorithm)
    {
    }

    // Pinned: the DEK lives for the protector's whole lifetime; a movable array could leave
    // unzeroed copies behind when the GC compacts.
    private static byte[] NewPinnedKey()
    {
        var key = ArrayUtility.AllocatePinned<byte>(KeyLength);
        RandomNumberGenerator.Fill(key);
        return key;
    }

    /// <summary>The DEK array, for tests to check it is pinned and zeroed.</summary>
    internal byte[] Key => _dek;

    /// <summary>The session's key - the DEK for AES-256-GCM, K_chacha for ChaCha20-Poly1305 - for tests to check it is zeroed.</summary>
    internal byte[] SessionKey => _session?.Key ?? throw new ObjectDisposedException(GetType().FullName);

    /// <summary>The base64 key buffer once GetKeyAsBase64 has run, for tests to check it is pinned and zeroed.</summary>
    internal char[]? Base64Buffer => _base64;

    /// <summary>
    /// Tests and the compatibility corpus only: a protector over a known DEK. Never public (§9.1).
    /// </summary>
    /// <param name="dek">The 32-byte DEK - ownership transfers to this instance, which zeroes it on Dispose.</param>
    internal PipelineDataProtector(IEncryptedFormatProvider formatProvider, int keyVersion, byte[] dek,
        AeadAlgorithm algorithm = AeadAlgorithm.Aes256Gcm, EncryptionBudget? budget = null)
    {
        ArgumentNullException.ThrowIfNull(formatProvider);
        ArgumentNullException.ThrowIfNull(dek);

        budget ??= new EncryptionBudget();
        try
        {
            // AES-256-GCM keys its session with the DEK itself, which the session zeroes too. A
            // ChaCha20-Poly1305 session derives K_chacha from a copy it zeroes, keeping only K_chacha.
            _session = algorithm == AeadAlgorithm.ChaCha20Poly1305
                ? AeadCryptoSession.Create(algorithm, PinnedCopy(dek), budget)
                : AeadCryptoSession.Create(algorithm, dek, budget);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(dek);
            throw;
        }

        _formatProvider = formatProvider;
        _keyVersion = keyVersion;
        _dek = dek;
        _budget = budget;
        Algorithm = algorithm;
    }

    private static byte[] PinnedCopy(byte[] source)
    {
        var copy = ArrayUtility.AllocatePinned<byte>(source.Length);
        source.CopyTo(copy, 0);
        return copy;
    }

    /// <summary>The one algorithm every value is encrypted with.</summary>
    public AeadAlgorithm Algorithm { get; }

    /// <inheritdoc/>
    public int KeyVersion => _keyVersion;

    /// <summary>Encryptions performed under this key so far; Encrypt stops at <see cref="EncryptionBudget.DefaultLimit"/>.</summary>
    public long EncryptionCount => _budget.Count;

    /// <inheritdoc/>
    /// <remarks>Encoded once, then the same buffer is returned on every call.</remarks>
    /// <exception cref="ObjectDisposedException">This instance has been disposed</exception>
    public ReadOnlySpan<char> GetKeyAsBase64()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_session is null, this);

            if (_base64 is null)
            {
                // The DEK in text form, held until Dispose: pinned for the same reason as the key.
                var base64 = ArrayUtility.AllocatePinned<char>(((_dek.Length + 2) / 3) * 4);
                Convert.TryToBase64Chars(_dek, base64, out _);
                _base64 = base64;
            }

            return _base64;
        }
    }

    /// <inheritdoc/>
    /// <exception cref="ObjectDisposedException">This instance has been disposed</exception>
    public async Task WriteDekAsync(Stream destination, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(destination);

        // Encoded straight from the DEK into pinned bytes: never through a string or the char buffer.
        var ascii = ArrayUtility.AllocatePinned<byte>(Base64.GetMaxEncodedToUtf8Length(KeyLength));
        try
        {
            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(_session is null, this);
                Base64.EncodeToUtf8(_dek, ascii, out _, out _); // the DEK, never K_chacha
            }

            await destination.WriteAsync(ascii, cancellationToken).ConfigureAwait(false);
            await destination.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            ArrayUtility.ZeroMemory(ascii);
        }
    }

    /// <inheritdoc/>
    public string Encrypt(ReadOnlySpan<char> plaintext, ReadOnlySpan<char> secretIdentifier)
    {
        using var activity = HkdfGuardTelemetry.DataProtection.ActivitySource.StartActivity(ActivityNames.DataProtection.ProtectorEncrypt);
        if (HkdfGuardTelemetry.DataProtection.EnableSensitiveLogging)
            HkdfGuardTelemetry.DataProtection.LogSensitiveOperation(activity, ActivityNames.DataProtection.ProtectorEncrypt,
                (AttributeNames.Name, secretIdentifier.ToString()), (AttributeNames.PlaintextLength, plaintext.Length));

        try
        {
            var session = Session;
            var aad = ProtectedConfigurationPurpose.AadFor(secretIdentifier);
            // On the stack, or pinned when too large: never somewhere the GC can copy it.
            var byteCount = Utf8Plaintext.GetPlaintextByteCount(plaintext, nameof(plaintext));
            Span<byte> plaintextBytes = byteCount <= ArrayUtility.MaxStackBytes
                ? stackalloc byte[byteCount]
                : ArrayUtility.AllocatePinned<byte>(byteCount);
            try
            {
                Encoding.UTF8.GetBytes(plaintext, plaintextBytes);
                // The value is ciphertext, not secret: an ordinary array.
                var value = new byte[AeadValue.GetLength(plaintextBytes.Length)];
                if (!AeadValueCodec.TrySeal(session, plaintextBytes, aad, value, out var written))
                    throw new ObjectDisposedException(GetType().FullName);

                return _formatProvider.Format(_keyVersion, value.AsSpan(0, written));
            }
            finally
            {
                ArrayUtility.ZeroMemory(plaintextBytes);
            }
        }
        catch (Exception ex)
        {
            HkdfGuardTelemetry.DataProtection.RecordFailure(activity, ex, secretIdentifier.ToString());
            throw;
        }
    }

    /// <inheritdoc/>
    /// <exception cref="KeyNotFoundException">The value was protected under a different key version</exception>
    public int Decrypt(ReadOnlySpan<char> encrypted, ReadOnlySpan<char> secretIdentifier, Span<char> result)
    {
        using var activity = HkdfGuardTelemetry.DataProtection.ActivitySource.StartActivity(ActivityNames.DataProtection.ProtectorDecrypt);
        if (HkdfGuardTelemetry.DataProtection.EnableSensitiveLogging)
            HkdfGuardTelemetry.DataProtection.LogSensitiveOperation(activity, ActivityNames.DataProtection.ProtectorDecrypt,
                (AttributeNames.Name, secretIdentifier.ToString()), (AttributeNames.EncryptedLength, encrypted.Length));

        try
        {
            var session = Session;
            var aad = ProtectedConfigurationPurpose.AadFor(secretIdentifier);
            // The value is ciphertext, not secret: on the stack when small, else from the pool.
            // It is never longer than the string it came from.
            byte[]? rented = null;
            Span<byte> valueBuffer = encrypted.Length <= ArrayUtility.MaxStackBytes
                ? stackalloc byte[encrypted.Length]
                : (rented = ArrayPool<byte>.Shared.Rent(encrypted.Length));
            try
            {
                var value = valueBuffer[.._formatProvider.Parse(encrypted, valueBuffer, out var version)];
                if (version != _keyVersion)
                    throw new KeyNotFoundException($"No key is registered for version {version}.");

                // An upper bound on the plaintext, from the value's length. On the stack, or pinned
                // when too large: never somewhere the GC can copy it.
                var maxLength = AeadValue.GetMaxPlaintextLength(value.Length);
                Span<byte> plaintextBytes = maxLength <= ArrayUtility.MaxStackBytes
                    ? stackalloc byte[maxLength]
                    : ArrayUtility.AllocatePinned<byte>(maxLength);
                try
                {
                    if (!AeadValueCodec.TryOpen(session, value, aad, plaintextBytes, out var bytesWritten))
                        throw new ObjectDisposedException(GetType().FullName);
                    return Utf8Plaintext.GetChars(plaintextBytes[..bytesWritten], result);
                }
                finally
                {
                    ArrayUtility.ZeroMemory(plaintextBytes);
                }
            }
            finally
            {
                if (rented is not null)
                    ArrayPool<byte>.Shared.Return(rented);
            }
        }
        catch (Exception ex)
        {
            HkdfGuardTelemetry.DataProtection.RecordFailure(activity, ex, secretIdentifier.ToString());
            throw;
        }
    }

    /// <inheritdoc/>
    public int GetMaxDecryptedLength(ReadOnlySpan<char> encrypted)
        => _formatProvider.GetMaxDecryptedLength(encrypted);

    private AeadCryptoSession Session
    {
        get
        {
            var session = _session;
            ObjectDisposedException.ThrowIf(session is null, this);
            return session;
        }
    }

    /// <summary>
    /// Releases the session, zeroing its key (K_chacha for ChaCha20-Poly1305), and zeroes the DEK
    /// and its base64 form. Safe to call more than once.
    /// </summary>
    public void Dispose()
    {
        lock (_gate)
        {
            var session = Interlocked.Exchange(ref _session, null);
            if (session is null)
                return;

            try
            {
                session.Dispose();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(_dek);
                if (_base64 is not null)
                    ArrayUtility.ZeroMemory(_base64);
            }
        }
    }
}
