using System.Security.Cryptography;
using HkdfGuard.Abstractions;
using HkdfGuard.Diagnostics;
using HkdfGuard.Native.Interop;
using Microsoft.Extensions.Logging;

namespace HkdfGuard.Native;

/// <summary>
/// A key held by the native HkdfGuard library: a key file's DEK, or a native ephemeral key's
/// (a payload the library generated and wrapped, kept here in memory only). The DEK - and, for
/// ChaCha20-Poly1305, K_chacha - never enters managed memory: every call hands the caller's spans
/// straight to the library, which encrypts into the value form (<see cref="AeadValue"/>) and
/// decrypts from it. Nothing is rented, copied, or base64-encoded here.
/// <para>
/// Created only by <see cref="NativeCryptoProviderFactory"/>, which opens the key's native
/// session first. Safe for concurrent use. A call that has to reopen the session (after an idle
/// eviction, or a key file change) does so on the calling thread, which on a TPM takes tens to
/// hundreds of milliseconds; every other call is in-memory AEAD.
/// </para>
/// </summary>
public sealed class NativeCryptoProvider : ICryptoProvider
{
    private readonly INativeAead _native;
    private readonly NativeKeyIdentity _identity;
    private readonly ILogger? _logger;
    private readonly string? _keyFilePath;

    // A native ephemeral key's payload: pinned, never exposed, logged or written anywhere. Null
    // for a key file.
    private readonly byte[]? _payload;

    // 1 while the provider is live, plus one per call in flight. Dispose takes the 1 away; whoever
    // brings it to 0 releases a native ephemeral key's session and zeroes its payload - so neither
    // happens under a call still using them, and Dispose never waits.
    private int _references = 1;
    private int _disposed;

    // §12: logged once per change, never per call.
    private int _suspended;
    private int _loggedEncryptionLimit;
    private int _loggedRotationRequired;
    private int _loggedPayloadExpired;

    private NativeCryptoProvider(INativeAead native, string serviceName, string? keyFilePath, byte[]? payload,
        AeadAlgorithm algorithm, ILogger? logger)
    {
        _native = native;
        ServiceName = serviceName;
        _keyFilePath = keyFilePath;
        _payload = payload;
        Algorithm = algorithm;
        _logger = logger;
        _identity = new NativeKeyIdentity(serviceName, keyFilePath, algorithm);
    }

    internal static NativeCryptoProvider ForKeyFile(INativeAead native, string serviceName, string keyFilePath,
        AeadAlgorithm algorithm, ILogger? logger)
        => new(native, serviceName, keyFilePath, null, algorithm, logger);

    /// <param name="payload">Pinned, exactly the payload's length; ownership transfers.</param>
    internal static NativeCryptoProvider ForWrappedKey(INativeAead native, string serviceName, byte[] payload,
        AeadAlgorithm algorithm, ILogger? logger)
        => new(native, serviceName, null, payload, algorithm, logger);

    /// <summary>The service whose KEK the key is wrapped under.</summary>
    public string ServiceName { get; }

    /// <summary>The key file's full path; null for a native ephemeral key.</summary>
    public string? KeyFilePath => _keyFilePath;

    /// <inheritdoc/>
    public AeadAlgorithm Algorithm { get; }

    /// <summary>True for a native ephemeral key, whose payload lives only in this provider.</summary>
    internal bool IsWrapped => _payload is not null;

    /// <summary>Tests only: whether the payload has been zeroed (after the last reference went).</summary>
    internal bool PayloadIsZeroed => _payload is not null && _payload.AsSpan().IndexOfAnyExcept((byte)0) < 0;

    /// <inheritdoc/>
    /// <remarks>The value form's length plus one byte, for the NUL the library writes after it.</remarks>
    public int GetValueBufferLength(int plaintextLength) => HkdfGuardNative.AeadValueLength(plaintextLength) + 1;

    /// <inheritdoc/>
    public int GetMaxPlaintextLength(int valueLength) => AeadValue.GetMaxPlaintextLength(valueLength);

    /// <inheritdoc/>
    /// <exception cref="ObjectDisposedException">The provider has been disposed</exception>
    /// <exception cref="ArgumentException">plaintext is over the native maximum, or value is smaller than
    /// <see cref="GetValueBufferLength"/></exception>
    /// <exception cref="EncryptionLimitReachedException">The key reached its encryption budget, or the
    /// native policy's encrypt_max_age_seconds</exception>
    /// <exception cref="CryptographicException">The native library refused (spec §11)</exception>
    public int Encrypt(Span<byte> plaintext, ReadOnlySpan<byte> aad, Span<byte> value)
    {
        try
        {
            if (!TryEnter())
                throw new ObjectDisposedException(GetType().FullName);

            try
            {
                if (plaintext.Length > HkdfGuardNative.AeadMaxPlaintextLength)
                    throw new ArgumentException(
                        $"The plaintext is over the native maximum of {HkdfGuardNative.AeadMaxPlaintextLength} bytes.", nameof(plaintext));

                var expected = HkdfGuardNative.AeadValueLength(plaintext.Length);
                if (value.Length < expected + 1)
                    throw new ArgumentException("Value buffer too small.", nameof(value));

                var status = _payload is null
                    ? _native.Encrypt(ServiceName, _keyFilePath!, Algorithm, aad, plaintext, value, out var written)
                    : _native.EncryptWrapped(ServiceName, _payload, Algorithm, aad, plaintext, value, out written);

                if (status != NativeStatus.Ok)
                    throw Failed(status, NativeErrors.Phase.Encrypt);

                OnSuccess();
                if (written != expected)
                {
                    CryptographicOperations.ZeroMemory(value);
                    throw new CryptographicException(
                        $"{_identity}: the native library reported writing {written} characters, not the {expected} a value of {plaintext.Length} bytes takes.");
                }

                return written;
            }
            finally
            {
                Exit();
            }
        }
        finally
        {
            // Every path, including those that never reach the library.
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    /// <inheritdoc/>
    /// <exception cref="ObjectDisposedException">The provider has been disposed</exception>
    /// <exception cref="ArgumentException">value can't be a value (its length isn't a multiple of 4,
    /// or is below 40), or result is smaller than <see cref="GetMaxPlaintextLength"/></exception>
    /// <exception cref="AuthenticationTagMismatchException">The value was altered, its AAD differs, or it
    /// was encrypted under another algorithm or DEK</exception>
    /// <exception cref="CryptographicException">The native library refused (spec §11)</exception>
    public int Decrypt(ReadOnlySpan<byte> value, ReadOnlySpan<byte> aad, Span<byte> result)
    {
        if (!TryEnter())
            throw new ObjectDisposedException(GetType().FullName);

        try
        {
            // The format provider has already refused anything that isn't canonical: a backstop.
            if (value.Length % 4 != 0 || value.Length < AeadValue.MinLength)
                throw new ArgumentException("Value malformed.", nameof(value));

            var max = GetMaxPlaintextLength(value.Length);
            if (result.Length < max)
                throw new ArgumentException("Result buffer too small.", nameof(result));

            var status = _payload is null
                ? _native.Decrypt(ServiceName, _keyFilePath!, Algorithm, aad, value, result, out var written)
                : _native.DecryptWrapped(ServiceName, _payload, Algorithm, aad, value, result, out written);

            if (status != NativeStatus.Ok)
                throw Failed(status, NativeErrors.Phase.Decrypt);

            OnSuccess();
            if (written < 0 || written > max)
            {
                CryptographicOperations.ZeroMemory(result);
                throw new CryptographicException(
                    $"{_identity}: the native library reported {written} bytes of plaintext, outside the 0-{max} a value of {value.Length} characters holds.");
            }

            return written;
        }
        finally
        {
            Exit();
        }
    }

    /// <summary>
    /// The §6.2 probe: an empty plaintext under AAD "HkdfGuard.Native:open", its value discarded.
    /// Runs every check a first call runs - key file trust, KEK access, policy, memory locking, the
    /// algorithm - so a bad key fails here rather than at the first Encrypt.
    /// </summary>
    internal void Open()
    {
        Span<byte> plaintext = [];
        Span<byte> value = stackalloc byte[AeadValue.MinLength + 1];
        var status = _payload is null
            ? _native.Encrypt(ServiceName, _keyFilePath!, Algorithm, OpenAad, plaintext, value, out _)
            : _native.EncryptWrapped(ServiceName, _payload, Algorithm, OpenAad, plaintext, value, out _);
        value.Clear();

        if (status != NativeStatus.Ok)
            throw NativeErrors.Map(status, NativeErrors.Phase.Open, _identity, _native);
    }

    /// <summary>The probe's AAD: matches no purpose a protector or cache produces.</summary>
    internal static ReadOnlySpan<byte> OpenAad => "HkdfGuard.Native:open"u8;

    private Exception Failed(NativeStatus status, NativeErrors.Phase phase)
    {
        LogQuietly(status);
        return NativeErrors.Map(status, phase, _identity, _native);
    }

    private void OnSuccess()
    {
        if (Volatile.Read(ref _suspended) == 1 && Interlocked.Exchange(ref _suspended, 0) == 1)
            Quietly(() => _logger?.NativeKeyAccessResumed(_identity.ToString()));
    }

    private void LogQuietly(NativeStatus status)
    {
        if (_logger is null)
            return;

        var key = _identity.ToString();
        switch (status)
        {
            case NativeStatus.SessionSuspended when Interlocked.Exchange(ref _suspended, 1) == 0:
                Quietly(() => _logger.NativeKeyAccessSuspended(key));
                break;
            case NativeStatus.EncryptionLimitReached when Interlocked.Exchange(ref _loggedEncryptionLimit, 1) == 0:
                Quietly(() => _logger.NativeEncryptionLimitReached(key));
                break;
            case NativeStatus.KeyRotationRequired when Interlocked.Exchange(ref _loggedRotationRequired, 1) == 0:
                Quietly(() => _logger.NativeKeyRotationRequired(key, _payload is null
                    ? "Deploy a new key file at a higher version."
                    : "The ring rotates to a new ephemeral key."));
                break;
            case NativeStatus.PayloadExpired when Interlocked.Exchange(ref _loggedPayloadExpired, 1) == 0:
                Quietly(() => _logger.NativePayloadExpired(key));
                break;
        }
    }

    // The application's logger is run quietly: an exception from it must never replace the
    // exception a call is about to throw, nor fail a call that succeeded.
    private static void Quietly(Action action)
    {
        try
        {
            action();
        }
        catch
        {
            // Deliberately ignored: see above.
        }
    }

    // A call is admitted only before Dispose: a call in flight keeps the key until it finishes, but
    // never admits another, or overlapping calls would keep a disposed key working indefinitely.
    private bool TryEnter()
    {
        if (Volatile.Read(ref _disposed) != 0)
            return false;

        var current = Volatile.Read(ref _references);
        while (current > 0)
        {
            var seen = Interlocked.CompareExchange(ref _references, current + 1, current);
            if (seen == current)
                return true;
            current = seen;
        }

        return false;
    }

    private void Exit()
    {
        if (Interlocked.Decrement(ref _references) == 0)
            ReleaseNativeKey();
    }

    // The last reference is gone: a native ephemeral key's session is ended now rather than at its
    // idle timeout, and its payload zeroed. A key file's session is the library's to end (spec §6.3).
    private void ReleaseNativeKey()
    {
        if (_payload is null)
            return;

        try
        {
            var status = _native.ReleaseWrappedKey(ServiceName, _payload);
            if (status != NativeStatus.Ok)
                Quietly(() => _logger?.OperationFailed("hkdfguard.native.release_wrapped_key",
                    NativeErrors.Map(status, NativeErrors.Phase.Open, _identity, _native)));
        }
        catch (Exception ex)
        {
            // Idle eviction ends the session anyway, and the payload is about to be gone.
            Quietly(() => _logger?.OperationFailed("hkdfguard.native.release_wrapped_key", ex));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(_payload);
        }
    }

    /// <summary>
    /// Marks the provider disposed; later calls throw ObjectDisposedException, with the plaintext
    /// zeroed. Never blocks. A key file's native session is left to the library, which wipes it
    /// after its idle timeout, when the file changes, or at process exit. A native ephemeral key's
    /// session is released, and its payload zeroed, as soon as calls already in flight finish.
    /// Safe to call more than once.
    /// </summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
            Exit();
    }

    /// <inheritdoc cref="Dispose"/>
    public ValueTask DisposeAsync()
    {
        Dispose();
        return ValueTask.CompletedTask;
    }
}
