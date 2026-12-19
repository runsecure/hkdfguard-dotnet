using HkdfGuard.Abstractions;
using HkdfGuard.Diagnostics;

namespace HkdfGuard.DataEncryptionKey;

/// <summary>
/// An IDataEncryptionKey backed by an ICryptoProvider, which holds the actual key material and
/// performs the AEAD in the value form. This class sizes the value buffer via the provider, trims
/// the result to exactly what was written, and records telemetry for every operation. Owns its
/// provider: Dispose disposes it.
/// <para>
/// It sets no limits of its own. A provider refuses to encrypt once its key has reached its
/// encryption budget or, for a key file or native ephemeral key, the native policy's
/// encrypt_max_age_seconds: Encrypt then throws EncryptionLimitReachedException, and Decrypt keeps
/// working. A ring holding this key as an ephemeral version is told, so it can rotate early (see
/// KeyRing); the call still throws.
/// </para>
/// </summary>
public sealed class DataEncryptionKey : IDataEncryptionKey, IDisposable, IAsyncDisposable
{
    private readonly ICryptoProvider _provider;
    private readonly string _algorithmName;
    private int _disposed;

    /// <param name="provider">Holds the key material and performs the AEAD; owned from here on</param>
    public DataEncryptionKey(ICryptoProvider provider)
    {
        ArgumentNullException.ThrowIfNull(provider);
        _provider = provider;
        Algorithm = provider.Algorithm;
        _algorithmName = Algorithm.ToString();
    }

    /// <inheritdoc/>
    public AeadAlgorithm Algorithm { get; }

    /// <summary>
    /// Told when Encrypt fails with EncryptionLimitReachedException. Set by the KeyRing on its
    /// ephemeral keys only, so key files never rotate early. Run quietly: whatever it throws, the
    /// caller sees the original exception.
    /// </summary>
    internal Action<EncryptionLimitReachedException>? EncryptionLimitReached { get; set; }

    /// <inheritdoc/>
    public byte[] Encrypt(Span<byte> plaintext)
        => Encrypt(plaintext, ReadOnlySpan<byte>.Empty);

    /// <inheritdoc/>
    public byte[] Encrypt(Span<byte> plaintext, ReadOnlySpan<byte> aad)
    {
        byte[] buffer;
        try
        {
            buffer = new byte[_provider.GetValueBufferLength(plaintext.Length)];
        }
        catch
        {
            ArrayUtility.ZeroMemory(plaintext);
            throw;
        }

        var written = Encrypt(plaintext, aad, buffer);

        // A provider that needs working room past the value (the native NUL) over-allocates by it.
        return written == buffer.Length ? buffer : buffer[..written];
    }

    /// <inheritdoc/>
    public int Encrypt(Span<byte> plaintext, ReadOnlySpan<byte> aad, Span<byte> value)
    {
        System.Diagnostics.Activity? activity = null;
        try
        {
            activity = HkdfGuardTelemetry.DataProtection.ActivitySource.StartActivity(ActivityNames.DataProtection.KeyWrappedKeyEncrypt);
            activity?.SetTag(AttributeNames.Algorithm, _algorithmName);
            if (HkdfGuardTelemetry.DataProtection.EnableSensitiveLogging)
                HkdfGuardTelemetry.DataProtection.LogSensitiveOperation(activity, ActivityNames.DataProtection.KeyWrappedKeyEncrypt,
                    (AttributeNames.PlaintextLength, plaintext.Length), (AttributeNames.AadLength, aad.Length));

            return _provider.Encrypt(plaintext, aad, value);
        }
        catch (Exception ex)
        {
            // The provider zeroes plaintext on every path it reaches; this covers a telemetry
            // listener that threw before it was called.
            ArrayUtility.ZeroMemory(plaintext);
            ComponentTelemetry.RecordException(activity, ex);
            if (ex is EncryptionLimitReachedException limit)
                ReportLimitQuietly(limit);
            throw;
        }
        finally
        {
            activity?.Dispose();
        }
    }

    private void ReportLimitQuietly(EncryptionLimitReachedException limit)
    {
        try
        {
            EncryptionLimitReached?.Invoke(limit);
        }
        catch
        {
            // Deliberately ignored: the caller must see why its Encrypt failed, not this.
        }
    }

    /// <inheritdoc/>
    public int GetValueBufferLength(int plaintextLength) => _provider.GetValueBufferLength(plaintextLength);

    /// <inheritdoc/>
    public int Decrypt(ReadOnlySpan<byte> value, Span<byte> result)
        => Decrypt(value, ReadOnlySpan<byte>.Empty, result);

    /// <inheritdoc/>
    public int Decrypt(ReadOnlySpan<byte> value, ReadOnlySpan<byte> aad, Span<byte> result)
    {
        using var activity = HkdfGuardTelemetry.DataProtection.ActivitySource.StartActivity(ActivityNames.DataProtection.KeyWrappedKeyDecrypt);
        activity?.SetTag(AttributeNames.Algorithm, _algorithmName);
        if (HkdfGuardTelemetry.DataProtection.EnableSensitiveLogging)
            HkdfGuardTelemetry.DataProtection.LogSensitiveOperation(activity, ActivityNames.DataProtection.KeyWrappedKeyDecrypt,
                (AttributeNames.ValueLength, value.Length), (AttributeNames.AadLength, aad.Length));

        try
        {
            return _provider.Decrypt(value, aad, result);
        }
        catch (Exception ex)
        {
            ComponentTelemetry.RecordException(activity, ex);
            throw;
        }
    }

    /// <summary>Disposes the underlying provider, awaiting its shutdown. Safe to call more than once.</summary>
    public ValueTask DisposeAsync()
        => Interlocked.Exchange(ref _disposed, 1) == 0 ? _provider.DisposeAsync() : ValueTask.CompletedTask;

    /// <summary>Disposes the underlying provider. Safe to call more than once.</summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
            _provider.Dispose();
    }
}
