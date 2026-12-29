using System.Buffers;
using System.Text;
using HkdfGuard.Abstractions;
using HkdfGuard.Diagnostics;
using HkdfGuard.Internal;

namespace HkdfGuard.DataEncryptionKey.Protector;

/// <summary>
/// Default IDataProtector. Internal: only KeyRing (KeyRing.CreateProtector) can construct one, so
/// callers only ever see it as an IDataProtector - guaranteeing every instance is actually bound
/// to a real KeyRing rather than constructed loose. name is UTF8-encoded once into _aad and used
/// for every Encrypt/Decrypt, so a value protected under one name/purpose fails to decrypt under
/// another. Encrypt resolves keyRing.GetCurrent() fresh on every call rather than capturing a
/// version once at construction, so it always protects new data with whatever the ring's latest
/// rotation is; Decrypt instead resolves whichever version the formatted ciphertext itself
/// names, so old versions stay readable regardless.
/// </summary>
internal sealed class DataProtector(
    string name,
    KeyRing keyRing,
    IEncryptedFormatProvider formatProvider) : IDataProtector
{
    // Strict: an unpaired surrogate throws (an ArgumentException, from KeyRing.CreateProtector)
    // rather than encoding as U+FFFD, which would give two different names the same AAD.
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private readonly byte[] _aad = StrictUtf8.GetBytes(name);

    /// <inheritdoc/>
    public string Encrypt(ReadOnlySpan<char> plaintext)
    {
        using var activity = HkdfGuardTelemetry.DataProtection.ActivitySource.StartActivity(ActivityNames.DataProtection.ProtectorEncrypt);
        if (HkdfGuardTelemetry.DataProtection.EnableSensitiveLogging)
            HkdfGuardTelemetry.DataProtection.LogSensitiveOperation(activity, ActivityNames.DataProtection.ProtectorEncrypt,
                (AttributeNames.Name, name), (AttributeNames.PlaintextLength, plaintext.Length));

        try
        {
            var (version, key) = keyRing.GetCurrent();

            // On the stack, or pinned when too large: never somewhere the GC can copy it.
            var byteCount = Utf8Plaintext.GetPlaintextByteCount(plaintext, nameof(plaintext));
            Span<byte> plaintextBytes = byteCount <= ArrayUtility.MaxStackBytes
                ? stackalloc byte[byteCount]
                : ArrayUtility.AllocatePinned<byte>(byteCount);
            // The value is ciphertext, not secret: on the stack when small, else from the pool.
            var valueLength = key.GetValueBufferLength(byteCount);
            byte[]? rented = null;
            Span<byte> value = valueLength <= ArrayUtility.MaxStackBytes
                ? stackalloc byte[valueLength]
                : (rented = ArrayPool<byte>.Shared.Rent(valueLength));
            try
            {
                Encoding.UTF8.GetBytes(plaintext, plaintextBytes);
                var written = key.Encrypt(plaintextBytes, _aad, value);
                return formatProvider.Format(version, value[..written]);
            }
            finally
            {
                ArrayUtility.ZeroMemory(plaintextBytes);
                value.Clear();
                if (rented is not null)
                    ArrayPool<byte>.Shared.Return(rented);
            }
        }
        catch (Exception ex)
        {
            ComponentTelemetry.RecordException(activity, ex);
            throw;
        }
    }

    /// <inheritdoc/>
    public int Decrypt(ReadOnlySpan<char> encrypted, Span<char> result)
    {
        using var activity = HkdfGuardTelemetry.DataProtection.ActivitySource.StartActivity(ActivityNames.DataProtection.ProtectorDecrypt);
        if (HkdfGuardTelemetry.DataProtection.EnableSensitiveLogging)
            HkdfGuardTelemetry.DataProtection.LogSensitiveOperation(activity, ActivityNames.DataProtection.ProtectorDecrypt,
                (AttributeNames.Name, name), (AttributeNames.EncryptedLength, encrypted.Length));

        try
        {
            // The value is ciphertext, not secret: on the stack when small, else from the pool.
            // It is never longer than the string it came from.
            byte[]? rented = null;
            Span<byte> valueBuffer = encrypted.Length <= ArrayUtility.MaxStackBytes
                ? stackalloc byte[encrypted.Length]
                : (rented = ArrayPool<byte>.Shared.Rent(encrypted.Length));
            try
            {
                var value = valueBuffer[..formatProvider.Parse(encrypted, valueBuffer, out var version)];
                var key = keyRing.Get(version);

                // An upper bound on the decrypted UTF8 byte count, from the value's length. On the
                // stack, or pinned when too large: never somewhere the GC can copy it.
                var maxLength = AeadValue.GetMaxPlaintextLength(value.Length);
                Span<byte> plaintextBytes = maxLength <= ArrayUtility.MaxStackBytes
                    ? stackalloc byte[maxLength]
                    : ArrayUtility.AllocatePinned<byte>(maxLength);
                try
                {
                    var bytesWritten = key.Decrypt(value, _aad, plaintextBytes);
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
            ComponentTelemetry.RecordException(activity, ex);
            throw;
        }
    }

    /// <inheritdoc/>
    public int GetMaxDecryptedLength(ReadOnlySpan<char> encrypted)
        => formatProvider.GetMaxDecryptedLength(encrypted);
}
