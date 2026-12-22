using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using HkdfGuard.Abstractions;

namespace HkdfGuard.Native.Interop.Internal;

/// <summary>
/// The rules every call follows, around an <see cref="INativeApi"/>:
/// <list type="bullet">
/// <item>Arguments the header calls invalid - a null string, one with a NUL or an unpaired
/// surrogate, an output that overlaps an input - are refused with an ArgumentException before any
/// native call.</item>
/// <item>A call into a group the library lacks returns <see cref="NativeStatus.NotSupported"/>
/// without calling native code.</item>
/// <item>The capacity passed is the output span's length, and the written count comes back. A
/// count outside 0..capacity on <see cref="NativeStatus.Ok"/> breaks the native contract: the
/// output is zeroed and a CryptographicException thrown.</item>
/// <item>Nothing here copies plaintext or a secret: callers own those buffers.</item>
/// </list>
/// </summary>
internal sealed class NativeBinding(INativeApi api)
{
    // Strict: an unpaired surrogate throws rather than becoming U+FFFD, which would let two
    // different .NET strings name the same service, path or secret.
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    // Service names are at most 128 bytes and secret names 64; most paths fit too.
    private const int StackStringBytes = 256;

    public NativeCapabilities Capabilities => api.Capabilities;

    public NativeStatus Encrypt(string service, string keyFilePath, AeadAlgorithm algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> plaintext, Span<byte> value, out int written)
    {
        RefuseOverlap(value, aad, plaintext, nameof(value));
        using var s = Utf8Z.Encode(service, nameof(service), stackalloc byte[StackStringBytes]);
        using var p = Utf8Z.Encode(keyFilePath, nameof(keyFilePath), stackalloc byte[StackStringBytes]);
        if (!Has(NativeCapabilities.Aead, out written))
            return NativeStatus.NotSupported;

        var outLen = value.Length;
        var status = api.Encrypt(s.Span, p.Span, (int)algorithm, aad, plaintext, value, ref outLen);
        return Complete(status, outLen, value, "hkdfguard_encrypt", out written);
    }

    public NativeStatus Decrypt(string service, string keyFilePath, AeadAlgorithm algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> value, Span<byte> plaintext, out int written)
    {
        RefuseOverlap(plaintext, aad, value, nameof(plaintext));
        using var s = Utf8Z.Encode(service, nameof(service), stackalloc byte[StackStringBytes]);
        using var p = Utf8Z.Encode(keyFilePath, nameof(keyFilePath), stackalloc byte[StackStringBytes]);
        if (!Has(NativeCapabilities.Aead, out written))
            return NativeStatus.NotSupported;

        var outLen = plaintext.Length;
        var status = api.Decrypt(s.Span, p.Span, (int)algorithm, aad, value, plaintext, ref outLen);
        return Complete(status, outLen, plaintext, "hkdfguard_decrypt", out written);
    }

    public NativeStatus GenerateAndWrapDek(string service, Span<byte> payload, out int written)
    {
        using var s = Utf8Z.Encode(service, nameof(service), stackalloc byte[StackStringBytes]);
        if (!Has(NativeCapabilities.Wrapped, out written))
            return NativeStatus.NotSupported;

        var outLen = payload.Length;
        var status = api.GenerateAndWrapDek(s.Span, payload, ref outLen);
        return Complete(status, outLen, payload, "hkdfguard_generate_and_wrap_dek", out written);
    }

    public NativeStatus EncryptWrapped(string service, ReadOnlySpan<byte> payload, AeadAlgorithm algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> plaintext, Span<byte> value, out int written)
    {
        RefuseOverlap(value, aad, plaintext, nameof(value));
        RefuseOverlap(value, payload, default, nameof(value));
        using var s = Utf8Z.Encode(service, nameof(service), stackalloc byte[StackStringBytes]);
        if (!Has(NativeCapabilities.Wrapped, out written))
            return NativeStatus.NotSupported;

        var outLen = value.Length;
        var status = api.EncryptWrapped(s.Span, payload, (int)algorithm, aad, plaintext, value, ref outLen);
        return Complete(status, outLen, value, "hkdfguard_encrypt_wrapped", out written);
    }

    public NativeStatus DecryptWrapped(string service, ReadOnlySpan<byte> payload, AeadAlgorithm algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> value, Span<byte> plaintext, out int written)
    {
        RefuseOverlap(plaintext, aad, value, nameof(plaintext));
        RefuseOverlap(plaintext, payload, default, nameof(plaintext));
        using var s = Utf8Z.Encode(service, nameof(service), stackalloc byte[StackStringBytes]);
        if (!Has(NativeCapabilities.Wrapped, out written))
            return NativeStatus.NotSupported;

        var outLen = plaintext.Length;
        var status = api.DecryptWrapped(s.Span, payload, (int)algorithm, aad, value, plaintext, ref outLen);
        return Complete(status, outLen, plaintext, "hkdfguard_decrypt_wrapped", out written);
    }

    public NativeStatus ReleaseWrappedKey(string service, ReadOnlySpan<byte> payload)
    {
        using var s = Utf8Z.Encode(service, nameof(service), stackalloc byte[StackStringBytes]);
        return Has(NativeCapabilities.Wrapped, out _)
            ? (NativeStatus)api.WrappedKeyRelease(s.Span, payload)
            : NativeStatus.NotSupported;
    }

    public NativeStatus OpenSecretFile(string path, Span<byte> wrapped, out int written)
    {
        using var p = Utf8Z.Encode(path, nameof(path), stackalloc byte[StackStringBytes]);
        if (!Has(NativeCapabilities.Secrets, out written))
            return NativeStatus.NotSupported;

        var outLen = wrapped.Length;
        var status = api.OpenSecretFile(p.Span, wrapped, ref outLen);
        return Complete(status, outLen, wrapped, "hkdfguard_open_secret_file", out written);
    }

    public NativeStatus UnwrapSecret(string service, string secretName, ReadOnlySpan<byte> wrapped,
        Span<byte> secret, out int written)
    {
        RefuseOverlap(secret, wrapped, default, nameof(secret));
        using var s = Utf8Z.Encode(service, nameof(service), stackalloc byte[StackStringBytes]);
        using var n = Utf8Z.Encode(secretName, nameof(secretName), stackalloc byte[StackStringBytes]);
        if (!Has(NativeCapabilities.Secrets, out written))
            return NativeStatus.NotSupported;

        var outLen = secret.Length;
        var status = api.UnwrapSecret(s.Span, n.Span, wrapped, secret, ref outLen);
        return Complete(status, outLen, secret, "hkdfguard_unwrap_secret", out written);
    }

    public NativeStatus HardenProcess(uint flags)
        => Has(NativeCapabilities.Hardening, out _) ? (NativeStatus)api.HardenProcess(flags) : NativeStatus.NotSupported;

    private bool Has(NativeCapabilities group, out int written)
    {
        written = 0;
        return (api.Capabilities & group) == group;
    }

    /// <summary>
    /// Copies the written count back and, on Ok, holds the native side to its contract: a count
    /// outside 0..capacity zeroes the output (it may hold part of a key or plaintext) and throws.
    /// </summary>
    private static NativeStatus Complete(int status, int outLen, Span<byte> output, string function, out int written)
    {
        written = outLen;
        // The header promises an untouched output on failure; it is cleared here regardless, so a
        // library that broke that promise mid-decrypt can't leave plaintext in the caller's buffer.
        if (status != (int)NativeStatus.Ok)
            CryptographicOperations.ZeroMemory(output);

        if (status == (int)NativeStatus.Ok && (outLen < 0 || outLen > output.Length))
        {
            CryptographicOperations.ZeroMemory(output);
            written = 0;
            throw new CryptographicException(
                $"{function} reported {outLen} bytes written into a {output.Length}-byte buffer; the result was discarded.");
        }

        return (NativeStatus)status;
    }

    /// <summary>The header refuses an output that overlaps an input; refused here before the call.</summary>
    private static void RefuseOverlap(ReadOnlySpan<byte> output, ReadOnlySpan<byte> first, ReadOnlySpan<byte> second, string paramName)
    {
        if (output.IsEmpty)
            return;
        if ((!first.IsEmpty && output.Overlaps(first)) || (!second.IsEmpty && output.Overlaps(second)))
            throw new ArgumentException("The output buffer must not overlap an input buffer.", paramName);
    }

    /// <summary>A string as NUL-terminated UTF-8, in caller-supplied stack space when it fits.</summary>
    private ref struct Utf8Z
    {
        private byte[]? _rented;

        public ReadOnlySpan<byte> Span { get; private set; }

        public static Utf8Z Encode(string value, string paramName, Span<byte> scratch)
        {
            ArgumentNullException.ThrowIfNull(value, paramName);
            // The native side reads a C string: it would see only what comes before a NUL, while
            // every message here named the whole string.
            if (value.Contains('\0'))
                throw new ArgumentException("The string contains a NUL character.", paramName);

            int length;
            try
            {
                length = StrictUtf8.GetByteCount(value);
            }
            catch (EncoderFallbackException ex)
            {
                throw new ArgumentException("The string is not valid UTF-16 (it has an unpaired surrogate).", paramName, ex);
            }

            var result = new Utf8Z();
            Span<byte> buffer = length + 1 <= scratch.Length
                ? scratch
                : result._rented = ArrayPool<byte>.Shared.Rent(length + 1);
            StrictUtf8.GetBytes(value, buffer);
            buffer[length] = 0;
            result.Span = buffer[..(length + 1)];
            return result;
        }

        public void Dispose()
        {
            if (_rented is not null)
                ArrayPool<byte>.Shared.Return(_rented);
            _rented = null;
        }
    }
}
