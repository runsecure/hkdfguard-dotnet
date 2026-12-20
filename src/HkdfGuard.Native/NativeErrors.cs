using System.Security.Cryptography;
using HkdfGuard.Abstractions;
using HkdfGuard.Native.Interop;

namespace HkdfGuard.Native;

/// <summary>
/// Turns a native status into the exception spec §11 gives it. Every message names the service
/// and the key (its file, or "native ephemeral key"), and adds the library's own description. No
/// message carries plaintext, AAD, a value, a payload or a secret.
/// </summary>
internal static class NativeErrors
{
    internal enum Phase
    {
        /// <summary>OpenKeyFileAsync or CreateNativeEphemeralAsync: the session-opening probe.</summary>
        Open,
        Encrypt,
        Decrypt,
    }

    internal const string OutsideRootsAdvice =
        "The file is not beneath a folder the native policy allows key files in ([key_files] roots; by default /etc/hkdfguard/keys and /var/lib/hkdfguard/keys); move it there, or list its folder in the policy.";

    internal static Exception Map(NativeStatus status, Phase phase, NativeKeyIdentity key, INativeAead native)
    {
        var open = phase == Phase.Open;
        var detail = Detail(status, native);

        // A file status during an operation comes from a reopen: wrapped, so code that catches
        // CryptographicException around Encrypt keeps working.
        Exception FileError(Exception fileException)
            => open ? fileException : new CryptographicException($"{key} could not be reopened. {fileException.Message}", fileException);

        switch (status)
        {
            case NativeStatus.FileNotFound:
                return FileError(new FileNotFoundException($"{key}: the key file was not found. {detail}", key.KeyFilePath));
            case NativeStatus.FileAccessDenied:
            case NativeStatus.FileUntrusted:
                return FileError(new UnauthorizedAccessException($"{key}: the key file was refused. {detail}"));
            case NativeStatus.FileOutsideRoots:
                return FileError(new UnauthorizedAccessException($"{key}: {OutsideRootsAdvice} {detail}"));
            case NativeStatus.FileTooShort:
            case NativeStatus.FileTooLong:
            case NativeStatus.FilePlaintextKey:
            case NativeStatus.FileMalformed:
                return FileError(new InvalidDataException($"{key}: the key file is not a valid key file. {detail}"));
            case NativeStatus.FileIo:
                return FileError(new IOException($"{key}: the key file could not be read. {detail}"));

            case NativeStatus.SessionSuspended:
                return new CryptographicException(
                    $"Key access is suspended: the native library could not refresh {key} and its policy fails closed; see the native audit log. {detail}");
            case NativeStatus.SessionLimitReached:
                var limit = key.KeyFilePath is null ? "max_wrapped_sessions" : "max_sessions";
                return new CryptographicException(
                    $"{key}: the native policy's [session] {limit} is reached, so no session could be opened for it. {detail}");
            case NativeStatus.EncryptionLimitReached:
                return new EncryptionLimitReachedException($"{key} has reached its encryption limit; values under it still decrypt. {detail}");
            case NativeStatus.KeyRotationRequired:
                return new EncryptionLimitReachedException(
                    $"{key} has passed the native policy's [payloads] encrypt_max_age_seconds and no longer encrypts; values under it still decrypt. {detail}");
            case NativeStatus.PayloadExpired:
                return new CryptographicException(
                    $"{key} has passed the native policy's [payloads] max_age_seconds, or its DEK is dated in the future. {detail}");

            case NativeStatus.AlgorithmUnsupported:
                return open
                    ? new PlatformNotSupportedException($"{key}: the native library can't use {key.Algorithm}. {detail}")
                    : new CryptographicException($"{key}: the native library can't use {key.Algorithm}. {detail}");
            case NativeStatus.CiphertextMalformed:
                return new CryptographicException($"{key}: the native library refused a value as malformed; this is a bug. {detail}");
            case NativeStatus.CiphertextAuthFailed:
                return new AuthenticationTagMismatchException(
                    $"{key}: the value was altered, its AAD differs, or it was encrypted under another algorithm or DEK than this key's ({key.Algorithm}).");

            case NativeStatus.PayloadAuthFailed:
                return new CryptographicException($"{key}: the wrapped DEK failed authentication under the service's KEK. {detail}");
            case NativeStatus.PayloadMalformed:
            case NativeStatus.PayloadUnsupported:
            case NativeStatus.KekFingerprintMismatch:
                return new CryptographicException($"{key}: the native library refused the wrapped DEK. {detail}");
            case NativeStatus.KekNotFound:
                return new CryptographicException($"{key}: no KEK is provisioned for service '{key.ServiceName}' (hkdfguard provision). {detail}");
            case NativeStatus.KekAccessDenied:
                return new CryptographicException($"{key}: this identity may not use the KEK of service '{key.ServiceName}'. {detail}");
            case NativeStatus.MemoryProtectionFailed:
                return new CryptographicException(
                    $"{key}: the native library could not protect the key's memory, as the policy's require_locked_memory / use_secretmem demand. {detail}");

            case NativeStatus.NotSupported:
                return new PlatformNotSupportedException($"{key}: the installed native library lacks the functions this needs. {detail}");
            case NativeStatus.InvalidArgument:
            case NativeStatus.BufferTooSmall:
                return new CryptographicException($"{key}: the native library refused the call's arguments; this is a bug in the binding. {detail}");
            default:
                return new CryptographicException($"{key}: the native library failed. {detail}");
        }
    }

    private static string Detail(NativeStatus status, INativeAead native)
    {
        string? description;
        try
        {
            description = native.Describe(status);
        }
        catch
        {
            description = null;
        }

        var code = $"(native status {status}, {(int)status})";
        return description is null ? code : $"{description} {code}";
    }
}

/// <summary>What every message names: the service, and the key file or "native ephemeral key".</summary>
internal sealed record NativeKeyIdentity(string ServiceName, string? KeyFilePath, AeadAlgorithm Algorithm)
{
    public override string ToString()
        => KeyFilePath is null
            ? $"The native ephemeral key of service '{ServiceName}'"
            : $"Key file '{KeyFilePath}' of service '{ServiceName}'";
}
