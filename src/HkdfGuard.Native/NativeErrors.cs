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

    // Which folders are allowed differs by platform; the library's description, in the detail that
    // follows, names this platform's setting and defaults.
    internal const string OutsideRootsAdvice =
        "The file is not beneath a folder the native policy allows key files in; move it beneath one, or add its folder to the policy.";

    /// <summary>
    /// What fixes MemoryProtectionFailed on Windows when SessionUseVbsEnclave is not set: the
    /// library locks 28 KiB per session (4 KiB more once per process) with VirtualLock, which the
    /// process's minimum working set limits, and leaves raising it to the host.
    /// </summary>
    internal const string WindowsWorkingSetAdvice =
        " On Windows this usually means the process's minimum working set is too small for the sessions it holds: before the first session, call NativeLockedMemory.Reserve with the most key-file and wrapped-key sessions held at once (SessionMaxSessions and SessionMaxWrappedSessions at most), or raise Process.MaxWorkingSet and then Process.MinWorkingSet by 4 KiB plus 28 KiB per session.";

    /// <summary>
    /// A native policy setting as this platform's policy spells it: Linux's policy.toml
    /// (<paramref name="linux"/>), the macOS policy (<paramref name="macOs"/>), or the Windows
    /// HKLM\Software\Policies\HkdfGuard values (<paramref name="windows"/>, where they differ from macOS').
    /// </summary>
    internal static string PolicySetting(string linux, string macOs, string? windows = null)
        => OperatingSystem.IsLinux() ? linux
            : OperatingSystem.IsWindows() ? windows ?? macOs
            : macOs;

    internal static Exception Map(NativeStatus status, Phase phase, NativeKeyIdentity key, INativeAead native)
    {
        var open = phase == Phase.Open;
        var detail = Detail(status, native);
        var file = key.SecretName is null ? "key file" : "protected-secret file";

        // A file status during an operation comes from a reopen: wrapped, so code that catches
        // CryptographicException around Encrypt keeps working.
        Exception FileError(Exception fileException)
            => open ? fileException : new CryptographicException($"{key} could not be reopened. {fileException.Message}", fileException);

        switch (status)
        {
            case NativeStatus.FileNotFound:
                return FileError(new FileNotFoundException($"{key}: the {file} was not found. {detail}", key.KeyFilePath));
            case NativeStatus.FileAccessDenied:
            case NativeStatus.FileUntrusted:
                return FileError(new UnauthorizedAccessException($"{key}: the {file} was refused. {detail}"));
            case NativeStatus.FileOutsideRoots:
                return FileError(new UnauthorizedAccessException($"{key}: {OutsideRootsAdvice} {detail}"));
            case NativeStatus.FileTooShort:
            case NativeStatus.FileTooLong:
            case NativeStatus.FilePlaintextKey:
            case NativeStatus.FileMalformed:
                return FileError(new InvalidDataException($"{key}: the {file} is not a valid {file}. {detail}"));
            case NativeStatus.FileIo:
                return FileError(new IOException($"{key}: the {file} could not be read. {detail}"));

            case NativeStatus.SessionSuspended:
                return new CryptographicException(
                    $"Key access is suspended: the native library could not refresh {key} and its policy fails closed; see the native audit log. {detail}");
            case NativeStatus.SessionLimitReached:
                var limit = key.KeyFilePath is null
                    ? PolicySetting("[session] max_wrapped_sessions", "SessionMaxWrappedSessions")
                    : PolicySetting("[session] max_sessions", "SessionMaxSessions");
                return new CryptographicException(
                    $"{key}: the native policy's {limit} is reached, so no session could be opened for it. {detail}");
            case NativeStatus.EncryptionLimitReached:
                return new EncryptionLimitReachedException($"{key} has reached its encryption limit; values under it still decrypt. {detail}");
            case NativeStatus.KeyRotationRequired:
                return new EncryptionLimitReachedException(
                    $"{key} has passed the native policy's {PolicySetting("[payloads] encrypt_max_age_seconds", "PayloadEncryptMaxAgeSeconds")} and no longer encrypts; values under it still decrypt. {detail}");
            case NativeStatus.PayloadExpired:
                return new CryptographicException(
                    $"{key} has passed the native policy's {PolicySetting("[payloads] max_age_seconds", "PayloadMaxAgeSeconds")}, or its DEK is dated in the future. {detail}");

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
                    $"{key}: the native library could not protect the key's memory, as the policy's {PolicySetting("require_locked_memory / use_secretmem", "SessionRequireLockedMemory", "SessionRequireLockedMemory / SessionUseVbsEnclave")} demand.{(OperatingSystem.IsWindows() ? WindowsWorkingSetAdvice : "")} {detail}");

            case NativeStatus.NotSupported:
                return new PlatformNotSupportedException($"{key}: the installed native library lacks the functions this needs. {detail}");
            case NativeStatus.InvalidArgument:
            case NativeStatus.BufferTooSmall:
                return new CryptographicException($"{key}: the native library refused the call's arguments; this is a bug in the binding. {detail}");
            default:
                return new CryptographicException($"{key}: the native library failed. {detail}");
        }
    }

    /// <summary>
    /// NativeSecretSource.Decrypt's column of §11: a file status unwrapped, as when a key file is
    /// opened, and a failed authentication explained for a secret.
    /// </summary>
    internal static Exception MapSecret(NativeStatus status, NativeKeyIdentity secret, INativeAead native)
        => status == NativeStatus.PayloadAuthFailed
            ? new CryptographicException(
                $"{secret}: the secret could not be unwrapped - wrong service or secret name, or the file was altered. {Detail(status, native)}")
            : Map(status, Phase.Open, secret, native);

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

/// <summary>
/// What every message names: the service, and the key file, "native ephemeral key", or the
/// protected-secret file and its secret's name.
/// </summary>
internal sealed record NativeKeyIdentity(string ServiceName, string? KeyFilePath, AeadAlgorithm Algorithm, string? SecretName = null)
{
    /// <summary>A protected-secret file (hkdfguard protect): it has no algorithm.</summary>
    public static NativeKeyIdentity ForSecret(string serviceName, string path, string secretName)
        => new(serviceName, path, default, secretName);

    public override string ToString()
        => SecretName is not null ? $"Protected-secret file '{KeyFilePath}' (secret '{SecretName}') of service '{ServiceName}'"
            : KeyFilePath is null ? $"The native ephemeral key of service '{ServiceName}'"
            : $"Key file '{KeyFilePath}' of service '{ServiceName}'";
}
