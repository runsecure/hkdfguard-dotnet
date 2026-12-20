using Microsoft.Extensions.Logging;

namespace HkdfGuard.Diagnostics;

/// <summary>
/// Source-generated ILogger extension methods, shared by every component that chooses to accept
/// an optional ILogger (e.g. ProtectedCache's constructor). Mirrors LogSensitiveOperation/
/// RecordException's gating: SensitiveOperationLogged is only worth calling when
/// ComponentTelemetry.EnableSensitiveLogging is set, while OperationFailed is unconditional -
/// failures are always worth logging.
/// </summary>
public static partial class HkdfGuardLoggerExtensions
{
    [LoggerMessage(EventId = 1, Level = LogLevel.Debug, Message = "{OperationName} completed for {Name}.")]
    public static partial void SensitiveOperationLogged(this ILogger logger, string operationName, string? name);

    [LoggerMessage(EventId = 2, Level = LogLevel.Error, Message = "{OperationName} failed.")]
    public static partial void OperationFailed(this ILogger logger, string operationName, Exception exception);

    // Event IDs 3-5 (the refresh loop's KeyRefreshFailed, KeyAccessSuspended, KeyAccessResumed)
    // and 11-13 (the key-file age entries) were removed with what logged them; they are not reused.

    /// <summary>A rotation (scheduled or early) added a fresh ephemeral key, which is now the current version.</summary>
    [LoggerMessage(EventId = 6, Level = LogLevel.Information,
        Message = "Ephemeral key rotated: version {KeyVersion} is now current.")]
    public static partial void EphemeralKeyRotated(this ILogger logger, int keyVersion);

    /// <summary>
    /// A rotation (scheduled or early) could not add a new key; the current version stays in use and
    /// the next interval, or the next refused encrypt, tries again.
    /// </summary>
    [LoggerMessage(EventId = 7, Level = LogLevel.Error,
        Message = "Ephemeral key rotation failed; version {KeyVersion} stays current until the next attempt.")]
    public static partial void EphemeralKeyRotationFailed(this ILogger logger, int keyVersion, Exception exception);

    /// <summary>
    /// A superseded ephemeral key's retention ran out: it has been removed from the ring and
    /// disposed, so values encrypted under it can no longer be decrypted.
    /// </summary>
    [LoggerMessage(EventId = 8, Level = LogLevel.Information,
        Message = "Ephemeral key retired: version {KeyVersion} has been removed and its key zeroed; values encrypted under it no longer decrypt.")]
    public static partial void EphemeralKeyRetired(this ILogger logger, int keyVersion);

    /// <summary>
    /// A managed key has performed enough encryptions to cross the warning threshold of its
    /// encryption budget; once it reaches the limit it refuses to encrypt, so rotate it before then.
    /// </summary>
    [LoggerMessage(EventId = 10, Level = LogLevel.Warning,
        Message = "This key has performed {EncryptionCount} encryptions of its {EncryptionLimit} limit; rotate it before the limit, when it stops encrypting.")]
    public static partial void EncryptionBudgetWarning(this ILogger logger, long encryptionCount, long encryptionLimit);

    /// <summary>A retired ephemeral key was removed from the ring but disposing it threw.</summary>
    [LoggerMessage(EventId = 9, Level = LogLevel.Error,
        Message = "Ephemeral key version {KeyVersion} was removed from the ring, but disposing it failed.")]
    public static partial void EphemeralKeyRetirementFailed(this ILogger logger, int keyVersion, Exception exception);

    /// <summary>
    /// The current ephemeral key refused to encrypt - its encryption budget or the native policy's
    /// encrypt_max_age_seconds ran out - so an early rotation has started, ahead of the schedule.
    /// EphemeralKeyRotated or EphemeralKeyRotationFailed follows.
    /// </summary>
    [LoggerMessage(EventId = 14, Level = LogLevel.Information,
        Message = "Early ephemeral key rotation started: version {KeyVersion} can no longer encrypt ({Reason}).")]
    public static partial void EphemeralKeyRotationStarted(this ILogger logger, int keyVersion, string reason);

    // Events 15-19: a native key's state, logged by HkdfGuard.Native's NativeCryptoProvider - once
    // per change, never per call. The native library audits each of these too (native §10).

    /// <summary>
    /// The native library suspended access to a key: it could not refresh it and its policy fails
    /// closed. Every call fails until a refresh succeeds.
    /// </summary>
    [LoggerMessage(EventId = 15, Level = LogLevel.Critical,
        Message = "Key access suspended for {Key}: the native library could not refresh it and its policy fails closed. Calls fail until a refresh succeeds; see the native audit log.")]
    public static partial void NativeKeyAccessSuspended(this ILogger logger, string key);

    /// <summary>A call under a key the native library had suspended succeeded again.</summary>
    [LoggerMessage(EventId = 16, Level = LogLevel.Information,
        Message = "Key access resumed for {Key}.")]
    public static partial void NativeKeyAccessResumed(this ILogger logger, string key);

    /// <summary>A native key reached its encryption budget: it no longer encrypts, and still decrypts.</summary>
    [LoggerMessage(EventId = 17, Level = LogLevel.Error,
        Message = "{Key} has reached its encryption limit: it no longer encrypts; values under it still decrypt.")]
    public static partial void NativeEncryptionLimitReached(this ILogger logger, string key);

    /// <summary>
    /// A native key reached the policy's [payloads] encrypt_max_age_seconds: it no longer encrypts,
    /// and still decrypts.
    /// </summary>
    [LoggerMessage(EventId = 18, Level = LogLevel.Critical,
        Message = "{Key} has passed the native policy's encrypt_max_age_seconds and no longer encrypts; values under it still decrypt. {Remedy}")]
    public static partial void NativeKeyRotationRequired(this ILogger logger, string key, string remedy);

    /// <summary>
    /// A native key is past the policy's [payloads] max_age_seconds, or dated in the future: it
    /// neither encrypts nor decrypts.
    /// </summary>
    [LoggerMessage(EventId = 19, Level = LogLevel.Critical,
        Message = "{Key} has passed the native policy's max_age_seconds, or its DEK is dated in the future: it no longer encrypts or decrypts.")]
    public static partial void NativePayloadExpired(this ILogger logger, string key);
}
