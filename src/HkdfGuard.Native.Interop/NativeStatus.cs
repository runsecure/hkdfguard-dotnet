namespace HkdfGuard.Native.Interop;

/// <summary>
/// Every HKDFGUARD_OK / HKDFGUARD_ERR_* code, by the shared header's numbers, which every
/// platform's library uses number for number; plus <see cref="NotSupported"/>, which is .NET's own.
/// A platform band (-64.., -80.., -96..) refines one of the common codes.
/// </summary>
public enum NativeStatus
{
    /// <summary>HKDFGUARD_OK.</summary>
    Ok = 0,

    // General (-1..-7)
    InvalidArgument = -1,
    BufferTooSmall = -2,
    ProviderUnavailable = -3,
    ProviderError = -4,
    CryptoError = -5,
    InternalError = -6,

    // Service name and policy (-8..-9)
    InvalidServiceName = -8,
    PolicyInvalid = -9,

    // Wrapped payload (-10..-15)
    PayloadMalformed = -10,
    PayloadAuthFailed = -11,
    PayloadUnsupported = -12,
    /// <summary>Windows only: a payload version this host's policy doesn't use.</summary>
    PayloadVersionRefused = -13,

    // KEK and process (-16..-31)
    KekFingerprintMismatch = -16,
    KekNotFound = -17,
    KekAccessDenied = -18,
    KekInvalid = -19,
    ProcessHardeningFailed = -20,

    // Key file (-32..-40)
    FileNotFound = -32,
    FileAccessDenied = -33,
    FileIo = -34,
    FileTooShort = -35,
    FileTooLong = -36,
    FilePlaintextKey = -37,
    FileMalformed = -38,
    FileUntrusted = -39,

    /// <summary>
    /// The file's folder, every symlink resolved, is not beneath a folder the native policy allows
    /// key files in, so the library did not open it. Linux: <c>[key_files] roots</c>, by default
    /// /etc/hkdfguard/keys and /var/lib/hkdfguard/keys. macOS: <c>KeyFileRoots</c>, by default
    /// /Library/Application Support/HkdfGuard/keys, plus ~/.hkdfguard when no policy is installed.
    /// Windows: <c>KeyRootPaths</c>, by default %SystemDrive%\HkdfGuardKeys.
    /// </summary>
    FileOutsideRoots = -40,

    // Platform refinements
    WinGroupInvalid = -64,
    LinuxGroupInvalid = -80,
    MacAccessControlCreationFailed = -96,
    MacKeyGenerationFailed = -97,
    MacKeychainWriteFailed = -98,
    MacKekVerificationFailed = -99,
    MacKeychainReadFailed = -100,

    // Encrypt and decrypt sessions (-112..-127; ADR-0003, ADR-0005)
    SessionSuspended = -112,
    SessionLimitReached = -113,
    EncryptionLimitReached = -114,
    AlgorithmUnsupported = -115,
    CiphertextMalformed = -116,
    CiphertextAuthFailed = -117,
    MemoryProtectionFailed = -118,
    KeyRotationRequired = -119,
    PayloadExpired = -120,

    // Envelope delivery (-128..-143): reason codes of the command-line tool; no function returns them.
    DeliveryUnsupported = -128,
    DeliveryKeyNotFound = -129,
    EnvelopeMalformed = -130,
    EnvelopeWrongService = -131,
    EnvelopeWrongDeliveryKey = -132,
    EnvelopeSignerUntrusted = -133,
    EnvelopeSignatureInvalid = -134,
    EnvelopeExpired = -135,
    EnvelopeReplayed = -136,
    EnvelopeAuthFailed = -137,
    SignedDeliveryRequired = -138,

    /// <summary>
    /// .NET only: the loaded library lacks the function group this call needs (see
    /// <see cref="NativeCapabilities"/>). Returned without calling native code.
    /// </summary>
    NotSupported = int.MinValue,
}
