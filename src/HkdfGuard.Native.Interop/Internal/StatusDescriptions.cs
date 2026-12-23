using System.Runtime.InteropServices;

namespace HkdfGuard.Native.Interop.Internal;

/// <summary>
/// What a status means, for error messages. The meanings are shared by every platform; each
/// platform adds what to do about some codes there (which group grants access to a KEK, where the
/// policy lives), and falls back to the shared text for the rest.
/// </summary>
internal static class StatusDescriptions
{
    /// <summary>The description for <paramref name="status"/> on the current platform, or null for an unknown code.</summary>
    public static string? Describe(NativeStatus status) => Describe(status, RuntimeInformation.IsOSPlatform);

    internal static string? Describe(NativeStatus status, Func<OSPlatform, bool> isPlatform)
    {
        var specific = isPlatform(OSPlatform.Windows) ? Windows(status)
            : isPlatform(OSPlatform.Linux) ? Linux(status)
            : isPlatform(OSPlatform.OSX) ? MacOs(status)
            : null;
        return specific ?? Common(status);
    }

    internal static string? Common(NativeStatus status) => status switch
    {
        NativeStatus.InvalidArgument => "invalid argument: a null pointer, a bad length, a negative buffer capacity, an overlapping output, or a bad path",
        NativeStatus.BufferTooSmall => "the output buffer is too small for the result",
        NativeStatus.ProviderUnavailable => "no key storage provider could be used at all",
        NativeStatus.ProviderError => "the KEK provider or key could not be opened or created",
        NativeStatus.CryptoError => "a cryptographic operation failed for a reason other than authentication",
        NativeStatus.InternalError => "an unexpected internal failure in the native library",
        NativeStatus.InvalidServiceName => "the service name is null, empty, too long, or has a character other than an ASCII letter, digit or '.'",
        NativeStatus.PolicyInvalid => "the machine's HkdfGuard policy is invalid",
        NativeStatus.PayloadMalformed => "the wrapped payload is not a valid wrapped key; one written by an hkdfguard build before 0.9.4's payload change must be wrapped again",
        NativeStatus.PayloadAuthFailed => "authentication failed: the wrapped payload was altered, or wrapped for another service or secret name",
        NativeStatus.PayloadUnsupported => "the wrapped payload's version or suite is not one this native library understands",
        NativeStatus.PayloadVersionRefused => "the wrapped payload's version is one this native library understands, but this host's policy does not use",
        NativeStatus.KekFingerprintMismatch => "the payload was wrapped under a different KEK than this service's current one",
        NativeStatus.KekNotFound => "no KEK is provisioned for this service; run hkdfguard provision",
        NativeStatus.KekAccessDenied => "the KEK exists, but this account is not authorized to use it",
        NativeStatus.KekInvalid => "the existing KEK is unusable as found",
        NativeStatus.ProcessHardeningFailed => "process hardening failed",
        NativeStatus.FileNotFound => "the file, or a folder in its path, does not exist",
        NativeStatus.FileAccessDenied => "this account may not read the file",
        NativeStatus.FileIo => "the file is not a regular file, is in use by a writer, or could not be read",
        NativeStatus.FileTooShort => "the file is shorter than a wrapped key; one written by an hkdfguard build before 0.9.4's payload change (8 bytes shorter) must be wrapped again",
        NativeStatus.FileTooLong => "the file is longer than a wrapped key",
        NativeStatus.FilePlaintextKey => "the key file holds what looks like an UNWRAPPED key (32 raw bytes, optionally followed by one line ending (LF or CRLF), or its hex or base64): treat it as a key exposure",
        NativeStatus.FileMalformed => "the file is not a valid wrapped key; one written by an hkdfguard build before 0.9.4's payload change must be wrapped again",
        NativeStatus.FileUntrusted => "the file's path is not trusted: a file or folder another account could replace",
        NativeStatus.FileOutsideRoots => "the file is not beneath a folder the native policy allows key files in, so it was not opened; move it beneath one, or add its folder to the policy",
        NativeStatus.WinGroupInvalid => @"an HKLM\Software\Policies\HkdfGuard\KeyUseGroups or DeployerGroups entry is unresolvable, not a group, not host-local, or over-broad",
        NativeStatus.LinuxGroupInvalid => "a deployer group (deployer_groups in the policy, or hkdfguard-deployers) doesn't exist, is over-broad, or can't be looked up; every key-file read fails until it is fixed",
        NativeStatus.MacAccessControlCreationFailed => "the access policy for a new KEK could not be created",
        NativeStatus.MacKeyGenerationFailed => "the Secure Enclave refused to generate a key",
        NativeStatus.MacKeychainWriteFailed => "the new KEK could not be stored in the keychain",
        NativeStatus.MacKekVerificationFailed => "the new KEK could not be reloaded after it was stored",
        NativeStatus.MacKeychainReadFailed => "the keychain could not be read",
        NativeStatus.SessionSuspended => "key access is suspended: the key's refreshes have failed and its cached keys were wiped; retry later, and see the native audit log",
        NativeStatus.SessionLimitReached => "this process already holds the policy's maximum number of sessions (max_sessions for key files, max_wrapped_sessions for wrapped keys)",
        NativeStatus.EncryptionLimitReached => "this key has reached its encryption limit in this process and must be rotated; decryption still works",
        NativeStatus.AlgorithmUnsupported => "the algorithm is not one this native library build supports",
        NativeStatus.CiphertextMalformed => "the value is not strict, padded, standard base64, or is too short to hold a nonce and tag",
        NativeStatus.CiphertextAuthFailed => "authentication failed: the value was altered or truncated, its AAD differs, or it was encrypted under another algorithm or key",
        NativeStatus.MemoryProtectionFailed => "key memory could not be locked or isolated, and the policy requires it (require_locked_memory, use_secretmem)",
        NativeStatus.KeyRotationRequired => "the key is older than the policy's encrypt_max_age_seconds: encrypt with a new key; decryption still works",
        NativeStatus.PayloadExpired => "the key is older than the policy's max_age_seconds, or is dated in the future while an age limit is set, and can't be used",
        NativeStatus.DeliveryUnsupported => "this build cannot do envelope delivery",
        NativeStatus.DeliveryKeyNotFound => "the service has no delivery key",
        NativeStatus.EnvelopeMalformed => "not an envelope this version understands",
        NativeStatus.EnvelopeWrongService => "the envelope was sealed for another service",
        NativeStatus.EnvelopeWrongDeliveryKey => "the envelope was sealed to a key that is not this service's current or previous delivery key",
        NativeStatus.EnvelopeSignerUntrusted => "the envelope's signer is not pinned for this service",
        NativeStatus.EnvelopeSignatureInvalid => "the envelope's signature does not verify",
        NativeStatus.EnvelopeExpired => "the envelope is expired, not yet valid, or has a lifetime longer than the policy allows",
        NativeStatus.EnvelopeReplayed => "the envelope was already accepted, or is older than one already accepted",
        NativeStatus.EnvelopeAuthFailed => "the delivered key failed authentication after decapsulation",
        NativeStatus.SignedDeliveryRequired => "a plaintext key was refused by the policy's require_signed_delivery",
        NativeStatus.NotSupported => "the installed native library lacks the functions this call needs: it is older than 0.9.4, or broken; install 0.9.4 or later (protected-secret files are Linux only)",
        _ => null,
    };

    internal static string? Linux(NativeStatus status) => status switch
    {
        NativeStatus.ProviderUnavailable => "no KEK provider could be reached: no usable TPM, PKCS#11 token or external secret under /etc/hkdfguard/policy.toml",
        NativeStatus.ProviderError => "a KEK provider was reached but failed (policy file, secret file permissions, TPM or token error); the native library's log names the reason",
        NativeStatus.PolicyInvalid => "/etc/hkdfguard/policy.toml can't be used: unparsable, an invalid or contradictory setting, insecure ownership or permissions, or a provider this build lacks",
        NativeStatus.KekFingerprintMismatch => "the payload was wrapped under a different KEK than this service's current one: another service, or the KEK or TPM derivation secret has changed",
        NativeStatus.ProcessHardeningFailed => "process hardening failed: core dumps or ptrace access could not be disabled",
        NativeStatus.FileOutsideRoots => "the file is not beneath a folder the native policy allows key files in ([key_files] roots; by default /etc/hkdfguard/keys and /var/lib/hkdfguard/keys), so it was not opened; move it there, or list its folder in the policy",
        _ => null,
    };

    internal static string? Windows(NativeStatus status) => status switch
    {
        NativeStatus.ProviderUnavailable => @"payload version 2 is unavailable on this host: the TPM can't be used for it and KeyStoragePolicy, or an existing TPM KEK, rules out the software key store (event 2008 names the reason); set HKLM\Software\Policies\HkdfGuard\ClassicalMode to 1 to keep using version 1",
        NativeStatus.ProviderError => "the KEK's key storage provider (Platform Crypto Provider or Software KSP) could not open or create the key",
        NativeStatus.PolicyInvalid => @"a machine policy value under HKLM\Software\Policies\HkdfGuard is invalid",
        NativeStatus.PayloadVersionRefused => @"the wrapped payload is the other payload version from the one HKLM\Software\Policies\HkdfGuard\ClassicalMode selects (absent or 0: version 2; 1: version 1); a host unwraps only its own version",
        NativeStatus.KekNotFound => "no KEK is provisioned for this service; run hkdfguard provision from an elevated prompt",
        NativeStatus.KekAccessDenied => "the KEK exists, but this account is not authorized to use it (or, for a new KEK, the process is not elevated); add it to the HkdfGuardUsers group or a KeyUseGroups group",
        NativeStatus.KekInvalid => "the existing KEK's ACL is missing, lacks SYSTEM/Administrators, or grants an over-broad principal",
        NativeStatus.ProcessHardeningFailed => "process hardening failed: the crash-report heap exclusion or the process and thread access lists could not be set, or (with RequireProtectedSignature) the process could not be closed to its own user",
        NativeStatus.FileUntrusted => "the file's path is not trusted: it passes through a link, junction or other reparse point, spells a folder with its 8.3 short name, or is not on a local fixed drive; or the file or a folder above it is owned by, or lets another account change, replace or (below the drive root) create entries in it - only SYSTEM, Administrators, TrustedInstaller and, by SecurityModel, a direct member of a deployer group (production) or this account (developer) may; or, under the production model, the file inherits its ACL instead of carrying its own protected one, as wrap writes it",
        NativeStatus.FileOutsideRoots => @"the file is not beneath a folder the native policy allows key files in (KeyRootPaths under HKLM\Software\Policies\HkdfGuard; by default %SystemDrive%\HkdfGuardKeys), so it was not opened; move it there, or list its folder in the policy",
        NativeStatus.SessionLimitReached => "this process already holds the policy's maximum number of sessions (SessionMaxSessions for key files, SessionMaxWrappedSessions for wrapped keys)",
        NativeStatus.AlgorithmUnsupported => "the algorithm is not one this native library can use here: ChaCha20-Poly1305 needs CNG's ChaCha20-Poly1305 provider, which Windows 10 lacks",
        NativeStatus.MemoryProtectionFailed => "key memory could not be locked or put in a VBS enclave, and the policy requires it (SessionRequireLockedMemory, SessionUseVbsEnclave)",
        NativeStatus.KeyRotationRequired => "the key is older than the policy's PayloadEncryptMaxAgeSeconds: encrypt with a new key; decryption still works",
        NativeStatus.PayloadExpired => "the key is older than the policy's PayloadMaxAgeSeconds, or is dated in the future while an age limit is set, and can't be used",
        _ => null,
    };

    internal static string? MacOs(NativeStatus status) => status switch
    {
        NativeStatus.ProviderUnavailable => "this Mac has no Secure Enclave",
        NativeStatus.PayloadAuthFailed => "authentication failed: the payload was altered, or wrapped for another service or secret name under this KEK",
        NativeStatus.PayloadUnsupported => "the wrapped payload's suite is one this native library doesn't implement, or one this Mac's policy refuses (RequirePostQuantum refuses a P-256 payload); check the KEK suite settings in the HkdfGuard policy",
        NativeStatus.KekNotFound => "no KEK is provisioned for this service in this keychain mode; run hkdfguard provision",
        NativeStatus.KekAccessDenied => "the keychain denied access: it is locked, there is no session to prompt in, or this process isn't allowed",
        NativeStatus.KekInvalid => "the keychain item for this service can't be reconstructed into a key",
        NativeStatus.ProcessHardeningFailed => "process hardening failed: core dumps or debugger attachment could not be denied, or (with RequireProtectedSignature) the host executable's code signature still allows it - it needs the Hardened Runtime, without get-task-allow or DYLD_* entitlements",
        NativeStatus.FileOutsideRoots => "the file is not beneath a folder the native policy allows key files in (KeyFileRoots; by default /Library/Application Support/HkdfGuard/keys, and ~/.hkdfguard when no policy is installed), so it was not opened; move it there, or list its folder in the policy",
        NativeStatus.SessionLimitReached => "this process already holds the policy's maximum number of sessions (SessionMaxSessions for key files, SessionMaxWrappedSessions for wrapped keys)",
        NativeStatus.MemoryProtectionFailed => "key memory could not be locked, and the policy requires it (SessionRequireLockedMemory)",
        NativeStatus.KeyRotationRequired => "the key is older than the policy's PayloadEncryptMaxAgeSeconds: encrypt with a new key; decryption still works",
        NativeStatus.PayloadExpired => "the key is older than the policy's PayloadMaxAgeSeconds, or is dated in the future while an age limit is set, and can't be used",
        _ => null,
    };
}
