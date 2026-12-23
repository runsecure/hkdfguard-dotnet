namespace HkdfGuard.Native.Interop;

/// <summary>
/// The function groups the loaded native library exports, found when it is first loaded. A group
/// is present only when every function in it is.
/// </summary>
[Flags]
public enum NativeCapabilities
{
    /// <summary>No group.</summary>
    None = 0,

    /// <summary><c>hkdfguard_encrypt</c> and <c>hkdfguard_decrypt</c> (ADR-0003).</summary>
    Aead = 1,

    /// <summary>
    /// <c>hkdfguard_open_secret_file</c> and <c>hkdfguard_unwrap_secret</c>: Linux only. On macOS and
    /// Windows a certificate comes from the keychain or the certificate store, which need no
    /// password, so their libraries never export this group.
    /// </summary>
    Secrets = 2,

    /// <summary><c>hkdfguard_harden_process_with_flags</c>.</summary>
    Hardening = 4,

    /// <summary>
    /// <c>hkdfguard_generate_and_wrap_dek</c>, <c>hkdfguard_encrypt_wrapped</c>,
    /// <c>hkdfguard_decrypt_wrapped</c> and <c>hkdfguard_wrapped_key_release</c> (ADR-0005).
    /// </summary>
    Wrapped = 8,
}
