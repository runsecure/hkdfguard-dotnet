using System.Diagnostics.CodeAnalysis;
using HkdfGuard.Abstractions;
using HkdfGuard.Native.Interop.Internal;

namespace HkdfGuard.Native.Interop;

/// <summary>
/// The native HkdfGuard library for this operating system: the only way any HkdfGuard package
/// calls it. The library is loaded and verified on first use (see the platform loaders), and every
/// function is called through a pointer from that verified handle.
/// <para>
/// Every method returns the native status rather than throwing for a native failure; the
/// higher-level packages decide what each status means for them. Methods do throw for an argument
/// the native header calls invalid (a null string, one containing NUL or an unpaired surrogate,
/// an output that overlaps an input), before any native call, and a CryptographicException when a
/// successful call reports writing more than the buffer it was given; the output is then zeroed.
/// A method whose function group the library lacks returns <see cref="NativeStatus.NotSupported"/>
/// without calling native code.
/// </para>
/// <para>
/// No method copies plaintext or a secret into managed memory of its own: the caller owns every
/// buffer, and should zero what it no longer needs.
/// </para>
/// </summary>
[ExcludeFromCodeCoverage(Justification = "Forwards to NativeBinding, which the unit tests cover with a fake native API; these forwarders run in the native integration tests.")]
public static class HkdfGuardNative
{
    /// <summary>HKDFGUARD_AEAD_OVERHEAD: the nonce (12 bytes) and tag (16 bytes) in every value.</summary>
    public const int AeadOverhead = 28;

    /// <summary>HKDFGUARD_AEAD_MAX_PLAINTEXT_LEN: the largest plaintext encrypt takes.</summary>
    public const int AeadMaxPlaintextLength = 1_610_612_705;

    /// <summary>HKDFGUARD_SECRET_MAX_LEN: the largest secret, in bytes.</summary>
    public const int SecretMaxLength = 256;

    /// <summary>HKDFGUARD_SECRET_NAME_MAX_LEN: the longest secret name, in bytes.</summary>
    public const int SecretNameMaxLength = 64;

    /// <summary>HKDFGUARD_SECRET_WRAPPED_MAX_LEN: a buffer this size always holds a protected-secret file's payload.</summary>
    public const int SecretWrappedMaxLength = 510;

    /// <summary>HKDFGUARD_WRAPPED_MAX_LEN: a buffer this size always holds a wrapped DEK.</summary>
    public const int WrappedMaxLength = 284;

    /// <summary>HKDFGUARD_HARDEN_REQUIRE_PROTECTED_SIGNATURE.</summary>
    internal const uint HardenRequireProtectedSignature = 0x1u;

    /// <summary>
    /// HKDFGUARD_AEAD_VALUE_LEN(n): the characters in the base64 value of an n-byte plaintext, not
    /// counting the NUL encrypt also writes. Encrypt needs this plus one byte of output.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">plaintextLength is negative or over <see cref="AeadMaxPlaintextLength"/></exception>
    public static int AeadValueLength(int plaintextLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(plaintextLength);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(plaintextLength, AeadMaxPlaintextLength);
        return 4 * ((plaintextLength + AeadOverhead + 2) / 3);
    }

    /// <summary>
    /// Lets this process load the native library from the per-user install on macOS,
    /// <c>~/.hkdfguard/v1</c>, when there is no system-wide one at
    /// <c>/Library/Application Support/HkdfGuard/v1</c>. Without it, a per-user install is refused
    /// with a SecurityException.
    /// <para>
    /// For developer machines. The library is verified by its path and then loaded by it, so in a
    /// folder the user can write, another process of the same user could swap in a library of its
    /// own between the two - one that would be handed every DEK - or put back an older signed
    /// release. The checks still catch a misplaced, unsigned or outdated library; they can't stop
    /// that process. Production hosts install system-wide, where only root can write.
    /// </para>
    /// <para>
    /// Call it before the library is first used: before the first key is opened, or
    /// <see cref="NativeProcessHardening.Apply()"/>. It does nothing on Windows and Linux, which
    /// have no per-user install, and nothing if the system-wide install is there.
    /// </para>
    /// </summary>
    /// <exception cref="InvalidOperationException">The library is already loaded, and this would have changed where from.</exception>
    public static void AllowMacUserInstall() => MacOsNativeLibraryLoader.AllowUserInstall();

    /// <summary>The function groups the loaded library exports. Loads and verifies it on first use.</summary>
    /// <exception cref="PlatformNotSupportedException">No native library exists for this platform or architecture.</exception>
    /// <exception cref="DllNotFoundException">The library is not installed.</exception>
    /// <exception cref="System.Security.SecurityException">The installed library failed verification.</exception>
    public static NativeCapabilities Capabilities => Binding.Capabilities;

    /// <summary>The verified path the library was loaded from. Loads it on first use.</summary>
    public static string LibraryPath => NativeLibraryHost.Current.Library.Path;

    /// <summary>The library's version (major.minor.patch), or null where the platform records none (Linux). Loads it on first use.</summary>
    public static Version? LibraryVersion => NativeLibraryHost.Current.Library.Version;

    /// <summary>
    /// hkdfguard_encrypt: encrypts <paramref name="plaintext"/> under the key file's DEK, bound to
    /// <paramref name="aad"/>. <paramref name="value"/> receives the base64 value as ASCII bytes and
    /// a NUL, so needs <see cref="AeadValueLength"/> + 1 bytes; on Ok, <paramref name="written"/> is
    /// the character count without the NUL.
    /// </summary>
    public static NativeStatus Encrypt(string service, string keyFilePath, AeadAlgorithm algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> plaintext, Span<byte> value, out int written)
        => Binding.Encrypt(service, keyFilePath, algorithm, aad, plaintext, value, out written);

    /// <summary>
    /// hkdfguard_decrypt: authenticates and decrypts a base64 value (ASCII bytes, no NUL) into
    /// <paramref name="plaintext"/>. The library zeroes <paramref name="plaintext"/> on failure.
    /// </summary>
    public static NativeStatus Decrypt(string service, string keyFilePath, AeadAlgorithm algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> value, Span<byte> plaintext, out int written)
        => Binding.Decrypt(service, keyFilePath, algorithm, aad, value, plaintext, out written);

    /// <summary>
    /// hkdfguard_generate_and_wrap_dek: a new DEK, wrapped under the service's KEK.
    /// <paramref name="payload"/> should be <see cref="WrappedMaxLength"/> bytes. The DEK never
    /// crosses the ABI, and the payload isn't secret: it opens only through the service's KEK.
    /// </summary>
    public static NativeStatus GenerateAndWrapDek(string service, Span<byte> payload, out int written)
        => Binding.GenerateAndWrapDek(service, payload, out written);

    /// <summary>hkdfguard_encrypt_wrapped: <see cref="Encrypt"/> with the DEK in <paramref name="payload"/>.</summary>
    public static NativeStatus EncryptWrapped(string service, ReadOnlySpan<byte> payload, AeadAlgorithm algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> plaintext, Span<byte> value, out int written)
        => Binding.EncryptWrapped(service, payload, algorithm, aad, plaintext, value, out written);

    /// <summary>hkdfguard_decrypt_wrapped: <see cref="Decrypt"/> with the DEK in <paramref name="payload"/>.</summary>
    public static NativeStatus DecryptWrapped(string service, ReadOnlySpan<byte> payload, AeadAlgorithm algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> value, Span<byte> plaintext, out int written)
        => Binding.DecryptWrapped(service, payload, algorithm, aad, value, plaintext, out written);

    /// <summary>
    /// hkdfguard_wrapped_key_release: ends this identity's session for <paramref name="payload"/>
    /// now, wiping its keys, instead of at its idle timeout. Ok also when there was none.
    /// </summary>
    public static NativeStatus ReleaseWrappedKey(string service, ReadOnlySpan<byte> payload)
        => Binding.ReleaseWrappedKey(service, payload);

    /// <summary>
    /// hkdfguard_open_secret_file: reads a protected-secret file (from <c>hkdfguard protect</c>)
    /// with the native ownership and permission checks, without unwrapping it.
    /// <paramref name="wrapped"/> should be <see cref="SecretWrappedMaxLength"/> bytes.
    /// </summary>
    public static NativeStatus OpenSecretFile(string path, Span<byte> wrapped, out int written)
        => Binding.OpenSecretFile(path, wrapped, out written);

    /// <summary>
    /// hkdfguard_unwrap_secret: recovers a protected secret, bound to its service and secret name.
    /// <paramref name="secret"/> should be at least <see cref="SecretMaxLength"/> bytes.
    /// </summary>
    public static NativeStatus UnwrapSecret(string service, string secretName,
        ReadOnlySpan<byte> wrapped, Span<byte> secret, out int written)
        => Binding.UnwrapSecret(service, secretName, wrapped, secret, out written);

    /// <summary>What <paramref name="status"/> means, with this platform's own advice where it has one; null for an unknown code.</summary>
    public static string? Describe(NativeStatus status) => StatusDescriptions.Describe(status);

    internal static NativeBinding Binding => NativeLibraryHost.Current.Binding;
}
