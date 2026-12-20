using HkdfGuard.Abstractions;
using HkdfGuard.Native.Interop;

namespace HkdfGuard.Native;

/// <summary>
/// The native calls this package makes: <see cref="HkdfGuardNative"/>'s AEAD, wrapped-key and
/// secrets groups. An interface only so the unit tests can stand a fake table in for the library; the one
/// production implementation, <see cref="NativeAead"/>, forwards each call unchanged.
/// </summary>
internal interface INativeAead
{
    /// <exception cref="PlatformNotSupportedException">No native library exists for this platform or architecture.</exception>
    /// <exception cref="DllNotFoundException">The library is not installed.</exception>
    /// <exception cref="System.Security.SecurityException">The installed library failed verification.</exception>
    NativeCapabilities Capabilities { get; }

    NativeStatus Encrypt(string service, string keyFilePath, AeadAlgorithm algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> plaintext, Span<byte> value, out int written);

    NativeStatus Decrypt(string service, string keyFilePath, AeadAlgorithm algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> value, Span<byte> plaintext, out int written);

    NativeStatus GenerateAndWrapDek(string service, Span<byte> payload, out int written);

    NativeStatus EncryptWrapped(string service, ReadOnlySpan<byte> payload, AeadAlgorithm algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> plaintext, Span<byte> value, out int written);

    NativeStatus DecryptWrapped(string service, ReadOnlySpan<byte> payload, AeadAlgorithm algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> value, Span<byte> plaintext, out int written);

    NativeStatus ReleaseWrappedKey(string service, ReadOnlySpan<byte> payload);

    NativeStatus OpenSecretFile(string path, Span<byte> wrapped, out int written);

    NativeStatus UnwrapSecret(string service, string secretName, ReadOnlySpan<byte> wrapped, Span<byte> secret, out int written);

    string? Describe(NativeStatus status);
}

/// <summary>The installed native library, through <see cref="HkdfGuardNative"/>.</summary>
[System.Diagnostics.CodeAnalysis.ExcludeFromCodeCoverage(Justification = "Forwards to HkdfGuardNative; runs in the native integration tests.")]
internal sealed class NativeAead : INativeAead
{
    public static readonly NativeAead Instance = new();

    private NativeAead()
    {
    }

    public NativeCapabilities Capabilities => HkdfGuardNative.Capabilities;

    public NativeStatus Encrypt(string service, string keyFilePath, AeadAlgorithm algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> plaintext, Span<byte> value, out int written)
        => HkdfGuardNative.Encrypt(service, keyFilePath, algorithm, aad, plaintext, value, out written);

    public NativeStatus Decrypt(string service, string keyFilePath, AeadAlgorithm algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> value, Span<byte> plaintext, out int written)
        => HkdfGuardNative.Decrypt(service, keyFilePath, algorithm, aad, value, plaintext, out written);

    public NativeStatus GenerateAndWrapDek(string service, Span<byte> payload, out int written)
        => HkdfGuardNative.GenerateAndWrapDek(service, payload, out written);

    public NativeStatus EncryptWrapped(string service, ReadOnlySpan<byte> payload, AeadAlgorithm algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> plaintext, Span<byte> value, out int written)
        => HkdfGuardNative.EncryptWrapped(service, payload, algorithm, aad, plaintext, value, out written);

    public NativeStatus DecryptWrapped(string service, ReadOnlySpan<byte> payload, AeadAlgorithm algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> value, Span<byte> plaintext, out int written)
        => HkdfGuardNative.DecryptWrapped(service, payload, algorithm, aad, value, plaintext, out written);

    public NativeStatus ReleaseWrappedKey(string service, ReadOnlySpan<byte> payload)
        => HkdfGuardNative.ReleaseWrappedKey(service, payload);

    public NativeStatus OpenSecretFile(string path, Span<byte> wrapped, out int written)
        => HkdfGuardNative.OpenSecretFile(path, wrapped, out written);

    public NativeStatus UnwrapSecret(string service, string secretName, ReadOnlySpan<byte> wrapped, Span<byte> secret, out int written)
        => HkdfGuardNative.UnwrapSecret(service, secretName, wrapped, secret, out written);

    public string? Describe(NativeStatus status) => HkdfGuardNative.Describe(status);
}
