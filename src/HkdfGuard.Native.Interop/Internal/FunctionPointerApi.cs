using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;

namespace HkdfGuard.Native.Interop.Internal;

/// <summary>
/// Calls the native library through function pointers taken, once, from the handle its platform's
/// loader verified and loaded. No function is ever resolved by name through the runtime's library
/// search, so nothing but the verified image can answer a call. An export the library lacks leaves
/// its pointer null and its group out of <see cref="Capabilities"/>; such a function is never called.
/// </summary>
[ExcludeFromCodeCoverage(Justification = "Thin function-pointer calls into the native library, which only exists on its own OS; exercised by the native integration tests where it is installed. Export discovery is covered through FromExports.")]
internal sealed unsafe class FunctionPointerApi : INativeApi
{
    // int f(const char* service, const char* key_file_path_or_payload..., ...)
    private readonly delegate* unmanaged<byte*, byte*, int, byte*, int, byte*, int, byte*, int*, int> _encrypt;
    private readonly delegate* unmanaged<byte*, byte*, int, byte*, int, byte*, int, byte*, int*, int> _decrypt;
    private readonly delegate* unmanaged<byte*, byte*, int*, int> _generateAndWrapDek;
    private readonly delegate* unmanaged<byte*, byte*, int, int, byte*, int, byte*, int, byte*, int*, int> _encryptWrapped;
    private readonly delegate* unmanaged<byte*, byte*, int, int, byte*, int, byte*, int, byte*, int*, int> _decryptWrapped;
    private readonly delegate* unmanaged<byte*, byte*, int, int> _wrappedKeyRelease;
    private readonly delegate* unmanaged<byte*, byte*, int*, int> _openSecretFile;
    private readonly delegate* unmanaged<byte*, byte*, byte*, int, byte*, int*, int> _unwrapSecret;
    private readonly delegate* unmanaged<uint, int> _hardenProcess;

    /// <summary>Every export this class calls, by name, in group order.</summary>
    internal static readonly (string Name, NativeCapabilities Group)[] Exports =
    [
        ("hkdfguard_encrypt", NativeCapabilities.Aead),
        ("hkdfguard_decrypt", NativeCapabilities.Aead),
        ("hkdfguard_open_secret_file", NativeCapabilities.Secrets),
        ("hkdfguard_unwrap_secret", NativeCapabilities.Secrets),
        ("hkdfguard_harden_process_with_flags", NativeCapabilities.Hardening),
        ("hkdfguard_generate_and_wrap_dek", NativeCapabilities.Wrapped),
        ("hkdfguard_encrypt_wrapped", NativeCapabilities.Wrapped),
        ("hkdfguard_decrypt_wrapped", NativeCapabilities.Wrapped),
        ("hkdfguard_wrapped_key_release", NativeCapabilities.Wrapped),
    ];

    private FunctionPointerApi(IReadOnlyDictionary<string, IntPtr> exports)
    {
        IntPtr Get(string name) => exports.TryGetValue(name, out var pointer) ? pointer : IntPtr.Zero;

        _encrypt = (delegate* unmanaged<byte*, byte*, int, byte*, int, byte*, int, byte*, int*, int>)Get("hkdfguard_encrypt");
        _decrypt = (delegate* unmanaged<byte*, byte*, int, byte*, int, byte*, int, byte*, int*, int>)Get("hkdfguard_decrypt");
        _openSecretFile = (delegate* unmanaged<byte*, byte*, int*, int>)Get("hkdfguard_open_secret_file");
        _unwrapSecret = (delegate* unmanaged<byte*, byte*, byte*, int, byte*, int*, int>)Get("hkdfguard_unwrap_secret");
        _hardenProcess = (delegate* unmanaged<uint, int>)Get("hkdfguard_harden_process_with_flags");
        _generateAndWrapDek = (delegate* unmanaged<byte*, byte*, int*, int>)Get("hkdfguard_generate_and_wrap_dek");
        _encryptWrapped = (delegate* unmanaged<byte*, byte*, int, int, byte*, int, byte*, int, byte*, int*, int>)Get("hkdfguard_encrypt_wrapped");
        _decryptWrapped = (delegate* unmanaged<byte*, byte*, int, int, byte*, int, byte*, int, byte*, int*, int>)Get("hkdfguard_decrypt_wrapped");
        _wrappedKeyRelease = (delegate* unmanaged<byte*, byte*, int, int>)Get("hkdfguard_wrapped_key_release");

        Capabilities = CapabilitiesOf(exports.Keys);
    }

    public NativeCapabilities Capabilities { get; }

    /// <summary>Binds every export <paramref name="handle"/> has.</summary>
    public static FunctionPointerApi FromHandle(IntPtr handle)
    {
        var exports = new Dictionary<string, IntPtr>(StringComparer.Ordinal);
        foreach (var (name, _) in Exports)
        {
            if (NativeLibrary.TryGetExport(handle, name, out var pointer) && pointer != IntPtr.Zero)
                exports[name] = pointer;
        }

        return new FunctionPointerApi(exports);
    }

    /// <summary>
    /// The groups whose every function is among <paramref name="exported"/>: a group with even one
    /// function missing is left out whole, so none of its functions is ever called.
    /// </summary>
    internal static NativeCapabilities CapabilitiesOf(IEnumerable<string> exported)
    {
        var present = new HashSet<string>(exported, StringComparer.Ordinal);
        var capabilities = NativeCapabilities.None;
        foreach (var group in Exports.Select(e => e.Group).Distinct())
        {
            if (Exports.Where(e => e.Group == group).All(e => present.Contains(e.Name)))
                capabilities |= group;
        }

        return capabilities;
    }

    public int Encrypt(ReadOnlySpan<byte> service, ReadOnlySpan<byte> keyFilePath, int algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> plaintext, Span<byte> output, ref int outLen)
    {
        fixed (byte* s = service) fixed (byte* p = keyFilePath) fixed (byte* a = aad) fixed (byte* pt = plaintext) fixed (byte* o = output) fixed (int* l = &outLen)
            return _encrypt(s, p, algorithm, a, aad.Length, pt, plaintext.Length, o, l);
    }

    public int Decrypt(ReadOnlySpan<byte> service, ReadOnlySpan<byte> keyFilePath, int algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> value, Span<byte> output, ref int outLen)
    {
        fixed (byte* s = service) fixed (byte* p = keyFilePath) fixed (byte* a = aad) fixed (byte* v = value) fixed (byte* o = output) fixed (int* l = &outLen)
            return _decrypt(s, p, algorithm, a, aad.Length, v, value.Length, o, l);
    }

    public int GenerateAndWrapDek(ReadOnlySpan<byte> service, Span<byte> output, ref int outLen)
    {
        fixed (byte* s = service) fixed (byte* o = output) fixed (int* l = &outLen)
            return _generateAndWrapDek(s, o, l);
    }

    public int EncryptWrapped(ReadOnlySpan<byte> service, ReadOnlySpan<byte> payload, int algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> plaintext, Span<byte> output, ref int outLen)
    {
        fixed (byte* s = service) fixed (byte* w = payload) fixed (byte* a = aad) fixed (byte* pt = plaintext) fixed (byte* o = output) fixed (int* l = &outLen)
            return _encryptWrapped(s, w, payload.Length, algorithm, a, aad.Length, pt, plaintext.Length, o, l);
    }

    public int DecryptWrapped(ReadOnlySpan<byte> service, ReadOnlySpan<byte> payload, int algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> value, Span<byte> output, ref int outLen)
    {
        fixed (byte* s = service) fixed (byte* w = payload) fixed (byte* a = aad) fixed (byte* v = value) fixed (byte* o = output) fixed (int* l = &outLen)
            return _decryptWrapped(s, w, payload.Length, algorithm, a, aad.Length, v, value.Length, o, l);
    }

    public int WrappedKeyRelease(ReadOnlySpan<byte> service, ReadOnlySpan<byte> payload)
    {
        fixed (byte* s = service) fixed (byte* w = payload)
            return _wrappedKeyRelease(s, w, payload.Length);
    }

    public int OpenSecretFile(ReadOnlySpan<byte> path, Span<byte> output, ref int outLen)
    {
        fixed (byte* p = path) fixed (byte* o = output) fixed (int* l = &outLen)
            return _openSecretFile(p, o, l);
    }

    public int UnwrapSecret(ReadOnlySpan<byte> service, ReadOnlySpan<byte> secretName,
        ReadOnlySpan<byte> wrapped, Span<byte> output, ref int outLen)
    {
        fixed (byte* s = service) fixed (byte* n = secretName) fixed (byte* w = wrapped) fixed (byte* o = output) fixed (int* l = &outLen)
            return _unwrapSecret(s, n, w, wrapped.Length, o, l);
    }

    public int HardenProcess(uint flags) => _hardenProcess(flags);
}
