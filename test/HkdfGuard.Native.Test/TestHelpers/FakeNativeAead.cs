using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using HkdfGuard.Abstractions;
using HkdfGuard.CryptoProvider.Managed;
using HkdfGuard.Native.Interop;

namespace HkdfGuard.Native.Test.TestHelpers;

internal enum NativeCallKind
{
    Encrypt,
    Decrypt,
    GenerateAndWrapDek,
    ReleaseWrappedKey,
    OpenSecretFile,
    UnwrapSecret,
}

/// <summary>One call into the fake library, with the addresses of the spans it was handed.</summary>
internal sealed record NativeCall(
    NativeCallKind Kind,
    string Service,
    string? KeyFilePath,
    byte[]? Payload,
    AeadAlgorithm? Algorithm,
    bool IsProbe,
    nint InputAddress,
    int InputLength,
    nint OutputAddress,
    int OutputLength,
    nint PayloadAddress);

/// <summary>
/// A stand-in for the native library. Real AEAD - each key file (service, path, algorithm) and each
/// generated payload gets its own InMemoryCryptoProvider - so values round-trip and a wrong AAD
/// fails authentication. Statuses and written counts can be injected per call, and every call is
/// recorded with its span addresses, so tests can prove buffers reach it uncopied.
/// </summary>
internal sealed unsafe class FakeNativeAead : INativeAead
{
    private readonly ConcurrentDictionary<string, InMemoryCryptoProvider> _keys = new();
    private readonly Lock _gate = new();
    private readonly List<NativeCall> _calls = [];

    public NativeCapabilities Capabilities { get; set; } = NativeCapabilities.Aead | NativeCapabilities.Wrapped | NativeCapabilities.Secrets;

    private readonly List<(string Path, string Service, string Name, byte[] Secret)> _secretFiles = [];

    /// <summary>A protected-secret file at <paramref name="path"/>, as hkdfguard protect writes one.</summary>
    public void Protect(string path, string service, string name, byte[] secret)
    {
        lock (_gate)
            _secretFiles.Add((path, service, name, secret));
    }

    /// <summary>Returns a status to fail the call with, without doing it; null lets it run.</summary>
    public Func<NativeCall, NativeStatus?>? Intercept { get; set; }

    /// <summary>Replaces the written count of a successful Encrypt or Decrypt.</summary>
    public Func<NativeCall, int, int>? OverrideWritten { get; set; }

    public NativeStatus ReleaseStatus { get; set; } = NativeStatus.Ok;

    public bool DescribeThrows { get; set; }

    public int PayloadLength { get; set; } = 120;

    public IReadOnlyList<NativeCall> Calls
    {
        get
        {
            lock (_gate)
                return [.. _calls];
        }
    }

    public int CallCount(NativeCallKind kind) => Calls.Count(c => c.Kind == kind);

    /// <summary>Every payload GenerateAndWrapDek handed out, as it was handed out.</summary>
    public ConcurrentQueue<byte[]> GeneratedPayloads { get; } = new();

    public string? Describe(NativeStatus status)
        => DescribeThrows ? throw new InvalidOperationException("describe failed") : $"described {status}";

    public NativeStatus Encrypt(string service, string keyFilePath, AeadAlgorithm algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> plaintext, Span<byte> value, out int written)
    {
        var call = Record(NativeCallKind.Encrypt, service, keyFilePath, null, algorithm, aad, plaintext, value, default);
        return Seal(call, FileKey(service, keyFilePath, algorithm), aad, plaintext, value, out written);
    }

    public NativeStatus Decrypt(string service, string keyFilePath, AeadAlgorithm algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> value, Span<byte> plaintext, out int written)
    {
        var call = Record(NativeCallKind.Decrypt, service, keyFilePath, null, algorithm, aad, value, plaintext, default);
        return Open(call, FileKey(service, keyFilePath, algorithm), aad, value, plaintext, out written);
    }

    public NativeStatus GenerateAndWrapDek(string service, Span<byte> payload, out int written)
    {
        written = 0;
        var call = Record(NativeCallKind.GenerateAndWrapDek, service, null, null, null, default, default, payload, default);
        if (Intercept?.Invoke(call) is { } status)
            return status;

        var generated = RandomNumberGenerator.GetBytes(PayloadLength);
        generated.CopyTo(payload);
        GeneratedPayloads.Enqueue(generated);
        written = generated.Length;
        return NativeStatus.Ok;
    }

    public NativeStatus EncryptWrapped(string service, ReadOnlySpan<byte> payload, AeadAlgorithm algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> plaintext, Span<byte> value, out int written)
    {
        var call = Record(NativeCallKind.Encrypt, service, null, payload, algorithm, aad, plaintext, value, payload);
        if (WrappedKey(service, payload, algorithm) is not { } key)
        {
            written = 0;
            return Intercept?.Invoke(call) ?? NativeStatus.PayloadAuthFailed;
        }

        return Seal(call, key, aad, plaintext, value, out written);
    }

    public NativeStatus DecryptWrapped(string service, ReadOnlySpan<byte> payload, AeadAlgorithm algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> value, Span<byte> plaintext, out int written)
    {
        var call = Record(NativeCallKind.Decrypt, service, null, payload, algorithm, aad, value, plaintext, payload);
        if (WrappedKey(service, payload, algorithm) is not { } key)
        {
            written = 0;
            return Intercept?.Invoke(call) ?? NativeStatus.PayloadAuthFailed;
        }

        return Open(call, key, aad, value, plaintext, out written);
    }

    public NativeStatus ReleaseWrappedKey(string service, ReadOnlySpan<byte> payload)
    {
        Record(NativeCallKind.ReleaseWrappedKey, service, null, payload, null, default, default, default, payload);
        return ReleaseStatus;
    }

    // A secret file's "payload" is its index here: opaque to the source, as a real one is.
    public NativeStatus OpenSecretFile(string path, Span<byte> wrapped, out int written)
    {
        written = 0;
        var call = Record(NativeCallKind.OpenSecretFile, "", path, null, null, default, default, wrapped, default);
        if (Intercept?.Invoke(call) is { } status)
            return status;

        int index;
        lock (_gate)
            index = _secretFiles.FindLastIndex(f => f.Path == path);
        if (index < 0)
            return NativeStatus.FileNotFound;

        BitConverter.TryWriteBytes(wrapped, index);
        written = sizeof(int);
        return NativeStatus.Ok;
    }

    public NativeStatus UnwrapSecret(string service, string secretName, ReadOnlySpan<byte> wrapped, Span<byte> secret, out int written)
    {
        written = 0;
        var call = Record(NativeCallKind.UnwrapSecret, service, secretName, null, null, default, wrapped, secret, default);
        if (Intercept?.Invoke(call) is { } status)
            return status;

        (string Path, string Service, string Name, byte[] Secret) file;
        lock (_gate)
            file = _secretFiles[BitConverter.ToInt32(wrapped)];
        if (file.Service != service || file.Name != secretName)
            return NativeStatus.PayloadAuthFailed;

        file.Secret.CopyTo(secret);
        written = file.Secret.Length;
        if (OverrideWritten is not null)
            written = OverrideWritten(call, written);
        return NativeStatus.Ok;
    }

    private NativeStatus Seal(NativeCall call, InMemoryCryptoProvider key, ReadOnlySpan<byte> aad,
        ReadOnlySpan<byte> plaintext, Span<byte> value, out int written)
    {
        written = 0;
        if (Intercept?.Invoke(call) is { } status)
            return status;

        // A copy: InMemoryCryptoProvider zeroes its plaintext, which would hide whether the
        // provider under test does.
        var copy = plaintext.ToArray();
        try
        {
            written = key.Encrypt(copy, aad, value);
        }
        catch (EncryptionLimitReachedException)
        {
            return NativeStatus.EncryptionLimitReached;
        }

        value[written] = 0; // the library's NUL
        if (OverrideWritten is not null)
            written = OverrideWritten(call, written);
        return NativeStatus.Ok;
    }

    private NativeStatus Open(NativeCall call, InMemoryCryptoProvider key, ReadOnlySpan<byte> aad,
        ReadOnlySpan<byte> value, Span<byte> plaintext, out int written)
    {
        written = 0;
        if (Intercept?.Invoke(call) is { } status)
            return status;

        try
        {
            written = key.Decrypt(value, aad, plaintext);
        }
        catch (AuthenticationTagMismatchException)
        {
            return NativeStatus.CiphertextAuthFailed;
        }
        catch (ArgumentException)
        {
            return NativeStatus.CiphertextMalformed;
        }

        if (OverrideWritten is not null)
            written = OverrideWritten(call, written);
        return NativeStatus.Ok;
    }

    private InMemoryCryptoProvider FileKey(string service, string path, AeadAlgorithm algorithm)
        => _keys.GetOrAdd($"file\0{service}\0{path}\0{algorithm}", _ => InMemoryCryptoProvider.Create(algorithm));

    // Only payloads this fake generated are known; a zeroed or altered one fails authentication.
    private InMemoryCryptoProvider? WrappedKey(string service, ReadOnlySpan<byte> payload, AeadAlgorithm algorithm)
    {
        var bytes = payload.ToArray();
        if (!GeneratedPayloads.Any(p => p.AsSpan().SequenceEqual(bytes)))
            return null;
        return _keys.GetOrAdd($"wrapped\0{service}\0{Convert.ToHexString(bytes)}\0{algorithm}", _ => InMemoryCryptoProvider.Create(algorithm));
    }

    private NativeCall Record(NativeCallKind kind, string service, string? path, ReadOnlySpan<byte> payloadBytes, AeadAlgorithm? algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> input, ReadOnlySpan<byte> output, ReadOnlySpan<byte> payload)
    {
        var call = new NativeCall(kind, service, path,
            payloadBytes.IsEmpty && kind != NativeCallKind.ReleaseWrappedKey ? null : payloadBytes.ToArray(),
            algorithm,
            aad.SequenceEqual(NativeCryptoProvider.OpenAad) && input.IsEmpty && kind == NativeCallKind.Encrypt,
            Address(input), input.Length, Address(output), output.Length, Address(payload));
        lock (_gate)
            _calls.Add(call);
        return call;
    }

    private static nint Address(ReadOnlySpan<byte> span)
        => (nint)Unsafe.AsPointer(ref MemoryMarshal.GetReference(span));
}
