using System.Text;
using HkdfGuard.Native.Interop.Internal;

namespace HkdfGuard.Native.Interop.Test.TestHelpers;

/// <summary>
/// A stand-in for the native library: every call is recorded with the strings it was given
/// (decoded from their NUL-terminated UTF-8, so a test can check the terminator was there), and
/// answers with <see cref="Status"/> and <see cref="Written"/>, or with what <see cref="OnCall"/>
/// writes. Nothing is encrypted.
/// </summary>
internal sealed class FakeNativeApi : INativeApi
{
    public NativeCapabilities Capabilities { get; set; } =
        NativeCapabilities.Aead | NativeCapabilities.Secrets | NativeCapabilities.Hardening | NativeCapabilities.Wrapped;

    /// <summary>The status every call returns.</summary>
    public int Status { get; set; }

    /// <summary>What every call reports writing; null leaves the capacity as it was passed.</summary>
    public int? Written { get; set; }

    /// <summary>Runs on each call with its output span, before Written is applied.</summary>
    public OutputAction? OnCall { get; set; }

    public delegate void OutputAction(Span<byte> output);

    public List<Call> Calls { get; } = [];

    public sealed record Call(string Function, IReadOnlyList<string> Strings, int Algorithm, int Capacity, int InputLength, uint Flags = 0);

    public int Encrypt(ReadOnlySpan<byte> service, ReadOnlySpan<byte> keyFilePath, int algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> plaintext, Span<byte> output, ref int outLen)
        => Answer("encrypt", [Decode(service), Decode(keyFilePath)], algorithm, plaintext.Length, output, ref outLen);

    public int Decrypt(ReadOnlySpan<byte> service, ReadOnlySpan<byte> keyFilePath, int algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> value, Span<byte> output, ref int outLen)
        => Answer("decrypt", [Decode(service), Decode(keyFilePath)], algorithm, value.Length, output, ref outLen);

    public int GenerateAndWrapDek(ReadOnlySpan<byte> service, Span<byte> output, ref int outLen)
        => Answer("generate_and_wrap_dek", [Decode(service)], 0, 0, output, ref outLen);

    public int EncryptWrapped(ReadOnlySpan<byte> service, ReadOnlySpan<byte> payload, int algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> plaintext, Span<byte> output, ref int outLen)
        => Answer("encrypt_wrapped", [Decode(service)], algorithm, plaintext.Length, output, ref outLen);

    public int DecryptWrapped(ReadOnlySpan<byte> service, ReadOnlySpan<byte> payload, int algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> value, Span<byte> output, ref int outLen)
        => Answer("decrypt_wrapped", [Decode(service)], algorithm, value.Length, output, ref outLen);

    public int WrappedKeyRelease(ReadOnlySpan<byte> service, ReadOnlySpan<byte> payload)
    {
        Calls.Add(new Call("wrapped_key_release", [Decode(service)], 0, 0, payload.Length));
        return Status;
    }

    public int OpenSecretFile(ReadOnlySpan<byte> path, Span<byte> output, ref int outLen)
        => Answer("open_secret_file", [Decode(path)], 0, 0, output, ref outLen);

    public int UnwrapSecret(ReadOnlySpan<byte> service, ReadOnlySpan<byte> secretName,
        ReadOnlySpan<byte> wrapped, Span<byte> output, ref int outLen)
        => Answer("unwrap_secret", [Decode(service), Decode(secretName)], 0, wrapped.Length, output, ref outLen);

    public int HardenProcess(uint flags)
    {
        Calls.Add(new Call("harden_process_with_flags", [], 0, 0, 0, flags));
        return Status;
    }

    private int Answer(string function, string[] strings, int algorithm, int inputLength, Span<byte> output, ref int outLen)
    {
        Calls.Add(new Call(function, strings, algorithm, outLen, inputLength));
        OnCall?.Invoke(output);
        if (Written is { } written)
            outLen = written;
        return Status;
    }

    /// <summary>A NUL-terminated UTF-8 string; one missing its terminator fails the test.</summary>
    private static string Decode(ReadOnlySpan<byte> terminated)
    {
        Assert.True(terminated.Length > 0 && terminated[^1] == 0, "a string reached the native API without its NUL terminator");
        return Encoding.UTF8.GetString(terminated[..^1]);
    }
}
