namespace HkdfGuard.Native.Interop.Internal;

/// <summary>
/// The native functions, one method each, exactly as the shared header declares them. Strings are
/// NUL-terminated UTF-8 (the terminator included in the span); every <c>outLen</c> is the header's
/// in/out length: in, the capacity; out, what was written or needed. Nothing here validates
/// anything: <see cref="NativeBinding"/> does, before it calls, and after.
/// <para>
/// <see cref="FunctionPointerApi"/> calls the loaded library; tests use a fake. A method is called
/// only when <see cref="Capabilities"/> has its group.
/// </para>
/// </summary>
internal interface INativeApi
{
    NativeCapabilities Capabilities { get; }

    int Encrypt(ReadOnlySpan<byte> service, ReadOnlySpan<byte> keyFilePath, int algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> plaintext, Span<byte> output, ref int outLen);

    int Decrypt(ReadOnlySpan<byte> service, ReadOnlySpan<byte> keyFilePath, int algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> value, Span<byte> output, ref int outLen);

    int GenerateAndWrapDek(ReadOnlySpan<byte> service, Span<byte> output, ref int outLen);

    int EncryptWrapped(ReadOnlySpan<byte> service, ReadOnlySpan<byte> payload, int algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> plaintext, Span<byte> output, ref int outLen);

    int DecryptWrapped(ReadOnlySpan<byte> service, ReadOnlySpan<byte> payload, int algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> value, Span<byte> output, ref int outLen);

    int WrappedKeyRelease(ReadOnlySpan<byte> service, ReadOnlySpan<byte> payload);

    int OpenSecretFile(ReadOnlySpan<byte> path, Span<byte> output, ref int outLen);

    int UnwrapSecret(ReadOnlySpan<byte> service, ReadOnlySpan<byte> secretName,
        ReadOnlySpan<byte> wrapped, Span<byte> output, ref int outLen);

    int HardenProcess(uint flags);
}
