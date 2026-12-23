using System.Security.Cryptography;
using HkdfGuard.Abstractions;
using HkdfGuard.Native.Interop.Internal;
using HkdfGuard.Native.Interop.Test.TestHelpers;

namespace HkdfGuard.Native.Interop.Test;

/// <summary>
/// The rules every call follows, checked against a fake native API on every OS: pre-checks before
/// any native call, NotSupported for a missing group without a call, the written count copied back,
/// and a count outside the buffer refused with the output zeroed.
/// </summary>
public class NativeBindingTests
{
    private const string Service = "com.hkdfguard.test";
    private const string KeyFile = "/etc/orders/keys/v1.key";

    private static readonly byte[] Payload = [1, 2, 3, 4];

    // --- Each call reaches its function with its arguments ---------------------------------------

    [Fact]
    public void Encrypt_PassesServicePathAlgorithmAndCapacity_AndReturnsTheStatusAndCount()
    {
        var api = new FakeNativeApi { Written = 40 };
        var value = new byte[41];

        var status = new NativeBinding(api).Encrypt(Service, KeyFile, AeadAlgorithm.ChaCha20Poly1305, "aad"u8, "secret"u8, value, out var written);

        Assert.Equal(NativeStatus.Ok, status);
        Assert.Equal(40, written);
        var call = Assert.Single(api.Calls);
        Assert.Equal("encrypt", call.Function);
        Assert.Equal([Service, KeyFile], call.Strings);
        Assert.Equal(2, call.Algorithm);
        Assert.Equal(41, call.Capacity);
        Assert.Equal(6, call.InputLength);
    }

    [Fact]
    public void Decrypt_PassesItsArguments()
    {
        var api = new FakeNativeApi { Written = 3 };

        var status = new NativeBinding(api).Decrypt(Service, KeyFile, AeadAlgorithm.Aes256Gcm, default, "QUJD"u8, new byte[8], out var written);

        Assert.Equal(NativeStatus.Ok, status);
        Assert.Equal(3, written);
        var call = Assert.Single(api.Calls);
        Assert.Equal(("decrypt", 1, 8, 4), (call.Function, call.Algorithm, call.Capacity, call.InputLength));
    }

    [Fact]
    public void TheWrappedFunctions_PassTheServiceAndPayload()
    {
        var api = new FakeNativeApi { Written = 0 };
        var binding = new NativeBinding(api);

        binding.GenerateAndWrapDek(Service, new byte[HkdfGuardNative.WrappedMaxLength], out _);
        binding.EncryptWrapped(Service, Payload, AeadAlgorithm.Aes256Gcm, default, "x"u8, new byte[41], out _);
        binding.DecryptWrapped(Service, Payload, AeadAlgorithm.Aes256Gcm, default, "QUJD"u8, new byte[8], out _);
        binding.ReleaseWrappedKey(Service, Payload);

        Assert.Equal(["generate_and_wrap_dek", "encrypt_wrapped", "decrypt_wrapped", "wrapped_key_release"], api.Calls.Select(c => c.Function));
        Assert.All(api.Calls, c => Assert.Equal(Service, c.Strings[0]));
        Assert.Equal(Payload.Length, api.Calls[^1].InputLength);
    }

    [Fact]
    public void TheSecretFunctions_PassPathServiceAndName()
    {
        var api = new FakeNativeApi { Written = 0 };
        var binding = new NativeBinding(api);

        binding.OpenSecretFile("/etc/orders/cert.pass", new byte[HkdfGuardNative.SecretWrappedMaxLength], out _);
        binding.UnwrapSecret(Service, "cert.password", Payload, new byte[HkdfGuardNative.SecretMaxLength], out _);

        Assert.Equal(["/etc/orders/cert.pass"], api.Calls[0].Strings);
        Assert.Equal([Service, "cert.password"], api.Calls[1].Strings);
    }

    [Fact]
    public void AFailureStatus_IsReturned_WithTheCountTheLibraryReported()
    {
        // BUFFER_TOO_SMALL reports the capacity to retry with.
        var api = new FakeNativeApi { Status = (int)NativeStatus.BufferTooSmall, Written = 41 };

        var status = new NativeBinding(api).Encrypt(Service, KeyFile, AeadAlgorithm.Aes256Gcm, default, "x"u8, new byte[4], out var written);

        Assert.Equal(NativeStatus.BufferTooSmall, status);
        Assert.Equal(41, written);
    }

    [Fact]
    public void AFailedDecrypt_LeavesNothingInTheOutput_EvenIfTheLibraryWroteThere()
    {
        // A library breaking its contract: plaintext written, then a failure returned.
        var api = new FakeNativeApi { Status = (int)NativeStatus.CiphertextAuthFailed, OnCall = output => "PLAINTEXT"u8.CopyTo(output) };
        var output = new byte[64];

        var status = new NativeBinding(api).Decrypt(Service, KeyFile, AeadAlgorithm.Aes256Gcm, default, new byte[40], output, out _);
        Assert.NotEqual(NativeStatus.Ok, status);
        Assert.All(output, b => Assert.Equal(0, b));

        output = new byte[64];
        status = new NativeBinding(api).DecryptWrapped(Service, new byte[100], AeadAlgorithm.Aes256Gcm, default, new byte[40], output, out _);
        Assert.NotEqual(NativeStatus.Ok, status);
        Assert.All(output, b => Assert.Equal(0, b));
    }

    [Fact]
    public void AStringLongerThanTheStackBuffer_ReachesTheLibraryWhole()
    {
        var api = new FakeNativeApi { Written = 0 };
        var longPath = "/srv/" + new string('k', 3000) + "/v1.key";

        new NativeBinding(api).Encrypt(Service, longPath, AeadAlgorithm.Aes256Gcm, default, default, new byte[41], out _);

        Assert.Equal(longPath, api.Calls.Single().Strings[1]);
    }

    [Fact]
    public void ANonAsciiString_ReachesTheLibraryAsUtf8()
    {
        var api = new FakeNativeApi { Written = 0 };

        new NativeBinding(api).OpenSecretFile("/srv/clés/secret", new byte[16], out _);

        Assert.Equal("/srv/clés/secret", api.Calls.Single().Strings[0]);
    }

    // --- Pre-checks: refused before any native call ----------------------------------------------

    [Fact]
    public void ANullString_IsRefused_BeforeTheCall()
    {
        var api = new FakeNativeApi();

        Assert.Throws<ArgumentNullException>(() => new NativeBinding(api).Encrypt(null!, KeyFile, AeadAlgorithm.Aes256Gcm, default, default, new byte[41], out _));
        Assert.Throws<ArgumentNullException>(() => new NativeBinding(api).Encrypt(Service, null!, AeadAlgorithm.Aes256Gcm, default, default, new byte[41], out _));
        Assert.Throws<ArgumentNullException>(() => new NativeBinding(api).UnwrapSecret(Service, null!, Payload, new byte[256], out _));
        Assert.Empty(api.Calls);
    }

    [Fact]
    public void AStringWithANul_IsRefused_BeforeTheCall()
    {
        var api = new FakeNativeApi();

        var ex = Assert.Throws<ArgumentException>(() => new NativeBinding(api).Decrypt(Service, "/etc/keys/v1.key\0.evil", AeadAlgorithm.Aes256Gcm, default, "QUJD"u8, new byte[8], out _));

        Assert.Equal("keyFilePath", ex.ParamName);
        Assert.Empty(api.Calls);
    }

    [Fact]
    public void AStringWithAnUnpairedSurrogate_IsRefused_RatherThanBecomingAReplacementCharacter()
    {
        var api = new FakeNativeApi();

        var ex = Assert.Throws<ArgumentException>(() => new NativeBinding(api).GenerateAndWrapDek("com.\ud800x", new byte[284], out _));

        Assert.Equal("service", ex.ParamName);
        Assert.Empty(api.Calls);
    }

    [Fact]
    public void AnOutputOverlappingAnInput_IsRefused_BeforeTheCall()
    {
        var api = new FakeNativeApi();
        var buffer = new byte[64];
        var binding = new NativeBinding(api);

        Assert.Throws<ArgumentException>(() => binding.Encrypt(Service, KeyFile, AeadAlgorithm.Aes256Gcm, default, buffer.AsSpan(0, 8), buffer.AsSpan(4, 41), out _));
        Assert.Throws<ArgumentException>(() => binding.Decrypt(Service, KeyFile, AeadAlgorithm.Aes256Gcm, buffer.AsSpan(0, 8), buffer.AsSpan(40, 8), buffer.AsSpan(4, 20), out _));
        Assert.Throws<ArgumentException>(() => binding.EncryptWrapped(Service, buffer.AsSpan(0, 8), AeadAlgorithm.Aes256Gcm, default, default, buffer.AsSpan(4, 41), out _));
        Assert.Throws<ArgumentException>(() => binding.UnwrapSecret(Service, "name", buffer.AsSpan(0, 8), buffer.AsSpan(4, 20), out _));
        Assert.Empty(api.Calls);
    }

    [Fact]
    public void AdjacentBuffers_AreNotAnOverlap()
    {
        var api = new FakeNativeApi { Written = 0 };
        var buffer = new byte[64];

        new NativeBinding(api).Encrypt(Service, KeyFile, AeadAlgorithm.Aes256Gcm, default, buffer.AsSpan(0, 8), buffer.AsSpan(8, 41), out _);

        Assert.Single(api.Calls);
    }

    // --- Capabilities ------------------------------------------------------------------------------

    [Theory]
    [InlineData(NativeCapabilities.Secrets | NativeCapabilities.Hardening | NativeCapabilities.Wrapped, "encrypt")]
    [InlineData(NativeCapabilities.Secrets | NativeCapabilities.Hardening | NativeCapabilities.Wrapped, "decrypt")]
    [InlineData(NativeCapabilities.Aead | NativeCapabilities.Hardening | NativeCapabilities.Wrapped, "open_secret_file")]
    [InlineData(NativeCapabilities.Aead | NativeCapabilities.Hardening | NativeCapabilities.Wrapped, "unwrap_secret")]
    [InlineData(NativeCapabilities.Aead | NativeCapabilities.Secrets | NativeCapabilities.Hardening, "generate_and_wrap_dek")]
    [InlineData(NativeCapabilities.Aead | NativeCapabilities.Secrets | NativeCapabilities.Hardening, "encrypt_wrapped")]
    [InlineData(NativeCapabilities.Aead | NativeCapabilities.Secrets | NativeCapabilities.Hardening, "decrypt_wrapped")]
    [InlineData(NativeCapabilities.Aead | NativeCapabilities.Secrets | NativeCapabilities.Hardening, "wrapped_key_release")]
    [InlineData(NativeCapabilities.Aead | NativeCapabilities.Secrets | NativeCapabilities.Wrapped, "harden_process_with_flags")]
    public void ACallIntoAMissingGroup_ReturnsNotSupported_WithoutCallingNativeCode(NativeCapabilities capabilities, string function)
    {
        var api = new FakeNativeApi { Capabilities = capabilities };

        var status = Invoke(new NativeBinding(api), function, out var written);

        Assert.Equal(NativeStatus.NotSupported, status);
        Assert.Equal(0, written);
        Assert.Empty(api.Calls);
    }

    [Fact]
    public void AMissingGroup_StillChecksArgumentsFirst()
    {
        var api = new FakeNativeApi { Capabilities = NativeCapabilities.None };

        Assert.Throws<ArgumentException>(() => new NativeBinding(api).Encrypt(Service, "bad\0path", AeadAlgorithm.Aes256Gcm, default, default, new byte[41], out _));
    }

    [Theory]
    [InlineData("encrypt_wrapped")]
    [InlineData("encrypt")]
    public void NotSupported_IsDescribed(string function)
    {
        var api = new FakeNativeApi { Capabilities = NativeCapabilities.None };
        var status = Invoke(new NativeBinding(api), function, out _);

        Assert.NotNull(StatusDescriptions.Common(status));
    }

    // --- A count outside the buffer breaks the native contract -----------------------------------

    [Theory]
    [InlineData("encrypt", -1)]
    [InlineData("encrypt", 42)]
    [InlineData("decrypt", 9)]
    [InlineData("decrypt", int.MinValue)]
    [InlineData("generate_and_wrap_dek", 285)]
    [InlineData("encrypt_wrapped", 42)]
    [InlineData("decrypt_wrapped", 9)]
    [InlineData("open_secret_file", 511)]
    [InlineData("unwrap_secret", 257)]
    public void AnOkCountOutsideTheBuffer_ZeroesTheOutput_AndThrows(string function, int reported)
    {
        // The library "writes" into the output, then reports a count it couldn't have written.
        var api = new FakeNativeApi { Written = reported, OnCall = o => o.Fill(0xAA) };
        var buffers = Buffers(function);

        var ex = Assert.Throws<CryptographicException>(() => InvokeWith(new NativeBinding(api), function, buffers.Output));

        Assert.Contains($"hkdfguard_{function}", ex.Message);
        Assert.Contains(reported.ToString(System.Globalization.CultureInfo.InvariantCulture), ex.Message);
        Assert.All(buffers.Output, b => Assert.Equal(0, b));
    }

    [Fact]
    public void AFailedCall_ReportingAnOutOfRangeCount_IsNotAContractBreak()
    {
        // Only Ok makes a promise about the output; a failure's count is the library's to report.
        var api = new FakeNativeApi { Status = (int)NativeStatus.CiphertextAuthFailed, Written = -1 };

        var status = new NativeBinding(api).Decrypt(Service, KeyFile, AeadAlgorithm.Aes256Gcm, default, "QUJD"u8, new byte[8], out _);

        Assert.Equal(NativeStatus.CiphertextAuthFailed, status);
    }

    [Fact]
    public void AnOkCountFillingTheBufferExactly_IsAccepted()
    {
        var api = new FakeNativeApi { Written = 8 };

        var status = new NativeBinding(api).Decrypt(Service, KeyFile, AeadAlgorithm.Aes256Gcm, default, "QUJD"u8, new byte[8], out var written);

        Assert.Equal((NativeStatus.Ok, 8), (status, written));
    }

    private sealed record CallBuffers(byte[] Output);

    private static CallBuffers Buffers(string function) => new(function switch
    {
        "encrypt" or "encrypt_wrapped" => new byte[41],
        "decrypt" or "decrypt_wrapped" => new byte[8],
        "generate_and_wrap_dek" => new byte[HkdfGuardNative.WrappedMaxLength],
        "open_secret_file" => new byte[HkdfGuardNative.SecretWrappedMaxLength],
        _ => new byte[HkdfGuardNative.SecretMaxLength],
    });

    private static NativeStatus Invoke(NativeBinding binding, string function, out int written)
    {
        written = 0;
        if (function is "wrapped_key_release")
            return binding.ReleaseWrappedKey(Service, Payload);
        if (function is "harden_process_with_flags")
            return binding.HardenProcess(0);
        return InvokeWith(binding, function, Buffers(function).Output, out written);
    }

    private static NativeStatus InvokeWith(NativeBinding binding, string function, byte[] output) => InvokeWith(binding, function, output, out _);

    private static NativeStatus InvokeWith(NativeBinding binding, string function, byte[] output, out int written) => function switch
    {
        "encrypt" => binding.Encrypt(Service, KeyFile, AeadAlgorithm.Aes256Gcm, default, "x"u8, output, out written),
        "decrypt" => binding.Decrypt(Service, KeyFile, AeadAlgorithm.Aes256Gcm, default, "QUJD"u8, output, out written),
        "generate_and_wrap_dek" => binding.GenerateAndWrapDek(Service, output, out written),
        "encrypt_wrapped" => binding.EncryptWrapped(Service, Payload, AeadAlgorithm.Aes256Gcm, default, "x"u8, output, out written),
        "decrypt_wrapped" => binding.DecryptWrapped(Service, Payload, AeadAlgorithm.Aes256Gcm, default, "QUJD"u8, output, out written),
        "open_secret_file" => binding.OpenSecretFile("/etc/orders/cert.pass", output, out written),
        "unwrap_secret" => binding.UnwrapSecret(Service, "cert.password", Payload, output, out written),
        _ => throw new ArgumentOutOfRangeException(nameof(function), function, null),
    };
}
