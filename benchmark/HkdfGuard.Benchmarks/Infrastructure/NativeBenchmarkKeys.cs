using HkdfGuard.Abstractions;
using HkdfGuard.DataEncryptionKey;
using HkdfGuard.Native;
using HkdfGuard.Native.Interop;

namespace HkdfGuard.Benchmarks.Infrastructure;

/// <summary>Where a native benchmark's key lives.</summary>
public enum NativeKeyStorage
{
    /// <summary>A key file the native library opens (hkdfguard_encrypt / hkdfguard_decrypt).</summary>
    KeyFile,

    /// <summary>A native ephemeral key: a payload held in memory (hkdfguard_encrypt_wrapped / _decrypt_wrapped).</summary>
    NativeEphemeral,
}

/// <summary>
/// Native keys for the benchmarks, on a host provisioned as the native integration tests are:
/// HKDFGUARD_TEST_SERVICE names the service, and on Linux key files go in
/// /var/lib/hkdfguard/keys/&lt;user&gt;-tests (scripts/provision-linux-test-key.sh), or the folder
/// HKDFGUARD_BENCHMARK_KEY_DIR names. Each BenchmarkDotNet case runs in its own process, so one
/// key file per case stays far below the policy's max_sessions.
/// </summary>
internal sealed class NativeBenchmarkKeys : IAsyncDisposable
{
    public const string ServiceVariable = "HKDFGUARD_TEST_SERVICE";
    public const string KeyDirectoryVariable = "HKDFGUARD_BENCHMARK_KEY_DIR";

    private readonly List<string> _keyFiles = [];

    public static string Service
        => Environment.GetEnvironmentVariable(ServiceVariable) is { Length: > 0 } service
            ? service
            : throw new InvalidOperationException($"Set {ServiceVariable} to a provisioned service to run the native benchmarks.");

    public NativeCryptoProviderFactory Factory { get; } = new();

    /// <summary>A provider over a fresh DEK, opened as <paramref name="storage"/> says.</summary>
    public async Task<ICryptoProvider> CreateProviderAsync(NativeKeyStorage storage, AeadAlgorithm algorithm)
        => storage == NativeKeyStorage.KeyFile
            ? await Factory.OpenKeyFileAsync(Service, await NewKeyFileAsync(), algorithm)
            : await Factory.CreateNativeEphemeralAsync(Service, algorithm);

    /// <summary>A ring holding one such key at version 1, allowing values up to 1 MiB.</summary>
    public async Task<KeyRing> CreateRingAsync(NativeKeyStorage storage, AeadAlgorithm algorithm)
    {
        var builder = new KeyRingBuilder()
            .WithServiceName(Service)
            .WithCryptoProviderFactory(Factory)
            .WithAlgorithm(algorithm)
            .WithFormatProvider(BenchmarkKeys.LargeFormat())
            .WithoutEphemeralKeyRotation();
        builder = storage == NativeKeyStorage.KeyFile
            ? builder.WithKeyFile(1, await NewKeyFileAsync())
            : builder.WithEphemeralKeyStorage(EphemeralKeyStorage.Native).WithEphemeralKey(1);
        return await builder.BuildAsync();
    }

    private async Task<string> NewKeyFileAsync()
    {
        var payload = new byte[HkdfGuardNative.WrappedMaxLength];
        var status = HkdfGuardNative.GenerateAndWrapDek(Service, payload, out var written);
        if (status != NativeStatus.Ok)
            throw new InvalidOperationException($"generate_and_wrap_dek under '{Service}': {status} ({HkdfGuardNative.Describe(status)})");

        var path = Path.Combine(KeyDirectory(), $"benchmark-{Guid.NewGuid():N}.key");
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite; // the library refuses a file others could rewrite
        await using (var stream = new FileStream(path, options))
            await stream.WriteAsync(payload.AsMemory(0, written));

        _keyFiles.Add(path);
        return path;
    }

    private static string KeyDirectory()
    {
        if (Environment.GetEnvironmentVariable(KeyDirectoryVariable) is { Length: > 0 } directory)
            return directory;
        if (OperatingSystem.IsLinux())
            return Path.Combine("/var/lib/hkdfguard/keys", $"{Environment.UserName}-tests"); // beneath a default key file root
        return Path.GetTempPath();
    }

    public ValueTask DisposeAsync()
    {
        foreach (var path in _keyFiles)
            File.Delete(path);
        return ValueTask.CompletedTask;
    }
}
