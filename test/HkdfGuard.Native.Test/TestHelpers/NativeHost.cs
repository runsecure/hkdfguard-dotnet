using System.Diagnostics;
using HkdfGuard.Native.Interop;
using HkdfGuard.Native.Interop.Test.TestHelpers;

namespace HkdfGuard.Native.Test.TestHelpers;

/// <summary>
/// The installed native library and its hkdfguard command, for the integration tests: key files
/// made from a fresh wrapped DEK, or from a given DEK through hkdfguard wrap --dek-stdin.
/// </summary>
internal static class NativeHost
{
    private static readonly TimeSpan ToolTimeout = TimeSpan.FromSeconds(60);

    public static string Service => NativeTestEnvironment.ProvisionedService;

    /// <summary>The hkdfguard command installed with the library, or null if it can't be found.</summary>
    public static string? Tool
    {
        get
        {
            if (OperatingSystem.IsLinux())
                return File.Exists("/usr/bin/hkdfguard") ? "/usr/bin/hkdfguard" : null;
            if (OperatingSystem.IsMacOS())
                return MacOsTestEnvironment.ProvisioningTool;
            if (OperatingSystem.IsWindows())
            {
                // The known folder, not the ProgramFiles variable, which any process can change.
                var tool = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "HkdfGuard", "v1", "hkdfguard.exe");
                return File.Exists(tool) ? tool : null;
            }

            return null;
        }
    }

    /// <summary>A key file holding a DEK the library generates, written as hkdfguard wrap writes one.</summary>
    public static async Task<string> NewKeyFileAsync(string directory, string? service = null)
    {
        var path = Path.Combine(directory, $"{Guid.NewGuid():N}.key");
        await TestDirectories.WriteKeyFileAsync(path, NewPayload(service ?? Service));
        return path;
    }

    /// <summary>A fresh DEK, wrapped under the service's KEK.</summary>
    public static byte[] NewPayload(string service)
    {
        var payload = new byte[HkdfGuardNative.WrappedMaxLength];
        var status = HkdfGuardNative.GenerateAndWrapDek(service, payload, out var written);
        Assert.True(status == NativeStatus.Ok, $"generate_and_wrap_dek: {status} ({HkdfGuardNative.Describe(status)})");
        return payload[..written];
    }

    /// <summary>
    /// Delivers <paramref name="dek"/> into a new key file with hkdfguard wrap --dek-stdin, as a
    /// pipeline does. A missing command fails the test: the native suite must run in full.
    /// </summary>
    public static Task<string> WrapAsync(string directory, ReadOnlyMemory<byte> dek)
        => WrapAsync(directory, async stdin =>
        {
            await using var writer = new StreamWriter(stdin, leaveOpen: true);
            await writer.WriteAsync(Convert.ToBase64String(dek.Span));
        });

    /// <summary>
    /// Protects <paramref name="secret"/> into a new protected-secret file with
    /// hkdfguard protect --secret-stdin, as a deployment does, and returns the file's path.
    /// </summary>
    public static async Task<string> ProtectAsync(string directory, string secretName, string secret)
    {
        var path = Path.Combine(directory, $"{secretName}-{Guid.NewGuid():N}.secret");
        await RunToolAsync(["protect", "--service-name", Service, "--secret-name", secretName, "--secret-stdin", "--key-file-path", path],
            async stdin =>
            {
                await using var writer = new StreamWriter(stdin, leaveOpen: true);
                await writer.WriteAsync(secret);
            });
        return path;
    }

    /// <summary>
    /// Runs hkdfguard wrap --dek-stdin into a new key file, with <paramref name="writeDek"/> writing
    /// its standard input - a pipeline's IPipelineDataProtector.WriteDekAsync, for one.
    /// </summary>
    public static async Task<string> WrapAsync(string directory, Func<Stream, Task> writeDek)
    {
        var path = Path.Combine(directory, $"{Guid.NewGuid():N}.key");
        await RunToolAsync(["wrap", "--key-file-path", path, "--service-name", Service, "--dek-stdin"], writeDek);
        return path;
    }

    // Runs the hkdfguard command with writeInput on its standard input; a non-zero exit fails the test.
    private static async Task RunToolAsync(string[] arguments, Func<Stream, Task> writeInput)
    {
        var tool = Tool ?? throw new InvalidOperationException(
            "The hkdfguard command was not found beside the installed native library; it is installed with the library's package.");
        var start = new ProcessStartInfo(tool)
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var argument in arguments)
            start.ArgumentList.Add(argument);

        using var process = Process.Start(start)!;
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        await writeInput(process.StandardInput.BaseStream);
        process.StandardInput.Close();

        using var timeout = new CancellationTokenSource(ToolTimeout);
        await process.WaitForExitAsync(timeout.Token);
        Assert.True(process.ExitCode == 0, $"hkdfguard {arguments[0]} exited {process.ExitCode}: {await stdout}{await stderr}");
    }

    /// <summary>
    /// A key file in the layout hkdfguard wrote before 0.9.4 added dek_created_at: the same payload
    /// with those 8 bytes taken out. They sit at offset 77 on macOS (after the 32-byte fingerprint,
    /// suite byte, 32-byte salt and 12-byte nonce), at 40 on Windows (after the version, provider
    /// type, reserved, key id and 32-byte salt), and at 48 + key_id_len on Linux.
    /// </summary>
    public static async Task<string> NewPre094KeyFileAsync(string directory)
    {
        const int MacOsCreatedAtOffset = 32 + 1 + 32 + 12;
        const int WindowsCreatedAtOffset = 1 + 1 + 2 + 4 + 32;

        var payload = NewPayload(Service);
        var createdAt = OperatingSystem.IsMacOS() ? MacOsCreatedAtOffset
            : OperatingSystem.IsWindows() ? WindowsCreatedAtOffset
            : 48 + BitConverter.ToUInt16(payload, 2); // key_id_len, little-endian on every supported platform
        var old = payload[..createdAt].Concat(payload[(createdAt + 8)..]).ToArray();

        var path = Path.Combine(directory, $"{Guid.NewGuid():N}.key");
        await TestDirectories.WriteKeyFileAsync(path, old);
        return path;
    }
}

/// <summary>
/// A native integration test that needs the installed policy to set one value, which the test
/// can't set itself: a production library reads only its system policy. Opt-in through an
/// environment variable that states the value, like HKDFGUARD_TEST_KEY_FILE_ROOTS. Run these
/// alone (they assume no other test holds native sessions) and restore the policy afterwards.
/// </summary>
public sealed class NativePolicyFactAttribute(string variable, string value) : FactAttribute
{
    public bool NeedsKeyFileDirectory { get; set; }

    public override string? Skip
    {
        get => base.Skip
               ?? new WrappedKeysFactAttribute { NeedsKeyFileDirectory = NeedsKeyFileDirectory }.Skip
               ?? (Environment.GetEnvironmentVariable(variable) != value
                   ? $"Set {variable}={value} while the installed native policy sets it."
                   : null);
        set => base.Skip = value;
    }
}
