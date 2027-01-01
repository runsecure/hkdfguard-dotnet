using System.Diagnostics;
using System.Globalization;
using System.Net.Sockets;
using System.Text;
using HkdfGuard.Abstractions;
using HkdfGuard.DataEncryptionKey.FormatProvider;
using HkdfGuard.Diagnostics;
using HkdfGuard.Internal;

namespace HkdfGuard.CryptoProvider.PipelineAgent;

/// <summary>
/// Encrypts a pipeline's secrets under a data encryption key (DEK) that never enters this process. It
/// drives hkdfguard-pipeline, the native library's pipeline tool: <see cref="StartAsync"/> has the tool
/// generate the DEK in an agent process of its own, in locked memory; <see cref="Encrypt"/> sends it one
/// value at a time; and <see cref="ExportSealedAsync"/> has it seal the DEK, signed, to each host pinned
/// when it started, and end. Every pipeline secret writer takes one where it takes a PipelineDataProtector:
/// <code>
/// await using var agent = await PipelineAgent.StartAsync(new PipelineAgentOptions
/// {
///     ServiceName = "com.company.orders", HostsFile = "deploy/hosts.toml",
///     KeyVersion = 3, Algorithm = AeadAlgorithm.Aes256Gcm,
/// });
/// using var writer = new AwsSecretsManagerSecretPipelineWriter(agent, ["prod/orders#db-password"]);
/// await writer.PullSecretsAsync();
/// writer.WriteJsonSecrets("out/secrets.json");
/// var release = await agent.ExportSealedAsync("out/release", new ExportSealedOptions
/// {
///     ExpiresIn = TimeSpan.FromMinutes(15), SigningKeyFile = "signer.key",
/// });
/// // Deliver secrets.json, and each release.Hosts[i].EnvelopeFile to its host, for
/// // hkdfguard wrap --dek-envelope-file.
/// </code>
/// Write the encrypted secrets before exporting: the agent ends with its one export, so nothing can be
/// encrypted under that DEK afterwards. It is safe for concurrent use.
/// <para>
/// <b>Requirements.</b> The tool runs on Linux only; elsewhere, use PipelineDataProtector. The agent
/// needs 4 MiB of lockable memory (<c>ulimit -l</c>), and a folder for its socket that only this user or
/// root can change, all the way up: $XDG_RUNTIME_DIR, or <see cref="PipelineAgentOptions.AgentFolder"/>.
/// Nothing beneath /tmp will do.
/// </para>
/// <para>
/// <b>What is exposed.</b> A value goes to the tool on its standard input, never as an argument, and the
/// tool is given none of this process's environment but PATH, HOME, LANG and TZ, so no cloud, vault or CI
/// credential reaches it. A secret's name - the identifier its value is bound to - is an argument, which
/// every account on the machine may be able to read while the call runs, and the release's manifest.json
/// lists every name. Don't put anything secret in a name.
/// </para>
/// <para>
/// While the agent runs, any process of the same user can use it: to encrypt a value, to end it, or to
/// export it, though only to the hosts pinned when it started. None can read its DEK. If this process
/// ends without stopping or exporting it, as Ctrl-C would end it, the agent stays until
/// <see cref="PipelineAgentOptions.Lifetime"/> runs out or the CI runner ends the job's processes, and
/// then wipes the DEK.
/// </para>
/// </summary>
public sealed class PipelineAgent : IPipelineValueEncryptor, IAsyncDisposable
{
    /// <summary>Where the native library's documentation installs hkdfguard-pipeline.</summary>
    public const string DefaultToolPath = "/usr/local/bin/hkdfguard-pipeline";

    /// <summary>
    /// The longest value the tool encrypts, in UTF-8 bytes. The format provider's own limit is usually
    /// far lower: about 3 KB for DefaultFormatProvider's default.
    /// </summary>
    public const int MaxPlaintextLength = 1024 * 1024;

    // What start prints the agent's socket after.
    private const string AgentVariable = "HKDFGUARD_PIPELINE_AGENT=";

    /// <summary>How long an agent lives unless told otherwise: an hour.</summary>
    public static readonly TimeSpan DefaultLifetime = TimeSpan.FromHours(1);

    /// <summary>The shortest an agent, or an envelope, may live: a minute.</summary>
    public static readonly TimeSpan MinLifetime = TimeSpan.FromMinutes(1);

    /// <summary>The longest an agent, or an envelope, may live: a day.</summary>
    public static readonly TimeSpan MaxLifetime = TimeSpan.FromHours(24);

    private readonly string _tool;
    private readonly string _socket;
    private readonly IEncryptedFormatProvider _formatProvider;
    private readonly TimeSpan _callTimeout;
    private readonly TimeSpan _exportTimeout;

    // One export or stop at a time.
    private readonly SemaphoreSlim _ending = new(1, 1);

    // Guards what follows.
    private readonly Lock _gate = new();
    private int _encrypting;            // Encrypt calls under way
    private TaskCompletionSource? _idle; // set while an export or stop is: completed when _encrypting is 0
    private bool _ended;                // exported or stopped
    private bool _disposed;

    private PipelineAgent(string tool, string socket, PipelineAgentOptions options)
    {
        _tool = tool;
        _socket = socket;
        _formatProvider = options.FormatProvider ?? new DefaultFormatProvider();
        _callTimeout = options.CallTimeout;
        _exportTimeout = options.ExportTimeout;
        KeyVersion = options.KeyVersion;
        Algorithm = options.Algorithm;
    }

    /// <summary>The version stamped on every value, which each host's KeyFiles entry must name.</summary>
    public int KeyVersion { get; }

    /// <summary>The one algorithm the DEK is used with, which each host's KeyFiles entry must name.</summary>
    public AeadAlgorithm Algorithm { get; }

    /// <summary>
    /// Has the tool check the hosts file and every key it pins, generate a DEK in a new agent process,
    /// and leave it running. Dispose the agent, or export it, when done.
    /// </summary>
    /// <param name="options">What to start it with</param>
    /// <param name="cancellationToken">Cancels the start: once the tool has said where its agent is, that
    /// agent is ended</param>
    /// <exception cref="PlatformNotSupportedException">This isn't Linux</exception>
    /// <exception cref="ArgumentException">An option the tool isn't run with</exception>
    /// <exception cref="FileNotFoundException">The tool isn't there</exception>
    /// <exception cref="PipelineToolException">The tool refused</exception>
    /// <exception cref="PipelineAgentException">The tool didn't answer, or didn't say where its agent is</exception>
    public static async Task<PipelineAgent> StartAsync(PipelineAgentOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!OperatingSystem.IsLinux())
            throw new PlatformNotSupportedException("hkdfguard-pipeline runs on Linux only: use HkdfGuard.CryptoProvider.Managed's PipelineDataProtector.");

        ServiceNames.ThrowIfInvalid(options.ServiceName, nameof(options.ServiceName));
        ArgumentOutOfRangeException.ThrowIfNegative(options.KeyVersion, nameof(options.KeyVersion));
        if (!Enum.IsDefined(options.Algorithm))
            throw new ArgumentOutOfRangeException(nameof(options.Algorithm), options.Algorithm, "Not an AeadAlgorithm.");
        ArgumentException.ThrowIfNullOrEmpty(options.ToolPath, nameof(options.ToolPath));
        if (!Path.IsPathFullyQualified(options.ToolPath))
            throw new ArgumentException("The tool's path must be a full path.", nameof(options.ToolPath));
        var folder = options.AgentFolder ?? Environment.GetEnvironmentVariable("XDG_RUNTIME_DIR");
        if (string.IsNullOrEmpty(folder))
        {
            throw new ArgumentException("There is no $XDG_RUNTIME_DIR here: set AgentFolder to a folder only this user can change, not beneath /tmp.",
                nameof(options.AgentFolder));
        }

        // Sealed, never plain: the agent then refuses to export the DEK in plaintext to anyone.
        string[] arguments =
        [
            "--service-name", options.ServiceName, "--export", "sealed", "--hosts", FullPath(options.HostsFile, nameof(options.HostsFile)),
            "--ttl", WholeSeconds(options.Lifetime, nameof(options.Lifetime)), "--agent-dir", FullPath(folder, nameof(options.AgentFolder)),
        ];
        cancellationToken.ThrowIfCancellationRequested();

        // Killed part-way, start could leave behind an agent nobody knows the socket of. So a
        // cancellation doesn't stop it: the agent is ended once its socket is known.
        var output = await PipelineTool.RunAsync(options.ToolPath, "start", arguments, default, options.CallTimeout, CancellationToken.None)
            .ConfigureAwait(false);
        var agent = new PipelineAgent(options.ToolPath, SocketPath(output), options);
        if (cancellationToken.IsCancellationRequested)
        {
            await agent.DisposeAsync().ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
        }

        return agent;
    }

    /// <summary>
    /// Has the agent encrypt plaintext bound to <paramref name="secretIdentifier"/>, which is an argument
    /// of the tool's: see the class. Blocks until the tool answers, some milliseconds: the writers
    /// encrypt each value as they read it, so none waits in memory.
    /// </summary>
    /// <param name="plaintext">The secret to protect. Not zeroed: the caller owns it (its UTF-8 copy
    /// inside this call is pinned, and zeroed)</param>
    /// <param name="secretIdentifier">The configuration key or file name the value will be stored under</param>
    /// <returns>The formatted, encrypted string</returns>
    /// <exception cref="ArgumentException">secretIdentifier is empty, not valid UTF-16 or holds a NUL; or
    /// plaintext isn't valid UTF-16, or is over <see cref="MaxPlaintextLength"/> bytes</exception>
    /// <exception cref="FormatException">No host could read the value: it is over the format provider's limit</exception>
    /// <exception cref="InvalidOperationException">The agent has been exported or stopped, or is being so</exception>
    /// <exception cref="ObjectDisposedException">This instance has been disposed</exception>
    /// <exception cref="PipelineToolException">The tool refused, as it does once the agent's lifetime has run out</exception>
    /// <exception cref="PipelineAgentException">The tool didn't answer, or printed something else</exception>
    public string Encrypt(ReadOnlySpan<char> plaintext, ReadOnlySpan<char> secretIdentifier)
    {
        var name = secretIdentifier.ToString();
        using var activity = HkdfGuardTelemetry.DataProtection.ActivitySource.StartActivity(ActivityNames.DataProtection.ProtectorEncrypt);
        if (HkdfGuardTelemetry.DataProtection.EnableSensitiveLogging)
            HkdfGuardTelemetry.DataProtection.LogSensitiveOperation(activity, ActivityNames.DataProtection.ProtectorEncrypt,
                (AttributeNames.Name, name), (AttributeNames.PlaintextLength, plaintext.Length));

        try
        {
            // The tool derives the same bytes itself; this is for its checks.
            ProtectedConfigurationPurpose.AadFor(secretIdentifier);
            if (secretIdentifier.Contains('\0'))
                throw new ArgumentException("The configuration key must not hold a NUL.", nameof(secretIdentifier));
            var length = Utf8Plaintext.GetPlaintextByteCount(plaintext, nameof(plaintext));
            if (length > MaxPlaintextLength)
                throw new ArgumentException($"The value is {length} bytes, over the tool's limit of {MaxPlaintextLength}.", nameof(plaintext));

            var bytes = ArrayUtility.AllocatePinned<byte>(length);
            try
            {
                Encoding.UTF8.GetBytes(plaintext, bytes);
                return Encrypt(bytes, name);
            }
            finally
            {
                ArrayUtility.ZeroMemory(bytes);
            }
        }
        catch (Exception ex)
        {
            HkdfGuardTelemetry.DataProtection.RecordFailure(activity, ex, name);
            throw;
        }
    }

    private string Encrypt(byte[] plaintext, string secretIdentifier)
    {
        string output;
        BeginEncrypt();
        try
        {
            string[] arguments =
            [
                "--agent", _socket, "--secret-name", secretIdentifier, "--purpose", "configuration",
                "--algorithm", Algorithm == AeadAlgorithm.ChaCha20Poly1305 ? "chachapoly" : "aesgcm256",
                "--key-version", KeyVersion.ToString(CultureInfo.InvariantCulture), "--value-stdin",
            ];
            output = PipelineTool.RunAsync(_tool, "encrypt", arguments, plaintext, _callTimeout, CancellationToken.None).GetAwaiter().GetResult();
        }
        finally
        {
            EndEncrypt();
        }

        var formatted = WithoutNewline(output);
        var value = new byte[formatted.Length]; // ciphertext, not secret
        var valueLength = _formatProvider.Parse(formatted, value, out var keyVersion);
        // Base64's padding tells apart lengths that take as many characters.
        var sealedMessage = new byte[valueLength];
        if (keyVersion != KeyVersion || !AeadValue.TryDecode(value.AsSpan(0, valueLength), sealedMessage, out var sealedLength)
            || sealedLength != plaintext.Length + AeadValue.Overhead)
            throw new PipelineAgentException("hkdfguard-pipeline encrypt printed something other than this value, encrypted.");
        return formatted;
    }

    /// <summary>
    /// Has the agent seal the DEK to every host pinned when it started, and end, wiping it. Write the
    /// encrypted secrets first: nothing can be encrypted, or exported again, afterwards.
    /// <para>
    /// A refusal, such as a signing key the tool can't read, leaves the agent running, so the call can be
    /// made again. Where the tool failed after sealing, writing the envelopes, its message says the agent
    /// has ended: start again with a new one. Dispose the agent after any failure.
    /// </para>
    /// </summary>
    /// <param name="folder">Made by the tool, in a folder that exists; it must not exist itself</param>
    /// <param name="options">How to seal it</param>
    /// <param name="cancellationToken">Cancels the export; the agent may or may not have ended</param>
    /// <exception cref="ArgumentException">An argument the tool isn't run with</exception>
    /// <exception cref="InvalidOperationException">The agent has been exported or stopped</exception>
    /// <exception cref="ObjectDisposedException">This instance has been disposed</exception>
    /// <exception cref="PipelineToolException">The tool refused</exception>
    /// <exception cref="PipelineAgentException">The tool didn't answer, or the DEK was sealed but the release can't be used</exception>
    public async Task<SealedRelease> ExportSealedAsync(string folder, ExportSealedOptions options, CancellationToken cancellationToken = default)
    {
        var path = FullPath(folder, nameof(folder));
        ArgumentNullException.ThrowIfNull(options);
        if (options.SigningKeyFile is null == options.SignerPublicKeyFile is null)
            throw new ArgumentException($"Give exactly one of {nameof(options.SigningKeyFile)} and {nameof(options.SignerPublicKeyFile)}.", nameof(options));
        var signed = options.SigningKeyFile is not null;
        string[] signer = signed
            ? ["--sign-key", FullPath(options.SigningKeyFile, nameof(options.SigningKeyFile))]
            : ["--unsigned", "--signer-public-key", FullPath(options.SignerPublicKeyFile, nameof(options.SignerPublicKeyFile))];
        string[] arguments =
            ["--agent", _socket, "--out", path, "--expires-in", WholeSeconds(options.ExpiresIn, nameof(options.ExpiresIn)), .. signer];

        await EndAsync(async () =>
        {
            lock (_gate)
                RequireRunning();
            await PipelineTool.RunAsync(_tool, "export", arguments, default, _exportTimeout, cancellationToken).ConfigureAwait(false);
        }, cancellationToken).ConfigureAwait(false);
        return ReleaseReader.Read(path, signed);
    }

    /// <summary>
    /// Ends the agent, which wipes the DEK and exports nothing. After <see cref="ExportSealedAsync"/>, or
    /// a second time, it does nothing. When it fails the agent may still be running, until its lifetime
    /// ends; it can be called again. <see cref="DisposeAsync"/> does the same without reporting a failure.
    /// </summary>
    /// <param name="cancellationToken">Cancels the call; the agent may or may not have ended</param>
    /// <exception cref="PipelineToolException">The tool refused</exception>
    /// <exception cref="PipelineAgentException">The tool didn't answer</exception>
    public async Task StopAsync(CancellationToken cancellationToken = default)
        => await EndAsync(async () =>
        {
            lock (_gate)
            {
                if (_ended)
                    return;
            }

            try
            {
                await PipelineTool.RunAsync(_tool, "stop", ["--agent", _socket], default, _callTimeout, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException && NothingListens())
            {
                // It ended by itself, or was killed.
            }
        }, cancellationToken).ConfigureAwait(false);

    /// <summary>
    /// Ends the agent as <see cref="StopAsync"/> does, unless it has been exported or stopped. A failure
    /// isn't thrown, so as not to hide the one that led here: it is recorded on the current activity, and
    /// the agent ends at the latest when its lifetime does. Call StopAsync first to be told.
    /// </summary>
    public async ValueTask DisposeAsync()
    {
        lock (_gate)
            _disposed = true;

        try
        {
            await StopAsync(CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            Activity.Current?.AddException(ex);
        }
    }

    /// <summary>Describes the agent by its algorithm and key version. It holds no key.</summary>
    public override string ToString() => $"PipelineAgent({Algorithm}, key version {KeyVersion})";

    private void BeginEncrypt()
    {
        lock (_gate)
        {
            RequireRunning();
            if (_idle is not null)
                throw new InvalidOperationException("This pipeline agent is being exported or stopped.");
            _encrypting++;
        }
    }

    private void EndEncrypt()
    {
        lock (_gate)
        {
            if (--_encrypting == 0)
                _idle?.TrySetResult();
        }
    }

    // Holds _gate.
    private void RequireRunning()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_ended)
            throw new InvalidOperationException("This pipeline agent has been exported or stopped.");
    }

    // Runs an export or a stop, which ends the agent unless it throws, once any before it and every
    // Encrypt under way is over. No other begins meanwhile.
    private async Task EndAsync(Func<Task> operation, CancellationToken cancellationToken)
    {
        await _ending.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var idle = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            lock (_gate)
            {
                _idle = idle;
                if (_encrypting == 0)
                    idle.SetResult();
            }

            await idle.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            await operation().ConfigureAwait(false);
            lock (_gate)
                _ended = true;
        }
        finally
        {
            lock (_gate)
                _idle = null;
            _ending.Release();
        }
    }

    // Whether nothing listens on the agent's socket: it ended by itself, or was killed.
    private bool NothingListens()
    {
        using var probe = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            probe.Connect(new UnixDomainSocketEndPoint(_socket));
            return false;
        }
        catch (SocketException ex)
        {
            // AddressNotAvailable is .NET's for ENOENT: the socket isn't there.
            return ex.SocketErrorCode is SocketError.ConnectionRefused or SocketError.AddressNotAvailable;
        }
    }

    private static string WithoutNewline(string output) => output.EndsWith('\n') ? output[..^1] : output;

    private static string SocketPath(string output)
    {
        var line = WithoutNewline(output);
        var path = line.StartsWith(AgentVariable, StringComparison.Ordinal) ? line[AgentVariable.Length..] : "";
        return Path.IsPathFullyQualified(path) && !path.Contains('\n')
            ? path
            : throw new PipelineAgentException(
                "hkdfguard-pipeline start didn't print its agent's socket, so an agent may be left running until its lifetime ends.");
    }

    // duration as the tool takes one.
    private static string WholeSeconds(TimeSpan duration, string name)
        => duration >= MinLifetime && duration <= MaxLifetime && duration.Ticks % TimeSpan.TicksPerSecond == 0
            ? ((long)duration.TotalSeconds).ToString(CultureInfo.InvariantCulture)
            : throw new ArgumentOutOfRangeException(name, duration, $"It must be whole seconds, from {MinLifetime} to {MaxLifetime}.");

    private static string FullPath(string? path, string name)
    {
        ArgumentException.ThrowIfNullOrEmpty(path, name);
        return path.Contains('\0') ? throw new ArgumentException("A path can't hold a NUL.", name) : Path.GetFullPath(path);
    }
}
