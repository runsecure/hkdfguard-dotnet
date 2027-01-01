using HkdfGuard.Abstractions;

namespace HkdfGuard.CryptoProvider.PipelineAgent;

/// <summary>What a <see cref="PipelineAgent"/> is started with. All of it is fixed for the agent's life.</summary>
public sealed class PipelineAgentOptions
{
    /// <summary>The native service whose hosts receive the DEK.</summary>
    public required string ServiceName { get; init; }

    /// <summary>
    /// The hosts.toml naming each host the DEK may be sealed to, with its pinned delivery key
    /// fingerprint. Keep it in the repository, changed only through review: it decides who can read
    /// the release. The tool refuses one that anyone but this user or root can change.
    /// </summary>
    public required string HostsFile { get; init; }

    /// <summary>Stamped on every value: the version each host registers the DEK's key file under. Not negative.</summary>
    public required int KeyVersion { get; init; }

    /// <summary>The one algorithm the DEK is used with, which each host must configure for its key file.</summary>
    public required AeadAlgorithm Algorithm { get; init; }

    /// <summary>
    /// The one the hosts read values with. Every value the tool returns is parsed with it, so one no
    /// host could read - one over its length limit - fails here instead. Null is a new DefaultFormatProvider.
    /// </summary>
    public IEncryptedFormatProvider? FormatProvider { get; init; }

    /// <summary>
    /// The full path of hkdfguard-pipeline. It is never looked up on PATH, since whatever runs is given
    /// the secrets.
    /// </summary>
    public string ToolPath { get; init; } = PipelineAgent.DefaultToolPath;

    /// <summary>
    /// An existing folder for the agent's socket, that only this user or root can change, all the way
    /// up. Null is $XDG_RUNTIME_DIR.
    /// </summary>
    public string? AgentFolder { get; init; }

    /// <summary>
    /// How long the agent may live before it wipes the DEK and ends by itself: whole seconds,
    /// <see cref="PipelineAgent.MinLifetime"/> to <see cref="PipelineAgent.MaxLifetime"/>. An hour by default.
    /// </summary>
    public TimeSpan Lifetime { get; init; } = PipelineAgent.DefaultLifetime;

    // How long a call may take before the tool is taken to have hung. An export seals and signs for
    // every host. Shorter in tests.
    internal TimeSpan CallTimeout { get; init; } = TimeSpan.FromSeconds(60);
    internal TimeSpan ExportTimeout { get; init; } = TimeSpan.FromMinutes(5);
}
