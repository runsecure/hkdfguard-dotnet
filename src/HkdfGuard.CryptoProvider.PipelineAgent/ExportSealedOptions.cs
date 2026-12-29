namespace HkdfGuard.CryptoProvider.PipelineAgent;

/// <summary>
/// How <see cref="PipelineAgent.ExportSealedAsync"/> seals the DEK. Give exactly one of
/// <see cref="SigningKeyFile"/> and <see cref="SignerPublicKeyFile"/>.
/// </summary>
public sealed class ExportSealedOptions
{
    /// <summary>
    /// How long each host may still accept its envelope: whole seconds, <see cref="PipelineAgent.MinLifetime"/>
    /// to <see cref="PipelineAgent.MaxLifetime"/>. Keep it at or below the hosts'
    /// max_envelope_lifetime_seconds, an hour by default.
    /// </summary>
    public required TimeSpan ExpiresIn { get; init; }

    /// <summary>
    /// The ML-DSA-87 signing key that <c>hkdfguard signer-key create</c> made. The agent opens it
    /// itself: the key never enters this process.
    /// </summary>
    public string? SigningKeyFile { get; init; }

    /// <summary>
    /// The public key of a signer outside the pipeline, such as a KMS or HSM. The envelopes are then
    /// written unsigned, each with its <see cref="SealedHost.MessageFile"/> and
    /// <see cref="SealedHost.MuFile"/>: sign either, and complete the envelope with
    /// <c>hkdfguard attach-signature</c> before it expires.
    /// </summary>
    public string? SignerPublicKeyFile { get; init; }
}
