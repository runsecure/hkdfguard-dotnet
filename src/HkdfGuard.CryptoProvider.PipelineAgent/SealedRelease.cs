namespace HkdfGuard.CryptoProvider.PipelineAgent;

/// <summary>What <see cref="PipelineAgent.ExportSealedAsync"/> made. None of it is secret.</summary>
public sealed class SealedRelease
{
    internal SealedRelease()
    {
    }

    /// <summary>The full path of the folder it is in.</summary>
    public required string Folder { get; init; }

    /// <summary>The full path of its manifest.json.</summary>
    public required string ManifestFile { get; init; }

    /// <summary>The signer's fingerprint, as the hosts pin it: 64 hex digits.</summary>
    public required string SignerFingerprint { get; init; }

    /// <summary>False when the envelopes still need the signature of <see cref="ExportSealedOptions.SignerPublicKeyFile"/>'s owner.</summary>
    public required bool Signed { get; init; }

    /// <summary>The hosts file's hosts, in its order.</summary>
    public required IReadOnlyList<SealedHost> Hosts { get; init; }
}

/// <summary>One host's envelope.</summary>
public sealed class SealedHost
{
    internal SealedHost()
    {
    }

    /// <summary>The host's name in the hosts file.</summary>
    public required string Name { get; init; }

    /// <summary>The full path of its envelope, for <c>hkdfguard wrap --dek-envelope-file</c>.</summary>
    public required string EnvelopeFile { get; init; }

    /// <summary>What an outside signer signs, or <see cref="MuFile"/> instead; null in a signed release.</summary>
    public string? MessageFile { get; init; }

    /// <summary>What an outside signer signs, or <see cref="MessageFile"/> instead; null in a signed release.</summary>
    public string? MuFile { get; init; }

    /// <summary>The fingerprint of the delivery key the envelope is sealed to.</summary>
    public required string DeliveryKeyId { get; init; }

    /// <summary>The envelope's own identifier, which the host's audit log records.</summary>
    public required string EnvelopeId { get; init; }

    /// <summary>When the envelope was sealed.</summary>
    public required DateTimeOffset CreatedAt { get; init; }

    /// <summary>When the host stops accepting it.</summary>
    public required DateTimeOffset ExpiresAt { get; init; }
}
