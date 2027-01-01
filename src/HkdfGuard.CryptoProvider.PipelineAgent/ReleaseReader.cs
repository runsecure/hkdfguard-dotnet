using System.Text.Json;

namespace HkdfGuard.CryptoProvider.PipelineAgent;

/// <summary>Reads back the release hkdfguard-pipeline export wrote.</summary>
internal static class ReleaseReader
{
    /// <summary>The one manifest.json format this package reads.</summary>
    private const string Format = "hkdfguard-pipeline-manifest-v1";

    /// <summary>It lists every value's name and every host.</summary>
    internal const int MaxManifestLength = 64 * 1024 * 1024;

    /// <summary>Reads folder's manifest.json, and checks each file it stands for is there.</summary>
    /// <exception cref="PipelineAgentException">The release can't be used</exception>
    public static SealedRelease Read(string folder, bool signed)
    {
        try
        {
            var manifestFile = Path.Join(folder, "manifest.json");
            using var document = Parse(manifestFile);
            var manifest = document.RootElement;
            if (manifest.ValueKind != JsonValueKind.Object || Text(manifest, "format") != Format)
                throw new InvalidDataException($"manifest.json isn't in the format {Format}.");
            if (Text(manifest, "mode") != "sealed" || Property(manifest, "signed").ValueKind != (signed ? JsonValueKind.True : JsonValueKind.False))
                throw new InvalidDataException("manifest.json doesn't describe the export asked for.");

            var hosts = Property(manifest, "hosts").EnumerateArray().Select(host => ReadHost(folder, host, signed)).ToArray();
            if (hosts.Length == 0)
                throw new InvalidDataException("manifest.json names no host.");
            return new SealedRelease
            {
                Folder = folder,
                ManifestFile = manifestFile,
                SignerFingerprint = Text(manifest, "signer_fingerprint"),
                Signed = signed,
                Hosts = Array.AsReadOnly(hosts),
            };
        }
        catch (Exception ex)
        {
            throw new PipelineAgentException(
                $"The DEK was sealed and the agent has ended, but its release can't be used; start again with a new agent: {ex.Message}", ex);
        }
    }

    private static JsonDocument Parse(string path)
    {
        using var stream = File.OpenRead(path);
        if (stream.Length > MaxManifestLength)
            throw new InvalidDataException($"manifest.json is over {MaxManifestLength} bytes.");
        return JsonDocument.Parse(stream);
    }

    private static SealedHost ReadHost(string folder, JsonElement host, bool signed)
    {
        var name = Text(host, "name");
        // The tool allows a host only a plain name; anything else would lead out of the folder.
        if (name is "" or "." or ".." || name.AsSpan().ContainsAny('/', '\0'))
            throw new InvalidDataException($"manifest.json names a host '{PipelineTool.Printable(name.Length > 100 ? name[..100] : name)}'.");

        var own = Path.Join(folder, "hosts", name);
        return new SealedHost
        {
            Name = name,
            EnvelopeFile = Present(own, "dek.envelope"),
            MessageFile = signed ? null : Present(own, "dek.message"),
            MuFile = signed ? null : Present(own, "dek.mu"),
            DeliveryKeyId = Text(host, "delivery_key_id"),
            EnvelopeId = Text(host, "envelope_id"),
            CreatedAt = Time(host, "created_at"),
            ExpiresAt = Time(host, "expires_at"),
        };
    }

    // The path of a file with something in it: not a folder, nor a link, which could be to anything.
    private static string Present(string folder, string name)
    {
        var file = new FileInfo(Path.Join(folder, name));
        return file is { Exists: true, LinkTarget: null, Length: > 0 }
            ? file.FullName
            : throw new InvalidDataException($"{file.FullName} isn't a file with something in it.");
    }

    private static JsonElement Property(JsonElement element, string name)
        => element.TryGetProperty(name, out var value) ? value : throw new InvalidDataException($"manifest.json has no '{name}' where it should.");

    private static string Text(JsonElement element, string name) => Property(element, name).GetString()
        ?? throw new InvalidDataException($"manifest.json has no text '{name}' where it should.");

    private static DateTimeOffset Time(JsonElement element, string name) => DateTimeOffset.FromUnixTimeSeconds(Property(element, name).GetInt64());
}
