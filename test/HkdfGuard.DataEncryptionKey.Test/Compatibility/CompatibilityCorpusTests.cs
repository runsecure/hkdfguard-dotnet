using System.Text;
using System.Text.Json;
using HkdfGuard.Abstractions;
using HkdfGuard.CryptoProvider.AesGcm256;
using HkdfGuard.DataEncryptionKey.FormatProvider;
using HkdfGuard.DataEncryptionKey.Test.TestHelpers;

namespace HkdfGuard.DataEncryptionKey.Test.Compatibility;

/// <summary>
/// Every value in the compatibility corpus (docs/specs/native-integration-v1.md §14.3) - written by
/// the code before the native value-form change - reads back to its plaintext through a key ring
/// holding the corpus DEK: pipeline values through the protector ProtectedConfigurationRoot and the
/// caches use (purpose ProtectedConfigurationPurpose.For(key)), protector values through
/// KeyRing.CreateProtector(name). The corpus file is never edited; when the API changes, this test
/// changes with it and the values stay.
/// </summary>
public class CompatibilityCorpusTests
{
    internal const string FileName = "corpus-dotnet-0.9.2.json";

    private static readonly Lazy<Corpus> Loaded = new(Load);

    public static TheoryData<int> EntryIndexes()
    {
        var data = new TheoryData<int>();
        for (var i = 0; i < Loaded.Value.Entries.Count; i++)
            data.Add(i);
        return data;
    }

    [Fact]
    public void TheCorpus_CoversBothWritersAtEveryLength()
    {
        var corpus = Loaded.Value;

        Assert.Equal("Aes256Gcm", corpus.Algorithm);
        Assert.Equal(32, Convert.FromBase64String(corpus.Dek).Length);
        Assert.Matches("^[0-9a-f]{40}$", corpus.Source.Commit);
        Assert.Contains(corpus.Entries, e => e.Kind == "pipeline");
        Assert.Contains(corpus.Entries, e => e.Kind == "protector");
        Assert.Contains(corpus.Entries, e => e.Plaintext.Length == 0);
        // At the default limit: one more base64 block (4 characters) would pass it.
        Assert.Contains(corpus.Entries, e => e.Value.Length <= DefaultFormatProvider.DefaultMaxEncryptedLength
                                             && e.Value.Length + 4 > DefaultFormatProvider.DefaultMaxEncryptedLength);
    }

    [Theory]
    [MemberData(nameof(EntryIndexes))]
    public void EveryEntry_RecordsTheAadItsWriterUses(int index)
    {
        var entry = Loaded.Value.Entries[index];

        var expected = entry.Kind switch
        {
            "pipeline" => ProtectedConfigurationPurpose.AadFor(entry.Name),
            "protector" => Encoding.UTF8.GetBytes(entry.Name),
            _ => throw new InvalidDataException($"Unknown kind '{entry.Kind}'."),
        };
        Assert.Equal(expected, Convert.FromBase64String(entry.Aad));
        Assert.Equal(entry.Plaintext, Encoding.UTF8.GetString(Convert.FromBase64String(entry.PlaintextBase64)));
        Assert.StartsWith($"enc::v{entry.KeyVersion}::", entry.Value, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(EntryIndexes))]
    public async Task EveryEntry_DecryptsToItsPlaintext(int index)
    {
        var corpus = Loaded.Value;
        var entry = corpus.Entries[index];
        using var ring = await RingAsync(corpus, entry.KeyVersion);

        var purpose = entry.Kind == "pipeline" ? ProtectedConfigurationPurpose.For(entry.Name) : entry.Name;
        var protector = ring.CreateProtector(purpose);
        var result = new char[protector.GetMaxDecryptedLength(entry.Value)];
        var written = protector.Decrypt(entry.Value, result);

        Assert.Equal(entry.Plaintext, new string(result, 0, written));
    }

    private static async Task<KeyRing> RingAsync(Corpus corpus, int version)
    {
        var ring = new KeyRing(new DefaultFormatProvider());
        ring.Add(version, new DataEncryptionKey(await AesGcmCryptoProvider.CreateAsync(
            new FakeKeyWrapper(Convert.FromBase64String(corpus.Dek)), "wrapped"u8.ToArray(), 60)));
        return ring;
    }

    private static Corpus Load()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "Compatibility", FileName);
        return JsonSerializer.Deserialize<Corpus>(File.ReadAllText(path), new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase })
               ?? throw new InvalidDataException($"{path} is empty.");
    }
}

/// <summary>The corpus file's shape, shared with the ports' corpora.</summary>
public sealed class Corpus
{
    public required string Description { get; init; }
    public required CorpusSource Source { get; init; }
    public required string Algorithm { get; init; }
    public required string Dek { get; init; }
    public required List<CorpusEntry> Entries { get; init; }
}

public sealed class CorpusSource
{
    public required string Repository { get; init; }
    public required string Commit { get; init; }
    public required string GeneratedAt { get; init; }
    public required string Writers { get; init; }
}

public sealed class CorpusEntry
{
    /// <summary>"pipeline" (bound to a configuration key) or "protector" (bound to a protector name).</summary>
    public required string Kind { get; init; }
    public required int KeyVersion { get; init; }
    /// <summary>The configuration key (pipeline) or the protector name (protector).</summary>
    public required string Name { get; init; }
    /// <summary>The AAD the value is bound to, base64.</summary>
    public required string Aad { get; init; }
    public required string Plaintext { get; init; }
    /// <summary>The plaintext's UTF-8 bytes, base64: exact where JSON text might not be.</summary>
    public required string PlaintextBase64 { get; init; }
    /// <summary>The formatted value, enc::v&lt;n&gt;::&lt;base64&gt;.</summary>
    public required string Value { get; init; }
}
