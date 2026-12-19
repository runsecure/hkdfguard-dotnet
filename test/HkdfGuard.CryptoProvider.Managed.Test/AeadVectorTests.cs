using System.Security.Cryptography;
using System.Text.Json;
using HkdfGuard.Abstractions;

namespace HkdfGuard.CryptoProvider.Managed.Test;

/// <summary>
/// The managed sessions against the shared AEAD vectors (spec §14.2). The vectors file is a copy
/// of hkdfguard-native-linux's docs/specs/aead-sessions-v1-vectors.json at commit e36006e, the
/// same file every port tests against. Never edit it: replace it with a newer copy instead.
/// </summary>
public class AeadVectorTests
{
    private const string FileName = "aead-sessions-v1-vectors.json";

    // Invalid vectors about the value's base64 text, not its bytes. The managed sessions take raw
    // bytes, so these belong to the strict base64 decoding of the value form (AeadValue).
    private static readonly HashSet<string> ValueFormCases =
        ["enc-prefix", "unpadded", "url-safe-alphabet", "embedded-newline", "trailing-newline"];

    // Algorithms the vectors assign no meaning to.
    private static readonly HashSet<string> UnknownAlgorithmCases = ["unknown-algorithm-0", "unknown-algorithm-3"];

    private static readonly Lazy<JsonElement> Vectors = new(() =>
    {
        using var stream = File.OpenRead(Path.Combine(AppContext.BaseDirectory, "Vectors", FileName));
        using var document = JsonDocument.Parse(stream);
        return document.RootElement.Clone();
    });

    private static byte[] Dek => Convert.FromHexString(Vectors.Value.GetProperty("dek").GetString()!);

    private static JsonElement Case(string section, string id)
        => Vectors.Value.GetProperty(section).EnumerateArray().Single(v => v.GetProperty("id").GetString() == id);

    private static byte[] Hex(JsonElement vector, string name) => Convert.FromHexString(vector.GetProperty(name).GetString()!);

    private static AeadAlgorithm Algorithm(JsonElement vector) => (AeadAlgorithm)vector.GetProperty("algorithm").GetInt32();

    public static TheoryData<string> ValidIds => Ids("valid", _ => true);

    public static TheoryData<string> ByteLevelInvalidIds
        => Ids("invalid", id => !ValueFormCases.Contains(id) && !UnknownAlgorithmCases.Contains(id));

    public static TheoryData<string> ValueFormIds => Ids("invalid", ValueFormCases.Contains);

    public static TheoryData<string> InvalidWithAKnownAlgorithmIds => Ids("invalid", id => !UnknownAlgorithmCases.Contains(id));

    private static byte[] Ascii(JsonElement vector) => System.Text.Encoding.ASCII.GetBytes(vector.GetProperty("value").GetString()!);

    private static TheoryData<string> Ids(string section, Func<string, bool> include)
    {
        var data = new TheoryData<string>();
        foreach (var vector in Vectors.Value.GetProperty(section).EnumerateArray())
        {
            var id = vector.GetProperty("id").GetString()!;
            if (include(id))
                data.Add(id);
        }
        return data;
    }

    [Fact]
    public void KChacha_IsDerivedExactlyAsTheVectorsSay()
    {
        var expected = Vectors.Value.GetProperty("chachapoly_key");
        var kdfInput = Convert.FromHexString(expected.GetProperty("kdf_input").GetString()!);
        var key = new byte[32];

        AeadKeys.DeriveChaCha20Poly1305Key(Dek, key);

        Assert.Equal(Convert.FromHexString(expected.GetProperty("key").GetString()!), key);
        // The KDF input .NET builds: [1]_32 ‖ label ‖ 0x00 ‖ context ‖ [256]_32. With one block,
        // K_chacha is HMAC-SHA256(DEK, input), so the vectors' input reproduces it independently.
        Assert.Equal(27, kdfInput.Length);
        Assert.Equal(key, HMACSHA256.HashData(Dek, kdfInput));
    }

    [Fact]
    public void TheVectors_CoverBothAlgorithms_AndEveryInvalidCaseIsClassified()
    {
        var valid = Vectors.Value.GetProperty("valid").EnumerateArray().Select(Algorithm).ToHashSet();
        Assert.Equal([AeadAlgorithm.Aes256Gcm, AeadAlgorithm.ChaCha20Poly1305], valid.Order());

        // A new invalid vector must be placed in one of the three groups, not silently skipped.
        foreach (var vector in Vectors.Value.GetProperty("invalid").EnumerateArray())
        {
            var id = vector.GetProperty("id").GetString()!;
            var expect = vector.GetProperty("expect").GetString();
            if (ValueFormCases.Contains(id))
                Assert.Equal("CIPHERTEXT_MALFORMED", expect);
            else if (UnknownAlgorithmCases.Contains(id))
                Assert.Equal("ALGORITHM_UNSUPPORTED", expect);
            else
                Assert.Contains(expect, new[] { "CIPHERTEXT_AUTH_FAILED", "CIPHERTEXT_MALFORMED" });
        }
    }

    [Theory]
    [MemberData(nameof(ValidIds))]
    public void EveryValidVector_DecryptsToItsPlaintext(string id)
    {
        var vector = Case("valid", id);
        var value = Convert.FromBase64String(vector.GetProperty("value").GetString()!);
        var plaintext = Hex(vector, "plaintext");
        using var session = AeadCryptoSession.Create(Algorithm(vector), Dek, new EncryptionBudget());
        var result = new byte[plaintext.Length];

        var written = session.Decrypt(value, Hex(vector, "aad"), result);

        Assert.Equal(plaintext.Length, written);
        Assert.Equal(plaintext, result);
        Assert.Equal(Hex(vector, "nonce"), value[..12]);
    }

    [Theory]
    [MemberData(nameof(ValidIds))]
    public void EveryValidVector_IsReproducedByteForByte_UnderItsNonce(string id)
    {
        var vector = Case("valid", id);
        var plaintext = Hex(vector, "plaintext");
        var nonce = Hex(vector, "nonce");
        var aad = Hex(vector, "aad");
        var sealedValue = new byte[12 + plaintext.Length + 16];
        nonce.CopyTo(sealedValue, 0);

        // The session draws a random nonce; its pooled cipher, built from the session's own key,
        // seals under the vector's nonce, so the key the session uses is checked exactly.
        using var session = AeadCryptoSession.Create(Algorithm(vector), Dek, new EncryptionBudget());
        switch (session)
        {
            case AesGcmCryptoSession aes:
                var gcm = aes.Rent();
                gcm.Encrypt(nonce, plaintext, sealedValue.AsSpan(12, plaintext.Length), sealedValue.AsSpan(12 + plaintext.Length), aad);
                aes.Return(gcm);
                break;
            case ChaCha20Poly1305CryptoSession chacha:
                var poly = chacha.Rent();
                poly.Encrypt(nonce, plaintext, sealedValue.AsSpan(12, plaintext.Length), sealedValue.AsSpan(12 + plaintext.Length), aad);
                chacha.Return(poly);
                break;
        }

        Assert.Equal(vector.GetProperty("value").GetString(), Convert.ToBase64String(sealedValue));
    }

    [Theory]
    [MemberData(nameof(ByteLevelInvalidIds))]
    public void EveryByteLevelInvalidVector_FailsAsItsExpectSays(string id)
    {
        var vector = Case("invalid", id);
        var value = Convert.FromBase64String(vector.GetProperty("value").GetString()!);
        using var session = AeadCryptoSession.Create(Algorithm(vector), Dek, new EncryptionBudget());
        var result = new byte[Math.Max(0, value.Length - 28)];
        Array.Fill(result, (byte)0xAA);

        var ex = Record.Exception(() => session.Decrypt(value, Hex(vector, "aad"), result));

        if (vector.GetProperty("expect").GetString() == "CIPHERTEXT_AUTH_FAILED")
        {
            Assert.IsType<AuthenticationTagMismatchException>(ex);
            Assert.All(result, b => Assert.Equal(0, b)); // .NET zeroes the output on a tag mismatch
        }
        else
        {
            Assert.IsType<ArgumentException>(ex);
        }
    }

    [Theory]
    [InlineData("unknown-algorithm-0")]
    [InlineData("unknown-algorithm-3")]
    public void AnUnassignedAlgorithm_IsRefusedBeforeAnySession(string id)
    {
        var vector = Case("invalid", id);

        Assert.Throws<ArgumentOutOfRangeException>(() => AeadCryptoSession.Create(Algorithm(vector), Dek, new EncryptionBudget()));
    }

    [Theory]
    [MemberData(nameof(ValidIds))]
    public void EveryValidVector_IsACanonicalValue_AndDecryptsThroughTheValueForm(string id)
    {
        var vector = Case("valid", id);
        var value = Ascii(vector);
        var plaintext = Hex(vector, "plaintext");
        using var provider = InMemoryCryptoProvider.FromDek(Algorithm(vector), Dek);
        var result = new byte[provider.GetMaxPlaintextLength(value.Length)];

        Assert.True(AeadValue.IsCanonical(value));
        var written = provider.Decrypt(value, Hex(vector, "aad"), result);

        Assert.Equal(plaintext, result[..written]);
    }

    [Theory]
    [MemberData(nameof(ValueFormIds))]
    public void EveryValueFormVector_IsNotCanonical_AndIsRefusedAsMalformed(string id)
    {
        var vector = Case("invalid", id);
        var value = Ascii(vector);
        using var provider = InMemoryCryptoProvider.FromDek(Algorithm(vector), Dek);

        Assert.False(AeadValue.IsCanonical(value));
        Assert.False(AeadValue.IsCanonical(vector.GetProperty("value").GetString().AsSpan()));
        Assert.Throws<ArgumentException>(() => provider.Decrypt(value, Hex(vector, "aad"), new byte[value.Length]));
    }

    [Theory]
    [MemberData(nameof(InvalidWithAKnownAlgorithmIds))]
    public void EveryInvalidVector_FailsThroughTheValueForm_AsItsExpectSays(string id)
    {
        var vector = Case("invalid", id);
        var value = Ascii(vector);
        using var provider = InMemoryCryptoProvider.FromDek(Algorithm(vector), Dek);

        var ex = Record.Exception(() => provider.Decrypt(value, Hex(vector, "aad"), new byte[value.Length]));

        if (vector.GetProperty("expect").GetString() == "CIPHERTEXT_AUTH_FAILED")
            Assert.IsType<AuthenticationTagMismatchException>(ex);
        else
            Assert.IsType<ArgumentException>(ex);
    }
}
