using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using HkdfGuard.Abstractions;
using HkdfGuard.DataEncryptionKey.FormatProvider;
using HkdfGuard.DataEncryptionKey.Test.TestHelpers;

namespace HkdfGuard.DataEncryptionKey.Test;

/// <summary>
/// The enc::v{version}::{value} wire format over the value form: Format copies a provider's value in
/// as written, Parse refuses anything but a canonical value (spec §8.1, native §3.4).
/// </summary>
public class DefaultFormatProviderTests
{
    private readonly DefaultFormatProvider _provider = new();

    // A canonical value: the base64 of a random sealed message of sealedLength bytes.
    private static byte[] CanonicalValue(int sealedLength = 40)
        => Encoding.ASCII.GetBytes(Convert.ToBase64String(RandomNumberGenerator.GetBytes(sealedLength)));

    // A canonical value as text, for building formatted strings by hand.
    private static string Canonical(int sealedLength = 40) => Encoding.ASCII.GetString(CanonicalValue(sealedLength));

    [Fact]
    public void FormatParseGetMaxDecryptedLength_WithSensitiveLoggingEnabled_StillWorkCorrectly()
    {
        using var _ = new SensitiveLoggingScope(true);

        var value = CanonicalValue();
        var formatted = _provider.Format(2, value);
        var parsed = _provider.Parse(formatted.AsSpan());
        var maxLength = _provider.GetMaxDecryptedLength(formatted.AsSpan());

        Assert.Equal(value, parsed.Value);
        Assert.Equal(AeadValue.GetMaxPlaintextLength(value.Length), maxLength);
    }

    [Theory]
    [InlineData(28)] // an empty plaintext: "==" padding
    [InlineData(29)] // "=" padding
    [InlineData(30)] // no padding
    [InlineData(1000)]
    public void FormatThenParse_RoundTripsTheValueByteForByte(int sealedLength)
    {
        var value = CanonicalValue(sealedLength);

        var formatted = _provider.Format(7, value);

        Assert.Equal("enc::v7::" + Encoding.ASCII.GetString(value), formatted);
        var parsed = _provider.Parse(formatted.AsSpan());
        Assert.Equal(7, parsed.KeyVersion);
        Assert.Equal(value, parsed.Value);

        var buffer = new byte[formatted.Length];
        var length = _provider.Parse(formatted, buffer, out var version);
        Assert.Equal(7, version);
        Assert.Equal(value, buffer[..length]);
    }

    [Fact]
    public void ParseIntoABuffer_RefusesOneTooSmall_AndWhatParseRefuses()
    {
        var value = CanonicalValue();
        var formatted = _provider.Format(1, value);

        Assert.Throws<ArgumentException>(() => _provider.Parse(formatted, new byte[value.Length - 1], out _));
        Assert.Equal(value.Length, _provider.Parse(formatted, new byte[value.Length], out _));
        Assert.Throws<FormatException>(() => _provider.Parse("enc::v1::" + Canonical()[..^1] + "-", new byte[100], out _));
        Assert.Throws<FormatException>(() => _provider.Parse("enc::1::" + Canonical(), new byte[100], out _));
    }

    [Fact]
    public void ParseIntoABuffer_ByDefault_CopiesWhatParseReturns()
    {
        IEncryptedFormatProvider recording = new RecordingFormatProvider();
        var value = CanonicalValue();
        var formatted = recording.Format(4, value);

        var buffer = new byte[formatted.Length];
        var length = recording.Parse(formatted, buffer, out var version);

        Assert.True(((RecordingFormatProvider)recording).ParseCalled);
        Assert.Equal(4, version);
        Assert.Equal(value, buffer[..length]);
        Assert.Throws<ArgumentException>(() => recording.Parse(formatted, new byte[value.Length - 1], out _));
    }

    [Fact]
    public void FormatThenParse_RoundTripsWhatAKeyWrote_AndItDecrypts()
    {
        using var key = new DataEncryptionKey(CryptoProvider.Managed.InMemoryCryptoProvider.Create(AeadAlgorithm.ChaCha20Poly1305));
        var value = key.Encrypt("hello"u8.ToArray(), "aad"u8);

        var parsed = _provider.Parse(_provider.Format(3, value));
        var result = new byte[_provider.GetMaxDecryptedLength(_provider.Format(3, value))];

        Assert.Equal("hello"u8.ToArray(), result[..key.Decrypt(parsed.Value, "aad"u8, result)]);
    }

    [Theory]
    [InlineData("")]
    [InlineData("no-delimiters-at-all")]
    [InlineData("enc::onlyonepart")]
    [InlineData("wrong::v1::{0}")]
    [InlineData("enc::1::{0}")]
    [InlineData("enc::vNotANumber::{0}")]
    public void ParseAndGetMaxDecryptedLength_WithMalformedInput_ThrowFormatException(string template)
    {
        var input = string.Format(CultureInfo.InvariantCulture, template, Canonical());

        Assert.Throws<FormatException>(() => _provider.Parse(input.AsSpan()));
        Assert.Throws<FormatException>(() => _provider.GetMaxDecryptedLength(input.AsSpan()));
    }

    // Each breaks exactly one rule of the canonical value; every other part of the string is valid.
    public static TheoryData<string, string> NonCanonicalValues()
    {
        var twoPad = Canonical(28);    // ends "=="
        var onePad = Canonical(29);    // ends "x="
        var noPad = Canonical(30);
        return new TheoryData<string, string>
        {
            { "missing padding", Canonical(31).TrimEnd('=') },
            { "non-zero trailing bits before ==", twoPad[..^3] + "B==" },
            { "non-zero trailing bits before =", onePad[..^2] + "B=" },
            { "padding not at the end", "=" + noPad[1..] },
            { "url-safe '-'", noPad[..^1] + "-" },
            { "url-safe '_'", "_" + noPad[1..] },
            { "trailing whitespace", noPad + "    " },
            { "embedded space", noPad[..20] + " " + noPad[21..] },
            { "tab", noPad + "\t" },
            { "line ending", noPad + "\r\n" },
            { "leading space", " " + noPad },
            { "a second prefix", "enc:" + noPad },
            { "shorter than 40", Convert.ToBase64String(new byte[27]) },
            { "not base64 at all", "not-valid-base64!!!" },
            { "non-ascii", "\u00e9" + noPad[1..] },
        };
    }

    [Theory]
    [MemberData(nameof(NonCanonicalValues))]
    public void ParseAndGetMaxDecryptedLength_RefuseANonCanonicalValue(string why, string value)
    {
        var encrypted = "enc::v1::" + System.Text.RegularExpressions.Regex.Unescape(value);

        var parse = Assert.Throws<FormatException>(() => _provider.Parse(encrypted));
        Assert.Throws<FormatException>(() => _provider.Parse(encrypted, new byte[encrypted.Length], out _));
        Assert.Throws<FormatException>(() => _provider.GetMaxDecryptedLength(encrypted));
        Assert.False(string.IsNullOrEmpty(why));
        Assert.DoesNotContain(value, parse.Message); // the message never echoes the value
    }

    [Fact]
    public void GetMaxDecryptedLength_IsTheValueFormsBound()
    {
        // Exact when the sealed message fills its last base64 block (no padding), up to two over otherwise.
        var exact = _provider.Format(3, CanonicalValue(5 + AeadValue.Overhead));
        var padded = _provider.Format(3, CanonicalValue(3 + AeadValue.Overhead));

        Assert.Equal(5, _provider.GetMaxDecryptedLength(exact.AsSpan()));
        Assert.Equal(5, _provider.GetMaxDecryptedLength(padded.AsSpan()));
    }

    // A culture whose negative sign isn't '-' - deterministic on every machine, unlike real
    // cultures whose formatting depends on the installed ICU data.
    private static CultureInfo TildeNegativeCulture()
    {
        var culture = (CultureInfo)CultureInfo.InvariantCulture.Clone();
        culture.NumberFormat.NegativeSign = "~";
        return culture;
    }

    private static T WithCurrentCulture<T>(CultureInfo culture, Func<T> action)
    {
        var original = CultureInfo.CurrentCulture;
        CultureInfo.CurrentCulture = culture;
        try
        {
            return action();
        }
        finally
        {
            CultureInfo.CurrentCulture = original;
        }
    }

    [Fact]
    public void Format_UsesTheInvariantCultureRegardlessOfTheCurrentCulture()
    {
        var formatted = WithCurrentCulture(TildeNegativeCulture(), () =>
            _provider.Format(-5, CanonicalValue()));

        Assert.StartsWith("enc::v-5::", formatted);
    }

    [Fact]
    public void FormatThenParse_RoundTripsANegativeVersionUnderAnyCulture()
    {
        var formatted = _provider.Format(-5, CanonicalValue());

        var parsed = WithCurrentCulture(TildeNegativeCulture(), () => _provider.Parse(formatted));

        Assert.Equal(-5, parsed.KeyVersion);
    }

    [Theory]
    [InlineData("enc::v+1::")]
    [InlineData("enc::v 1::")]
    [InlineData("enc::v1 ::")]
    [InlineData("enc::v~1::")]
    [InlineData("enc::v::")]
    [InlineData("enc::v007::")]
    [InlineData("enc::v00::")]
    [InlineData("enc::v-0::")]
    [InlineData("enc::v-007::")]
    [InlineData("enc::v-::")]
    [InlineData("enc::v2147483648::")]
    public void Parse_RejectsVersionsThatAreNotInCanonicalForm(string prefix)
    {
        var encrypted = prefix + Canonical();
        WithCurrentCulture(TildeNegativeCulture(), () =>
        {
            Assert.Throws<FormatException>(() => _provider.Parse(encrypted));
            return Assert.Throws<FormatException>(() => _provider.GetMaxDecryptedLength(encrypted));
        });
    }

    [Theory]
    [InlineData(0)]
    [InlineData(7)]
    [InlineData(-1)]
    [InlineData(int.MaxValue)]
    [InlineData(int.MinValue)]
    public void EveryVersionHasExactlyOneSpelling_TheOneFormatWrites(int version)
    {
        var formatted = _provider.Format(version, CanonicalValue());

        Assert.Equal(version, _provider.Parse(formatted).KeyVersion);
        Assert.StartsWith($"enc::v{version.ToString(System.Globalization.CultureInfo.InvariantCulture)}::", formatted);
    }

    // "enc::v1234::" is 12 characters, leaving exactly 4084 for the value - the base64 of 3063 bytes.
    private static byte[] ValueFormattingTo(int extraBytes = 0) => CanonicalValue(3063 + extraBytes);

    [Fact]
    public void MaxEncryptedLength_DefaultsTo4096()
    {
        Assert.Equal(4096, DefaultFormatProvider.DefaultMaxEncryptedLength);
        Assert.Equal(4096, new DefaultFormatProvider().MaxEncryptedLength);
    }

    [Fact]
    public void FormatAndParse_AValueOfExactlyTheLimit_RoundTrips()
    {
        var value = ValueFormattingTo();

        var formatted = _provider.Format(1234, value);
        var parsed = _provider.Parse(formatted);

        Assert.Equal(4096, formatted.Length);
        Assert.Equal(value, parsed.Value);
        Assert.Equal(3063 - AeadValue.Overhead, _provider.GetMaxDecryptedLength(formatted));
    }

    [Fact]
    public void Format_AValueOverTheLimit_IsRefusedRatherThanWrittenUnreadable()
    {
        var exception = Assert.Throws<ArgumentException>(() => _provider.Format(1234, ValueFormattingTo(extraBytes: 1)));

        Assert.Contains("4096", exception.Message);
    }

    [Fact]
    public void ParseAndGetMaxDecryptedLength_InputOverTheLimit_AreRejectedBeforeDecoding()
    {
        // Well-formed apart from its length: one base64 quantum past the limit.
        var tooLong = "enc::v1234::" + new string('A', 4088);

        Assert.Throws<FormatException>(() => _provider.Parse(tooLong));
        Assert.Throws<FormatException>(() => _provider.GetMaxDecryptedLength(tooLong));
    }

    [Fact]
    public void ACustomLimit_AppliesToFormatAndParse()
    {
        var provider = new DefaultFormatProvider(maxEncryptedLength: 64);
        var tooLong = CanonicalValue(40);  // 9 + 56 = 65 > 64
        var fits = CanonicalValue(39);     // 9 + 52 = 61

        Assert.Throws<ArgumentException>(() => provider.Format(1, tooLong));
        Assert.Equal(fits, provider.Parse(provider.Format(1, fits)).Value);
        Assert.Throws<FormatException>(() => provider.Parse(_provider.Format(1, tooLong)));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void Constructor_WithANonPositiveLimit_Throws(int maxEncryptedLength)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new DefaultFormatProvider(maxEncryptedLength));
    }

    [Theory]
    [InlineData("enc::v1::AAAA", true)]
    [InlineData("enc::v1::not base64!", true)]
    [InlineData("enc::v", true)]
    [InlineData("enc::v1", true)]
    [InlineData("enc::but not really", false)]
    [InlineData("ENC::v1::AAAA", false)]
    // Leading whitespace or a byte-order mark still marks it: a protected value damaged in transit,
    // to report rather than read as a plain value. Parse still refuses it.
    [InlineData(" enc::v1::AAAA", true)]
    [InlineData("\t\r\nenc::v1::AAAA", true)]
    [InlineData("\uFEFFenc::v1::AAAA", true)]
    [InlineData(" \uFEFF enc::v1::AAAA", true)]
    [InlineData("  db.internal", false)]
    [InlineData("x enc::v1::AAAA", false)]
    [InlineData("enc:", false)]
    [InlineData("db.internal", false)]
    [InlineData("", false)]
    public void HasFormatMarker_IsTrueForAnythingThatStartsAsAFormattedValueDoes(string value, bool expected)
    {
        Assert.Equal(expected, _provider.HasFormatMarker(value));
    }

    [Fact]
    public void HasFormatMarker_IsTrueForEverythingFormatWrites_AndForItCutShort()
    {
        var formatted = _provider.Format(-7, CanonicalValue());

        Assert.True(_provider.HasFormatMarker(formatted));
        Assert.True(_provider.HasFormatMarker(formatted.AsSpan(0, formatted.Length / 2)));
    }
}
