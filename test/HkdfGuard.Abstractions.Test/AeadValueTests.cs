using System.Security.Cryptography;
using System.Text;

namespace HkdfGuard.Abstractions.Test;

/// <summary>The value form (spec §8.1): padded standard base64 of nonce ‖ ciphertext ‖ tag, decoded strictly.</summary>
public class AeadValueTests
{
    [Theory]
    [InlineData(0, 40)]
    [InlineData(1, 40)]
    [InlineData(2, 40)]
    [InlineData(3, 44)]
    [InlineData(100, 172)]
    public void GetLength_IsTheBase64LengthOfTheSealedMessage(int plaintextLength, int expected)
    {
        Assert.Equal(expected, AeadValue.GetLength(plaintextLength));
        Assert.Equal(Convert.ToBase64String(new byte[plaintextLength + AeadValue.Overhead]).Length, expected);
    }

    [Fact]
    public void GetLength_OfANegativeOrHugeLength_Throws()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => AeadValue.GetLength(-1));
        Assert.Throws<ArgumentOutOfRangeException>(() => AeadValue.GetLength(int.MaxValue));
    }

    [Fact]
    public void GetMaxPlaintextLength_IsNeverBelowThePlaintext_AndAtMostTwoAbove()
    {
        for (var n = 0; n < 200; n++)
        {
            var bound = AeadValue.GetMaxPlaintextLength(AeadValue.GetLength(n));
            Assert.InRange(bound, n, n + 2);
        }

        Assert.Equal(0, AeadValue.GetMaxPlaintextLength(0));
        Assert.Equal(0, AeadValue.GetMaxPlaintextLength(39));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(5000)]
    public void Encode_ThenTryDecode_RoundTrips_AndTheValueIsCanonical(int plaintextLength)
    {
        var sealedMessage = RandomNumberGenerator.GetBytes(plaintextLength + AeadValue.Overhead);
        var value = new byte[AeadValue.GetLength(plaintextLength)];

        var length = AeadValue.Encode(sealedMessage, value);

        Assert.Equal(value.Length, length);
        Assert.Equal(Convert.ToBase64String(sealedMessage), Encoding.ASCII.GetString(value));
        Assert.True(AeadValue.IsCanonical(value));
        Assert.True(AeadValue.IsCanonical(Encoding.ASCII.GetString(value).AsSpan()));

        var decoded = new byte[value.Length / 4 * 3];
        Assert.True(AeadValue.TryDecode(value, decoded, out var written));
        Assert.Equal(sealedMessage, decoded[..written]);
    }

    [Fact]
    public void Encode_RefusesAMessageShorterThanTheOverhead_OrATooSmallBuffer()
    {
        Assert.Throws<ArgumentException>(() => AeadValue.Encode(new byte[27], new byte[40]));
        Assert.Throws<ArgumentException>(() => AeadValue.Encode(new byte[28], new byte[39]));
    }

    // Each case starts from a canonical value and breaks one rule.
    public static TheoryData<string, string> NonCanonical()
    {
        var one = Convert.ToBase64String(new byte[29]);   // 29 bytes: ends "x="
        var two = Convert.ToBase64String(new byte[28]);   // 28 bytes: ends "=="
        var three = Convert.ToBase64String(new byte[30]); // 30 bytes: no padding
        return new TheoryData<string, string>
        {
            { "missing padding", Convert.ToBase64String(new byte[31]).TrimEnd('=') },
            { "non-zero trailing bits before ==", two[..^3] + "B==" },
            { "non-zero trailing bits before =", one[..^2] + "B=" },
            { "misplaced padding", three[..^2] + "=A" },
            { "padding inside", "=" + three[1..] },
            { "url-safe alphabet", three[..^1] + "-" },
            { "url-safe underscore", "_" + three[1..] },
            { "trailing newline", three + "\n" },
            { "embedded space", three[..20] + " " + three[21..] },
            { "a prefix", "enc:" + three },
            { "too short", Convert.ToBase64String(new byte[27]) },
            { "non-ascii", "é" + three[1..] },
            // 'Ł' is U+0141: its low byte is 'A', so a narrowing copy would wrongly accept it.
            { "non-ascii with an alphabet low byte", three[..5] + "Ł" + three[6..] },
            { "non-ascii in the last two", three[..^1] + "Ł" },
            { "a bad character deep in a long value", Convert.ToBase64String(new byte[3000]).Insert(2500, "!")[..^4] },
        };
    }

    [Theory]
    [MemberData(nameof(NonCanonical))]
    public void IsCanonical_RefusesEveryNonCanonicalForm(string why, string value)
    {
        Assert.False(AeadValue.IsCanonical(value.AsSpan()), why);
        if (value.All(c => c <= 0x7F))
        {
            var bytes = Encoding.ASCII.GetBytes(value);
            Assert.False(AeadValue.IsCanonical(bytes), why);
            Assert.False(AeadValue.TryDecode(bytes, new byte[bytes.Length], out var written), why);
            Assert.Equal(0, written);
        }
    }

    [Fact]
    public void IsCanonical_AcceptsAllThreePaddingShapes()
    {
        foreach (var length in new[] { 28, 29, 30 })
            Assert.True(AeadValue.IsCanonical(Convert.ToBase64String(RandomNumberGenerator.GetBytes(length)).AsSpan()));
    }
}
