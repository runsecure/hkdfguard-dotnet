using System.Globalization;
using System.Text;
using HkdfGuard.Abstractions;
using HkdfGuard.Diagnostics;

namespace HkdfGuard.DataEncryptionKey.FormatProvider;

/// <summary>
/// The <c>enc::v{version}::{value}</c> wire format, where the value is the providers' value form
/// (<see cref="AeadValue"/>): canonical base64 text, copied in and out byte for byte, never decoded
/// here. Formatted values are capped at <see cref="MaxEncryptedLength"/> characters (4096 by
/// default, which leaves room for about 3 KB of UTF-8 plaintext): Parse rejects anything longer
/// before copying it, so oversized input can't force a large allocation ahead of any cryptographic
/// check, and Format refuses to produce a value Parse would then reject.
/// </summary>
public class DefaultFormatProvider : IEncryptedFormatProvider
{
    public const int DefaultMaxEncryptedLength = 4096;

    private const string EncPrefix = "enc";
    private const string Delimiter = "::";
    private const string VersionPrefix = "v";
    private const string Marker = EncPrefix + Delimiter + VersionPrefix;

    /// <param name="maxEncryptedLength">Longest formatted value, in characters, that Format will
    /// produce or Parse will accept.</param>
    /// <exception cref="ArgumentOutOfRangeException">maxEncryptedLength is not positive</exception>
    public DefaultFormatProvider(int maxEncryptedLength = DefaultMaxEncryptedLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxEncryptedLength);
        MaxEncryptedLength = maxEncryptedLength;
    }

    /// <summary>Longest formatted value, in characters, that Format will produce or Parse will accept.</summary>
    public int MaxEncryptedLength { get; }

    /// <inheritdoc/>
    /// <exception cref="ArgumentException">The formatted value would be over <see cref="MaxEncryptedLength"/></exception>
    public string Format(int keyVersion, ReadOnlySpan<byte> value)
    {
        using var activity = HkdfGuardTelemetry.DataProtection.ActivitySource.StartActivity(ActivityNames.DataProtection.FormatProviderFormat);

        try
        {
            if (HkdfGuardTelemetry.DataProtection.EnableSensitiveLogging)
                HkdfGuardTelemetry.DataProtection.LogSensitiveOperation(activity, ActivityNames.DataProtection.FormatProviderFormat,
                    (AttributeNames.KeyVersion, keyVersion), (AttributeNames.ValueLength, value.Length));

            // Invariant culture: the version must read back identically on any machine/locale.
            Span<char> version = stackalloc char[11]; // "-2147483648"
            keyVersion.TryFormat(version, out var versionLength, provider: CultureInfo.InvariantCulture);
            var length = Marker.Length + versionLength + Delimiter.Length + value.Length;
            if (length > MaxEncryptedLength)
                throw new ArgumentException(
                    $"The formatted value would be {length} characters, over the {MaxEncryptedLength}-character limit.", nameof(value));

            // The value is ASCII base64, so widening each byte is the whole conversion. Providers
            // produce only canonical values, so it isn't validated again here.
            return string.Create(length, new FormatState(version[..versionLength], value), static (text, state) =>
            {
                Marker.CopyTo(text);
                var position = Marker.Length;
                state.Version.CopyTo(text[position..]);
                position += state.Version.Length;
                Delimiter.CopyTo(text[position..]);
                position += Delimiter.Length;
                Encoding.Latin1.GetChars(state.Value, text[position..]);
            });
        }
        catch (Exception ex)
        {
            ComponentTelemetry.RecordException(activity, ex);
            throw;
        }
    }

    /// <summary>
    /// Whether value starts <c>enc::v</c>, as every formatted value does - after any leading
    /// whitespace or byte-order mark. Parse still refuses those; but a protected value that picked
    /// one up in an editor or a pipeline is a damaged protected value, to be reported, not a plain
    /// one to be read as missing (which lets a lookup fall through to another source).
    /// </summary>
    public bool HasFormatMarker(ReadOnlySpan<char> value)
        => value.TrimStart().TrimStart('\uFEFF').TrimStart().StartsWith(Marker, StringComparison.Ordinal);

    public KeyTrackingValue Parse(ReadOnlySpan<char> encrypted)
    {
        using var activity = StartParse(encrypted);
        try
        {
            var base64 = ParseValue(encrypted, out var version);
            // Narrowing each char is the whole conversion: the value stays base64 text, all ASCII.
            var value = new byte[base64.Length];
            Encoding.Latin1.GetBytes(base64, value);
            return new KeyTrackingValue
            {
                KeyVersion = version,
                Value = value
            };
        }
        catch (Exception ex)
        {
            ComponentTelemetry.RecordException(activity, ex);
            throw;
        }
    }

    /// <inheritdoc/>
    public int Parse(ReadOnlySpan<char> encrypted, Span<byte> value, out int keyVersion)
    {
        using var activity = StartParse(encrypted);
        try
        {
            var base64 = ParseValue(encrypted, out keyVersion);
            if (value.Length < base64.Length)
                throw new ArgumentException("Value buffer too small.", nameof(value));
            return Encoding.Latin1.GetBytes(base64, value);
        }
        catch (Exception ex)
        {
            ComponentTelemetry.RecordException(activity, ex);
            throw;
        }
    }

    private static System.Diagnostics.Activity? StartParse(ReadOnlySpan<char> encrypted)
    {
        var activity = HkdfGuardTelemetry.DataProtection.ActivitySource.StartActivity(ActivityNames.DataProtection.FormatProviderParse);
        if (HkdfGuardTelemetry.DataProtection.EnableSensitiveLogging)
            HkdfGuardTelemetry.DataProtection.LogSensitiveOperation(activity, ActivityNames.DataProtection.FormatProviderParse,
                (AttributeNames.EncryptedLength, encrypted.Length));
        return activity;
    }

    // The value's text within encrypted, checked canonical.
    private ReadOnlySpan<char> ParseValue(ReadOnlySpan<char> encrypted, out int version)
    {
        if (!TryParseSegments(encrypted, out version, out var base64))
            throw new FormatException(
                $"Invalid encrypted format. Expected '{EncPrefix}{Delimiter}{VersionPrefix}<version>{Delimiter}<base64>'.");

        return AeadValue.IsCanonical(base64)
            ? base64
            : throw new FormatException("Encrypted value is not a canonical value: padded standard base64 of at least 40 characters.");
    }

    /// <inheritdoc/>
    public int GetMaxDecryptedLength(ReadOnlySpan<char> encrypted)
    {
        using var activity = HkdfGuardTelemetry.DataProtection.ActivitySource.StartActivity(ActivityNames.DataProtection.FormatProviderGetMaxDecryptedLength);
        if (HkdfGuardTelemetry.DataProtection.EnableSensitiveLogging)
            HkdfGuardTelemetry.DataProtection.LogSensitiveOperation(activity, ActivityNames.DataProtection.FormatProviderGetMaxDecryptedLength,
                (AttributeNames.EncryptedLength, encrypted.Length));

        try
        {
            if (!TryParseSegments(encrypted, out _, out var base64))
                throw new FormatException(
                    $"Invalid encrypted format. Expected '{EncPrefix}{Delimiter}{VersionPrefix}<version>{Delimiter}<base64>'.");

            return AeadValue.IsCanonical(base64)
                ? AeadValue.GetMaxPlaintextLength(base64.Length)
                : throw new FormatException("Encrypted value is not a canonical value: padded standard base64 of at least 40 characters.");
        }
        catch (Exception ex)
        {
            ComponentTelemetry.RecordException(activity, ex);
            throw;
        }
    }

    // Shared by Parse and GetMaxDecryptedLength so both agree on exactly what counts as
    // well-formed - only GetMaxDecryptedLength skips copying the value.
    private bool TryParseSegments(ReadOnlySpan<char> encrypted, out int version, out ReadOnlySpan<char> base64)
    {
        version = 0;
        base64 = default;

        if (encrypted.Length > MaxEncryptedLength)
            throw new FormatException(
                $"Encrypted value is {encrypted.Length} characters, over the {MaxEncryptedLength}-character limit.");

        var delimiter = Delimiter.AsSpan();

        var firstDelimiterIndex = encrypted.IndexOf(delimiter);
        if (firstDelimiterIndex < 0)
            return false;

        var afterPrefix = encrypted[(firstDelimiterIndex + delimiter.Length)..];
        var secondDelimiterIndex = afterPrefix.IndexOf(delimiter);
        if (secondDelimiterIndex < 0)
            return false;

        var prefix = encrypted[..firstDelimiterIndex];
        var versionSegment = afterPrefix[..secondDelimiterIndex];
        var base64Segment = afterPrefix[(secondDelimiterIndex + delimiter.Length)..];

        if (!prefix.SequenceEqual(EncPrefix) || !versionSegment.StartsWith(VersionPrefix))
            return false;

        // Only the canonical form Format writes, so each version has exactly one spelling: the text
        // int.ToString gives in the invariant culture. That refuses whitespace, '+', culture-specific
        // signs and digits, leading zeros ("v007") and negative zero ("v-0") alike.
        var digits = versionSegment[VersionPrefix.Length..];
        if (!int.TryParse(digits, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out version))
            return false;

        Span<char> canonical = stackalloc char[11]; // "-2147483648"
        if (!version.TryFormat(canonical, out var canonicalLength, provider: CultureInfo.InvariantCulture)
            || !digits.SequenceEqual(canonical[..canonicalLength]))
            return false;

        base64 = base64Segment;
        return true;
    }

    private readonly ref struct FormatState(ReadOnlySpan<char> version, ReadOnlySpan<byte> value)
    {
        public ReadOnlySpan<char> Version { get; } = version;
        public ReadOnlySpan<byte> Value { get; } = value;
    }
}
