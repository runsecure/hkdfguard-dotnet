using System.Formats.Asn1;
using System.Security.Cryptography;

namespace HkdfGuard.Internal;

/// <summary>
/// Whether a PKCS#12 file is protected by its password, read before it is loaded: the loaders
/// accept a file with no MAC, and a private key in a plain keyBag, whatever password they are given,
/// so a file that was never protected - or one swapped for such - would load as if it were.
/// </summary>
internal static class Pkcs12Protection
{
    private const string Data = "1.2.840.113549.1.7.1";
    private const string KeyBag = "1.2.840.113549.1.12.10.1.1";

    /// <summary>
    /// Null when pfx carries a MAC and holds no private key in the clear: every key is in a
    /// pkcs8ShroudedKeyBag, or in a safe that is itself encrypted. Otherwise why it doesn't, to be
    /// put in an exception; never anything read from the file. Anything copied out of pfx, which may
    /// hold a key in the clear, is zeroed.
    /// </summary>
    public static string? Unprotected(ReadOnlySpan<byte> pfx)
    {
        try
        {
            // PFX ::= SEQUENCE { version, authSafe ContentInfo, macData MacData OPTIONAL }
            var pfxContents = Sequence(pfx, out _);
            if (!AsnDecoder.TryReadInt32(pfxContents, AsnEncodingRules.BER, out var version, out var read) || version != 3)
                return "it isn't a version 3 PKCS#12 file";
            pfxContents = pfxContents[read..];

            var authSafe = Sequence(pfxContents, out read);
            var afterAuthSafe = pfxContents[read..];
            if (afterAuthSafe.IsEmpty)
                return "it has no MAC, so its password protects nothing that is checked";

            if (ContentType(ref authSafe) != Data)
                return "its contents are signed with a key, not protected by a password";
            return WithOctets(authSafe, CheckAuthenticatedSafe);
        }
        catch (AsnContentException)
        {
            return "it isn't a PKCS#12 file";
        }
    }

    // AuthenticatedSafe ::= SEQUENCE OF ContentInfo. Only a plain data ContentInfo is readable
    // without the password; encryptedData and envelopedData are protected.
    private static string? CheckAuthenticatedSafe(ReadOnlySpan<byte> authenticatedSafe)
    {
        var safes = Sequence(authenticatedSafe, out _);
        while (!safes.IsEmpty)
        {
            var contentInfo = Sequence(safes, out var read);
            safes = safes[read..];
            if (ContentType(ref contentInfo) == Data && WithOctets(contentInfo, CheckSafeContents) is { } reason)
                return reason;
        }
        return null;
    }

    // SafeContents ::= SEQUENCE OF SafeBag; SafeBag ::= SEQUENCE { bagId, [0] bagValue, attributes }
    private static string? CheckSafeContents(ReadOnlySpan<byte> safeContents)
    {
        var bags = Sequence(safeContents, out _);
        while (!bags.IsEmpty)
        {
            var bag = Sequence(bags, out var read);
            bags = bags[read..];
            if (AsnDecoder.ReadObjectIdentifier(bag, AsnEncodingRules.BER, out _) == KeyBag)
                return "it holds a private key in the clear (a keyBag), not encrypted under its password";
        }
        return null;
    }

    // ContentInfo ::= SEQUENCE { contentType, [0] EXPLICIT content OPTIONAL }: its type, leaving
    // contentInfo at the content inside [0].
    private static string ContentType(ref ReadOnlySpan<byte> contentInfo)
    {
        var type = AsnDecoder.ReadObjectIdentifier(contentInfo, AsnEncodingRules.BER, out var read);
        var rest = contentInfo[read..];
        if (rest.IsEmpty)
        {
            contentInfo = default;
            return type;
        }
        AsnDecoder.ReadEncodedValue(rest, AsnEncodingRules.BER, out var offset, out var length, out _);
        contentInfo = rest.Slice(offset, length);
        return type;
    }

    // An OCTET STRING's contents, passed to check: in place when it is primitive, else (BER's
    // constructed form) a copy, zeroed after.
    private static string? WithOctets(ReadOnlySpan<byte> encoded, Func<ReadOnlySpan<byte>, string?> check)
    {
        if (encoded.IsEmpty)
            return null;
        if (AsnDecoder.TryReadPrimitiveOctetString(encoded, AsnEncodingRules.BER, out var contents, out _))
            return check(contents);

        var copy = AsnDecoder.ReadOctetString(encoded, AsnEncodingRules.BER, out _);
        try
        {
            return check(copy);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(copy);
        }
    }

    private static ReadOnlySpan<byte> Sequence(ReadOnlySpan<byte> encoded, out int bytesConsumed)
    {
        AsnDecoder.ReadSequence(encoded, AsnEncodingRules.BER, out var offset, out var length, out bytesConsumed);
        return encoded.Slice(offset, length);
    }
}
