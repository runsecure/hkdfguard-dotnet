using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace HkdfGuard.Test.TestHelpers;

/// <summary>
/// A PKCS#12 file put together by hand, as some tools write one: its key in a plain keyBag, and
/// a MAC or none. The MAC, when there is one, is a placeholder: nothing here reads it.
/// </summary>
internal static class HandMadePfx
{
    public static byte[] Build(X509Certificate2 certificate, RSA key, bool withMac, bool berConstructedOctets = false, int nesting = 0)
    {
        var rules = berConstructedOctets ? AsnEncodingRules.BER : AsnEncodingRules.DER;

        var safeContents = new AsnWriter(AsnEncodingRules.DER);
        using (safeContents.PushSequence())
        {
            using (safeContents.PushSequence())
            {
                safeContents.WriteObjectIdentifier("1.2.840.113549.1.12.10.1.3"); // certBag
                using (safeContents.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
                using (safeContents.PushSequence())
                {
                    safeContents.WriteObjectIdentifier("1.2.840.113549.1.9.22.1"); // x509Certificate
                    using (safeContents.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
                        safeContents.WriteOctetString(certificate.RawData);
                }
            }
            WriteKeyBag(safeContents, key, nesting);
        }

        var authenticatedSafe = new AsnWriter(rules);
        using (authenticatedSafe.PushSequence())
            WriteData(authenticatedSafe, safeContents.Encode(), berConstructedOctets);

        var pfx = new AsnWriter(rules);
        using (pfx.PushSequence())
        {
            pfx.WriteInteger(3);
            WriteData(pfx, authenticatedSafe.Encode(), berConstructedOctets);
            if (withMac)
            {
                using (pfx.PushSequence())
                {
                    using (pfx.PushSequence())
                    {
                        using (pfx.PushSequence())
                        {
                            pfx.WriteObjectIdentifier("2.16.840.1.101.3.4.2.1"); // SHA-256
                            pfx.WriteNull();
                        }
                        pfx.WriteOctetString(new byte[32]);
                    }
                    pfx.WriteOctetString(new byte[8]);
                    pfx.WriteInteger(2048);
                }
            }
        }
        return pfx.Encode();
    }

    // The keyBag, inside nesting safeContentsBags: SafeBag { safeContentsBag, [0] SafeContents }.
    private static void WriteKeyBag(AsnWriter writer, RSA key, int nesting)
    {
        using (writer.PushSequence())
        {
            if (nesting == 0)
            {
                writer.WriteObjectIdentifier("1.2.840.113549.1.12.10.1.1"); // keyBag
                using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
                    writer.WriteEncodedValue(key.ExportPkcs8PrivateKey());
                return;
            }

            writer.WriteObjectIdentifier("1.2.840.113549.1.12.10.1.6"); // safeContentsBag
            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
            using (writer.PushSequence())
                WriteKeyBag(writer, key, nesting - 1);
        }
    }

    // ContentInfo { id-data, [0] EXPLICIT OCTET STRING }: in BER's constructed form when asked,
    // which BER allows and some writers use.
    private static void WriteData(AsnWriter writer, byte[] contents, bool constructed)
    {
        using (writer.PushSequence())
        {
            writer.WriteObjectIdentifier("1.2.840.113549.1.7.1");
            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true)))
            {
                if (!constructed)
                {
                    writer.WriteOctetString(contents);
                    return;
                }
                // A constructed OCTET STRING of indefinite length: 24 80, two segments, 00 00.
                var half = contents.Length / 2;
                var segments = new AsnWriter(AsnEncodingRules.BER);
                segments.WriteOctetString(contents.AsSpan(0, half));
                segments.WriteOctetString(contents.AsSpan(half));
                writer.WriteEncodedValue([0x24, 0x80, .. segments.Encode(), 0x00, 0x00]);
            }
        }
    }
}
