using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using HkdfGuard.Internal;
using HkdfGuard.Test.TestHelpers;

namespace HkdfGuard.Options.Certificate.Test;

public class Pkcs12ProtectionTests
{
    [Fact]
    public void APfxExportedWithAPassword_IsProtected()
    {
        using var key = RSA.Create(2048);
        using var certificate = SelfSigned(key);

        Assert.Null(Pkcs12Protection.Unprotected(certificate.Export(X509ContentType.Pkcs12, "password")));
    }

    [Fact]
    public void APfxWithoutAMac_IsNot()
    {
        using var key = RSA.Create(2048);
        using var certificate = SelfSigned(key);

        Assert.Contains("no MAC", Pkcs12Protection.Unprotected(HandMadePfx.Build(certificate, key, withMac: false)));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void APfxWithItsKeyInAPlainKeyBag_IsNot_MacOrNot(bool berConstructedOctets)
    {
        using var key = RSA.Create(2048);
        using var certificate = SelfSigned(key);

        var reason = Pkcs12Protection.Unprotected(HandMadePfx.Build(certificate, key, withMac: true, berConstructedOctets));

        Assert.Contains("keyBag", reason);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(3)]
    [InlineData(8)]
    public void APfxWithAPlainKeyBag_NestedInSafeContentsBags_IsNot(int nesting)
    {
        using var key = RSA.Create(2048);
        using var certificate = SelfSigned(key);

        var reason = Pkcs12Protection.Unprotected(HandMadePfx.Build(certificate, key, withMac: true, nesting: nesting));

        Assert.Contains("keyBag", reason);
    }

    [Fact]
    public void SafeContentsBags_NestedTooDeeply_AreRefused()
    {
        using var key = RSA.Create(2048);
        using var certificate = SelfSigned(key);

        var reason = Pkcs12Protection.Unprotected(HandMadePfx.Build(certificate, key, withMac: true, nesting: 9));

        Assert.Contains("nested too deeply", reason);
    }

    [Theory]
    [InlineData(new byte[0])]
    [InlineData(new byte[] { 0x30, 0x03, 0x02, 0x01, 0x03 })]
    [InlineData(new byte[] { 0x04, 0x01, 0x00 })]
    [InlineData(new byte[] { 0x30, 0x80 })]
    public void SomethingElse_IsNotAPkcs12File(byte[] bytes)
    {
        Assert.NotNull(Pkcs12Protection.Unprotected(bytes));
    }

    [Fact]
    public void AnotherVersion_IsRefused()
    {
        Assert.Contains("version 3", Pkcs12Protection.Unprotected([0x30, 0x03, 0x02, 0x01, 0x02]));
    }

    internal static X509Certificate2 SelfSigned(RSA key)
    {
        var request = new CertificateRequest("CN=pkcs12 test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
    }
}
