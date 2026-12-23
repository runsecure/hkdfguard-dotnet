using System.Security;
using HkdfGuard.Native.Interop.Internal;

namespace HkdfGuard.Native.Interop.Test;

// The decision only - no Windows calls - so it runs on every platform.
public class WindowsRevocationPolicyTests
{
    private const string Path = @"C:\Program Files\HkdfGuard\v1\HkdfGuard.dll";

    [Fact]
    public void ARevokedCertificate_RefusesTheLoad()
    {
        Assert.True(WindowsRevocationPolicy.Refuses(unchecked((int)0x800B010C))); // CERT_E_REVOKED

        var ex = Assert.Throws<SecurityException>(() => WindowsRevocationPolicy.Verify(Path, unchecked((int)0x800B010C)));
        Assert.Contains(Path, ex.Message);
        Assert.Contains("revoked", ex.Message);
    }

    [Fact]
    public void ARevocationReportedWithCryptoApisOwnCode_RefusesTheLoadToo()
    {
        Assert.True(WindowsRevocationPolicy.Refuses(unchecked((int)0x80092010))); // CRYPT_E_REVOKED

        var ex = Assert.Throws<SecurityException>(() => WindowsRevocationPolicy.Verify(Path, unchecked((int)0x80092010)));
        Assert.Contains("revoked", ex.Message);
    }

    // An administrator who puts the signer in an Untrusted Certificates store has revoked it locally.
    [Fact]
    public void AnExplicitlyDistrustedCertificate_RefusesTheLoad()
    {
        Assert.True(WindowsRevocationPolicy.Refuses(unchecked((int)0x800B0111))); // TRUST_E_EXPLICIT_DISTRUST

        var ex = Assert.Throws<SecurityException>(() => WindowsRevocationPolicy.Verify(Path, unchecked((int)0x800B0111)));
        Assert.Contains("explicitly distrusts", ex.Message);
        Assert.Contains(Path, ex.Message);
    }

    [Theory]
    [InlineData(0)]                                // success: checked, not revoked
    [InlineData(unchecked((int)0x80092013))]       // CRYPT_E_REVOCATION_OFFLINE: servers unreachable
    [InlineData(unchecked((int)0x80092012))]       // CRYPT_E_NO_REVOCATION_CHECK: no revocation information
    [InlineData(unchecked((int)0x800B010E))]       // CERT_E_REVOCATION_FAILURE: status could not be determined
    [InlineData(unchecked((int)0x800B0101))]       // any other result (CERT_E_EXPIRED here)
    public void AnyOtherResult_LetsTheLoadContinue(int status)
    {
        Assert.False(WindowsRevocationPolicy.Refuses(status));
        WindowsRevocationPolicy.Verify(Path, status);
    }
}
