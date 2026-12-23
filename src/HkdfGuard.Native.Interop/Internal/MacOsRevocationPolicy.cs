using System.Security;

namespace HkdfGuard.Native.Interop.Internal;

/// <summary>
/// What the macOS loader's revocation pass (<c>MacOsNative.CheckCodeSignatureRevocation</c>:
/// SecStaticCodeCheckValidity with kSecCSEnforceRevocationChecks) decides, as
/// <see cref="WindowsRevocationPolicy"/> does on Windows: the load is refused only when macOS
/// definitively reports the signing certificate, or the notarization, revoked. Any other result -
/// success, the revocation servers unreachable, an incomplete check - lets the load continue, so a
/// host with no network still starts. The signature and the requirement were already validated by
/// the first pass; this pass only adds revocation. No macOS calls, so it is tested on every platform.
/// </summary>
internal static class MacOsRevocationPolicy
{
    /// <summary>errSecCertificateRevoked: a certificate in the signer's chain was revoked.</summary>
    internal const int CertificateRevoked = -67820;

    /// <summary>errSecCSRevokedNotarization: Apple's notarization service reports the code revoked.</summary>
    internal const int NotarizationRevoked = -66992;

    /// <summary>CSSMERR_TP_CERT_REVOKED: the same verdict as the older trust policy reports it.</summary>
    internal const int TrustPolicyCertificateRevoked = -2147409652;

    /// <summary>Whether a revocation pass that returned <paramref name="status"/> refuses the load.</summary>
    internal static bool Refuses(int status) => status is CertificateRevoked or NotarizationRevoked or TrustPolicyCertificateRevoked;

    /// <summary>Throws if <paramref name="status"/> refuses loading <paramref name="path"/>.</summary>
    /// <exception cref="SecurityException">The signing certificate or notarization has been revoked.</exception>
    internal static void Verify(string path, int status)
    {
        if (Refuses(status))
            throw new SecurityException(
                $"'{path}' is signed with a certificate, or notarized under a ticket, that has been revoked (OSStatus {status}); refusing to load it. Install a current release.");
    }
}
