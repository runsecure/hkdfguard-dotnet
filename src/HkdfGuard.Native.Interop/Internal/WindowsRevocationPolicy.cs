using System.Security;

namespace HkdfGuard.Native.Interop.Internal;

/// <summary>
/// What the Windows loader's revocation pass (<c>WinTrust.CheckRevocation</c>) decides: the load is
/// refused only when Windows definitively reports a certificate in the signer's chain revoked, or
/// explicitly distrusted (in an Untrusted Certificates store). Any
/// other result - success, revocation servers unreachable, no revocation information, or any other
/// failure - lets the load continue, so a host with no network still starts. The signature and the
/// pinned signer were already validated by the first pass; this pass only adds revocation.
/// No Windows calls, so it is tested on every platform.
/// </summary>
internal static class WindowsRevocationPolicy
{
    /// <summary>CERT_E_REVOKED: a certificate was explicitly revoked by its issuer.</summary>
    internal const int CertificateRevoked = unchecked((int)0x800B010C);

    /// <summary>
    /// CRYPT_E_REVOKED: the same verdict as CryptoAPI's revocation providers report it, which
    /// WinVerifyTrust can hand back unmapped.
    /// </summary>
    internal const int CryptRevoked = unchecked((int)0x80092010);

    /// <summary>
    /// TRUST_E_EXPLICIT_DISTRUST: a certificate in the chain is in the machine's or user's Untrusted
    /// Certificates store - an administrator's own revocation, which needs no network to check.
    /// </summary>
    internal const int ExplicitDistrust = unchecked((int)0x800B0111);

    /// <summary>Whether a revocation pass that returned <paramref name="status"/> refuses the load.</summary>
    internal static bool Refuses(int status) => status is CertificateRevoked or CryptRevoked or ExplicitDistrust;

    /// <summary>Throws if <paramref name="status"/> refuses loading <paramref name="path"/>.</summary>
    /// <exception cref="SecurityException">A certificate in the signer's chain has been revoked or is explicitly distrusted.</exception>
    internal static void Verify(string path, int status)
    {
        if (Refuses(status))
            throw new SecurityException(
                status == ExplicitDistrust
                    ? $"'{path}' is signed with a certificate this machine explicitly distrusts (it is in an Untrusted Certificates store); refusing to load it."
                    : $"'{path}' is signed with a certificate that has been revoked; refusing to load it. Install a current release.");
    }
}
