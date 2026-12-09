using System.Net;

namespace HkdfGuard.Integration.HashiCorpVault;

/// <summary>
/// The proxy settings inner gives, except that a loopback address is always reached directly: a
/// local Vault Agent or dev server is the one place plain http is allowed, and a proxy given that
/// request would see the token and every secret in it.
/// </summary>
/// <param name="inner">The proxy for every other address, asked on each request; may give null for none.</param>
internal sealed class LoopbackDirectProxy(Func<IWebProxy?> inner) : IWebProxy
{
    public ICredentials? Credentials
    {
        get => inner()?.Credentials;
        set
        {
            if (inner() is { } proxy)
                proxy.Credentials = value;
        }
    }

    public Uri? GetProxy(Uri destination) => destination.IsLoopback ? null : inner()?.GetProxy(destination);

    public bool IsBypassed(Uri host) => host.IsLoopback || (inner()?.IsBypassed(host) ?? true);
}
