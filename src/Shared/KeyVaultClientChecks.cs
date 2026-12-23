using Azure.Security.KeyVault.Secrets;

namespace HkdfGuard.Internal;

/// <summary>
/// What the Key Vault cache and pipeline writer refuse before building their SecretClient: options
/// that would put secrets in a log or the bearer token in another's hands, and a vault address that
/// isn't just a vault.
/// </summary>
internal static class KeyVaultClientChecks
{
    /// <exception cref="ArgumentNullException">vaultUri is null</exception>
    /// <exception cref="ArgumentException">vaultUri isn't an https vault address alone, or options log
    /// response content or skip the challenge's resource check</exception>
    public static void Check(Uri vaultUri, SecretClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(vaultUri);
        // SecretClient appends "secrets/{name}" to the address's path and keeps its query, so a path
        // or query would send every request, and the token, somewhere other than the vault's API.
        if (!vaultUri.IsAbsoluteUri || vaultUri.Scheme != Uri.UriSchemeHttps || vaultUri.UserInfo.Length > 0
            || vaultUri.AbsolutePath != "/" || vaultUri.Query.Length > 0 || vaultUri.Fragment.Length > 0)
            throw new ArgumentException("The vault's address must be https://{vault}.vault.azure.net/ (or a sovereign cloud's), with no path, query or credentials.", nameof(vaultUri));

        if (options.Diagnostics.IsLoggingContentEnabled)
            throw new ArgumentException("Logging response content would log every secret's value; turn it off for this client.", nameof(options));

        // With it, the credential's bearer token goes to whatever resource the server's challenge
        // names, not only to Key Vault: a hostile address would receive it.
        if (options.DisableChallengeResourceVerification)
            throw new ArgumentException("DisableChallengeResourceVerification would send the bearer token to whatever the server's challenge names; leave it off.", nameof(options));
    }
}
