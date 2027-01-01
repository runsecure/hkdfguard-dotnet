using Amazon;
using Amazon.Runtime;

namespace HkdfGuard.Internal;

/// <summary>
/// What the Secrets Manager cache and pipeline writer refuse, as KeyVaultClientChecks does for Key
/// Vault: SDK settings that would log a response body. For a status outside 2xx the SDK throws
/// before the capturing handlers see the response, and its error handler reads the body into
/// unpinned memory and, with either setting, logs it whole - so an intermediary answering
/// GetSecretValue with an error status and the real secret as its body would put the secret in
/// the log. A 2xx is captured and blanked before the SDK's own logging. And an endpoint reached over
/// plain http, where anyone on the way could read the secret, except on this machine (an emulator).
/// An HttpClientFactory's handler can't be looked into: one that doesn't check certificates is the
/// caller's to avoid.
/// </summary>
internal static class AwsClientChecks
{
    /// <summary>Refuses config's own response logging, and the process-wide one, and a plain http endpoint.</summary>
    /// <exception cref="ArgumentException">config logs responses, or its endpoint is http on another machine</exception>
    /// <exception cref="InvalidOperationException">AWSConfigs.LoggingConfig.LogResponses isn't Never</exception>
    public static void Check(ClientConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        if (config.LogResponse)
            throw new ArgumentException("LogResponse would log response bodies, which can hold a secret's value; turn it off for this client.", nameof(config));
        // ServiceURL is also what AWS_ENDPOINT_URL or a profile's endpoint_url sets.
        if (string.IsNullOrEmpty(config.ServiceURL) ? config.UseHttp : !IsSecure(new Uri(config.ServiceURL)))
            throw new ArgumentException("The client would read secrets over plain http, which anyone on the way could read: use an https endpoint. http is allowed only on a loopback address.", nameof(config));
        CheckProcessWide();
    }

    /// <summary>
    /// Refuses the endpoint a request is about to be sent to, however it was chosen - a custom
    /// EndpointProvider, or a config changed since it was checked - if it is plain http on another machine.
    /// </summary>
    /// <exception cref="InvalidOperationException">endpoint is http and not on a loopback address</exception>
    public static void CheckEndpoint(Uri? endpoint)
    {
        if (endpoint is null || !IsSecure(endpoint))
            throw new InvalidOperationException("The request would read a secret over plain http, which anyone on the way could read; nothing was sent. Use an https endpoint.");
    }

    private static bool IsSecure(Uri endpoint)
        => endpoint.Scheme == Uri.UriSchemeHttps || (endpoint.Scheme == Uri.UriSchemeHttp && endpoint.IsLoopback);

    /// <summary>
    /// Refuses the process-wide response logging. Process-wide, so it can be turned on after a client
    /// is made: checked before every call as well.
    /// </summary>
    /// <exception cref="InvalidOperationException">AWSConfigs.LoggingConfig.LogResponses isn't Never</exception>
    public static void CheckProcessWide()
    {
        if (AWSConfigs.LoggingConfig.LogResponses != ResponseLoggingOption.Never)
            throw new InvalidOperationException(
                $"AWSConfigs.LoggingConfig.LogResponses is {AWSConfigs.LoggingConfig.LogResponses}, which logs response bodies - an error response's included - and those can hold a secret's value. Set it to Never to read secrets.");
    }
}
