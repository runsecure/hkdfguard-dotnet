using Amazon;
using Amazon.Runtime;

namespace HkdfGuard.Internal;

/// <summary>
/// What the Secrets Manager cache and pipeline writer refuse, as KeyVaultClientChecks does for Key
/// Vault: SDK settings that would log a response body. For a status outside 2xx the SDK throws
/// before the capturing handlers see the response, and its error handler reads the body into
/// unpinned memory and, with either setting, logs it whole - so an intermediary answering
/// GetSecretValue with an error status and the real secret as its body would put the secret in
/// the log. A 2xx is captured and blanked before the SDK's own logging.
/// </summary>
internal static class AwsClientChecks
{
    /// <summary>Refuses config's own response logging, and the process-wide one.</summary>
    /// <exception cref="ArgumentException">config logs responses</exception>
    /// <exception cref="InvalidOperationException">AWSConfigs.LoggingConfig.LogResponses isn't Never</exception>
    public static void Check(ClientConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        if (config.LogResponse)
            throw new ArgumentException("LogResponse would log response bodies, which can hold a secret's value; turn it off for this client.", nameof(config));
        CheckProcessWide();
    }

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
