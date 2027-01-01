using Amazon;
using HkdfGuard.CryptoProvider.Managed;
using HkdfGuard.DataEncryptionKey.FormatProvider;
using HkdfGuard.Pipeline.AwsSecretsManager.Test.TestHelpers;

namespace HkdfGuard.Pipeline.AwsSecretsManager.Test;

[CollectionDefinition(nameof(AwsProcessWideLogging), DisableParallelization = true)]
public sealed class AwsProcessWideLogging;

/// <summary>
/// Y6: for an error status the SDK logs the response body whole, with either setting on, before
/// the capture handler sees it. The writer refuses both. Alone, since one setting is process-wide.
/// </summary>
[Collection(nameof(AwsProcessWideLogging))]
public class ResponseLoggingTests
{
    private readonly PipelineDataProtector _protector = new(new DefaultFormatProvider(), keyVersion: 3);

    [Fact]
    public void AClientConfigThatLogsResponses_IsRefused()
    {
        var config = new FakeSecretsManager().Config();
        config.LogResponse = true;

        var e = Assert.Throws<ArgumentException>(() => new AwsSecretsManagerSecretPipelineWriter(_protector, ["item"], config, FakeSecretsManager.Credentials));
        Assert.Equal("config", e.ParamName);
    }

    [Theory]
    [InlineData(ResponseLoggingOption.OnError)]
    [InlineData(ResponseLoggingOption.Always)]
    public async Task ProcessWideResponseLogging_IsRefused_AtConstruction_AndAtEachPull(ResponseLoggingOption option)
    {
        var aws = new FakeSecretsManager();
        aws.SetString("item", "value");
        using var writer = new AwsSecretsManagerSecretPipelineWriter(_protector, ["item"], aws.Config(), FakeSecretsManager.Credentials);
        var before = AWSConfigs.LoggingConfig.LogResponses;
        try
        {
            AWSConfigs.LoggingConfig.LogResponses = option;

            Assert.Throws<InvalidOperationException>(() => new AwsSecretsManagerSecretPipelineWriter(_protector, ["item"], aws.Config(), FakeSecretsManager.Credentials));
            await Assert.ThrowsAsync<InvalidOperationException>(() => writer.PullSecretsAsync());
            Assert.Empty(aws.Gets);
        }
        finally
        {
            AWSConfigs.LoggingConfig.LogResponses = before;
        }
    }

    [Theory]
    [InlineData("http://secretsmanager.us-east-1.amazonaws.com", false)]
    [InlineData("http://192.0.2.1:4566", false)]
    [InlineData("http://localhost:4566", true)]
    [InlineData("http://127.0.0.1:4566", true)]
    [InlineData("https://vpce-1.secretsmanager.us-east-1.vpce.amazonaws.com", true)]
    [InlineData(null, false)] // UseHttp, with the region's own endpoint
    public void APlainHttpEndpoint_IsRefused_ExceptOnThisMachine(string? serviceUrl, bool accepted)
    {
        var config = new FakeSecretsManager().Config();
        if (serviceUrl is null)
            config.UseHttp = true;
        else
            config.ServiceURL = serviceUrl;

        if (accepted)
            new AwsSecretsManagerSecretPipelineWriter(_protector, ["item"], config, FakeSecretsManager.Credentials).Dispose();
        else
            Assert.Equal("config", Assert.Throws<ArgumentException>(() => new AwsSecretsManagerSecretPipelineWriter(_protector, ["item"], config, FakeSecretsManager.Credentials)).ParamName);
    }

    [Fact]
    public async Task AnEndpointThatTurnsOutToBePlainHttp_IsSentNothing()
    {
        var aws = new FakeSecretsManager();
        aws.SetString("item", "value");
        var config = aws.Config();
        config.EndpointProvider = new Amazon.Runtime.Endpoints.StaticEndpointProvider("http://192.0.2.1:4566");
        using var client = new AwsSecretsManagerSecretPipelineWriter(_protector, ["item"], config, FakeSecretsManager.Credentials);

        await Assert.ThrowsAsync<InvalidOperationException>(() => client.PullSecretsAsync());
        Assert.Empty(aws.Gets);
    }
}
