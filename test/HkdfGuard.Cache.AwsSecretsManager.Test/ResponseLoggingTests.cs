using System.Net;
using Amazon;
using HkdfGuard.Cache.AwsSecretsManager.Test.TestHelpers;

namespace HkdfGuard.Cache.AwsSecretsManager.Test;

[CollectionDefinition(nameof(AwsProcessWideLogging), DisableParallelization = true)]
public sealed class AwsProcessWideLogging;

/// <summary>
/// Y6: for an error status the SDK logs the response body whole, with either setting on, before
/// the capture handler sees it. The cache refuses both. Alone, since one setting is process-wide.
/// </summary>
[Collection(nameof(AwsProcessWideLogging))]
public class ResponseLoggingTests
{
    [Fact]
    public async Task AClientConfigThatLogsResponses_IsRefused()
    {
        var config = new FakeSecretsManager().Config();
        config.LogResponse = true;

        var ring = await TestRing.CreateAsync();

        var e = Assert.Throws<ArgumentException>(() => new AwsSecretsManagerSecretCache(ring, config, FakeSecretsManager.Credentials));
        Assert.Equal("config", e.ParamName);
    }

    [Theory]
    [InlineData(ResponseLoggingOption.OnError)]
    [InlineData(ResponseLoggingOption.Always)]
    public async Task ProcessWideResponseLogging_IsRefused_AtConstruction_AndAtEachFetch(ResponseLoggingOption option)
    {
        var ring = await TestRing.CreateAsync();
        var aws = new FakeSecretsManager();
        aws.SetString("item", "value");
        using var cache = new AwsSecretsManagerSecretCache(ring, aws.Config(), FakeSecretsManager.Credentials);
        var before = AWSConfigs.LoggingConfig.LogResponses;
        try
        {
            AWSConfigs.LoggingConfig.LogResponses = option;

            Assert.Throws<InvalidOperationException>(() => new AwsSecretsManagerSecretCache(ring, aws.Config(), FakeSecretsManager.Credentials));
            Assert.Throws<InvalidOperationException>(() => cache.Decrypt("item", new byte[16]));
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
    public async Task APlainHttpEndpoint_IsRefused_ExceptOnThisMachine(string? serviceUrl, bool accepted)
    {
        var ring = await TestRing.CreateAsync();
        var config = new FakeSecretsManager().Config();
        if (serviceUrl is null)
            config.UseHttp = true;
        else
            config.ServiceURL = serviceUrl;

        if (accepted)
            new AwsSecretsManagerSecretCache(ring, config, FakeSecretsManager.Credentials).Dispose();
        else
            Assert.Equal("config", Assert.Throws<ArgumentException>(() => new AwsSecretsManagerSecretCache(ring, config, FakeSecretsManager.Credentials)).ParamName);
    }

    [Fact]
    public async Task AnEndpointThatTurnsOutToBePlainHttp_IsSentNothing()
    {
        var ring = await TestRing.CreateAsync();
        var aws = new FakeSecretsManager();
        aws.SetString("item", "value");
        var config = aws.Config();
        config.EndpointProvider = new Amazon.Runtime.Endpoints.StaticEndpointProvider("http://192.0.2.1:4566");
        using var client = new AwsSecretsManagerSecretCache(ring, config, FakeSecretsManager.Credentials);

        Assert.Throws<InvalidOperationException>(() => client.Decrypt("item", new byte[16]));
        Assert.Empty(aws.Gets);
    }
}
