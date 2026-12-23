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
}
