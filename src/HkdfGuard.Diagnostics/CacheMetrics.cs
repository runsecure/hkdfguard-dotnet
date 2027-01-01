using System.Diagnostics.Metrics;

namespace HkdfGuard.Diagnostics;

/// <summary>
/// Cache component instruments, built on HkdfGuardTelemetry.Cache.Meter. Operations counts every
/// ProtectedCache Add/AddOrUpdate call, every Decrypt of a ProtectedCache or remote secret cache,
/// and every fetch a populating cache (e.g.
/// AzureKeyVaultSecretCache, AwsSecretsManagerSecretCache, GoogleSecretManagerSecretCache) makes on a miss, tagged with AttributeNames.OperationName (which
/// ActivityNames.Cache constant ran) and AttributeNames.Result ("success" or "error", or
/// "not_found" for a decrypt or fetch of a name that has no value).
/// </summary>
public static class CacheMetrics
{
    public static readonly Counter<long> Operations = HkdfGuardTelemetry.Cache.Meter.CreateCounter<long>(
        MetricNames.Cache.Operations,
        unit: "{operation}",
        description: "Number of ProtectedCache operations, tagged by operation and result.");
}
