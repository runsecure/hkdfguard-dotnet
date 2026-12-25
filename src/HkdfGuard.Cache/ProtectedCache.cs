using HkdfGuard.Abstractions;
using HkdfGuard.Diagnostics;
using Microsoft.Extensions.Logging;

namespace HkdfGuard.Cache;

/// <summary>
/// Default IProtectedCache. Backed by an IKeyRing (a KeyRing) - every Add/AddOrUpdate encrypts
/// under the ring's current key and records its version, and every Decrypt reveals under the
/// version the entry recorded (see ProtectedCacheBase), so the cache follows key rotation while
/// values stored earlier stay readable. When the ring rotates, every value is re-encrypted under the
/// new key while the old one still decrypts (IKeyRing.AddRotationCallback), so values outlive the
/// retirement of the key they were stored under. Add uses TryAdd as its atomicity gate so a duplicate name is rejected even under
/// concurrent callers; AddOrUpdate's upsert and Decrypt's reads are otherwise lock-free, so
/// this holds up under highly concurrent access in every direction. Nothing here ever holds
/// plaintext beyond the duration of a single Add/AddOrUpdate/Decrypt call.
///
/// The pattern class for HkdfGuard.Diagnostics's metrics/logging extension points: logger is
/// optional (defaults to null, so every existing call site keeps compiling unchanged) and, when
/// supplied, receives a debug log per sensitive operation and an error log per failure alongside
/// the existing Activity/CacheMetrics.Operations telemetry.
/// </summary>
public sealed class ProtectedCache : ProtectedCacheBase, IProtectedCache
{
    private readonly ILogger<ProtectedCache>? logger;

    // Held here because the ring holds it only weakly: it lives exactly as long as this cache.
    private readonly Action<int> _onRotated;

    /// <param name="keyRing">Supplies the current key for every Add/AddOrUpdate and the recorded
    /// version's key for every Decrypt, and calls back on rotation. Owned by the caller: the cache
    /// never disposes keys.</param>
    /// <param name="logger">Optional; see the class remarks. Also receives an error log for each
    /// value that couldn't be re-encrypted after a rotation.</param>
    public ProtectedCache(IKeyRing keyRing, ILogger<ProtectedCache>? logger = null)
        : base(keyRing)
    {
        ArgumentNullException.ThrowIfNull(keyRing);
        this.logger = logger;
        _onRotated = _ => ReEncryptAfterRotation();
        keyRing.AddRotationCallback(_onRotated);
    }

    // A value that fails keeps its old key, and throws KeyNotFoundException once that key retires.
    private void ReEncryptAfterRotation()
    {
        using var activity = HkdfGuardTelemetry.Cache.ActivitySource.StartActivity(ActivityNames.Cache.ReEncrypt);
        var failures = ReEncryptUnderCurrentKey();
        foreach (var failure in failures)
        {
            HkdfGuardTelemetry.Cache.RecordFailure(activity, failure); // its entry's name is noted on it
            logger?.OperationFailed(ActivityNames.Cache.ReEncrypt, HkdfGuardTelemetry.Cache.LoggedException(failure));
        }

        RecordOperation(ActivityNames.Cache.ReEncrypt, success: failures.Count == 0);
    }
    /// <inheritdoc/>
    public void Add(string name, Span<byte> plaintext)
    {
        using var activity = HkdfGuardTelemetry.Cache.ActivitySource.StartActivity(ActivityNames.Cache.Add);
        if (HkdfGuardTelemetry.Cache.EnableSensitiveLogging)
            HkdfGuardTelemetry.Cache.LogSensitiveOperation(activity, ActivityNames.Cache.Add,
                (AttributeNames.Name, name), (AttributeNames.PlaintextLength, plaintext.Length));

        try
        {
            if (!Data.TryAdd(name, Encrypt(name, plaintext)))
                throw new ArgumentException("An item with the same name has already been added.", nameof(name));

            RecordOperation(ActivityNames.Cache.Add, success: true);
            LogCompleted(ActivityNames.Cache.Add, name);
        }
        catch (Exception ex)
        {
            HkdfGuardTelemetry.Cache.RecordFailure(activity, ex, name);
            logger?.OperationFailed(ActivityNames.Cache.Add, HkdfGuardTelemetry.Cache.LoggedException(ex));
            RecordOperation(ActivityNames.Cache.Add, success: false);
            throw;
        }
    }

    /// <inheritdoc/>
    public void Add(string name, Span<char> plaintext)
    {
        using var activity = HkdfGuardTelemetry.Cache.ActivitySource.StartActivity(ActivityNames.Cache.Add);
        if (HkdfGuardTelemetry.Cache.EnableSensitiveLogging)
            HkdfGuardTelemetry.Cache.LogSensitiveOperation(activity, ActivityNames.Cache.Add,
                (AttributeNames.Name, name), (AttributeNames.PlaintextLength, plaintext.Length));

        try
        {
            if (!Data.TryAdd(name, EncryptChars(name, plaintext)))
                throw new ArgumentException("An item with the same name has already been added.", nameof(name));

            RecordOperation(ActivityNames.Cache.Add, success: true);
            LogCompleted(ActivityNames.Cache.Add, name);
        }
        catch (Exception ex)
        {
            HkdfGuardTelemetry.Cache.RecordFailure(activity, ex, name);
            logger?.OperationFailed(ActivityNames.Cache.Add, HkdfGuardTelemetry.Cache.LoggedException(ex));
            RecordOperation(ActivityNames.Cache.Add, success: false);
            throw;
        }
    }

    /// <inheritdoc/>
    public void AddOrUpdate(string name, Span<byte> plaintext)
    {
        using var activity = HkdfGuardTelemetry.Cache.ActivitySource.StartActivity(ActivityNames.Cache.AddOrUpdate);
        if (HkdfGuardTelemetry.Cache.EnableSensitiveLogging)
            HkdfGuardTelemetry.Cache.LogSensitiveOperation(activity, ActivityNames.Cache.AddOrUpdate,
                (AttributeNames.Name, name), (AttributeNames.PlaintextLength, plaintext.Length));

        try
        {
            Data[name] = Encrypt(name, plaintext);
            RecordOperation(ActivityNames.Cache.AddOrUpdate, success: true);
            LogCompleted(ActivityNames.Cache.AddOrUpdate, name);
        }
        catch (Exception ex)
        {
            HkdfGuardTelemetry.Cache.RecordFailure(activity, ex, name);
            logger?.OperationFailed(ActivityNames.Cache.AddOrUpdate, HkdfGuardTelemetry.Cache.LoggedException(ex));
            RecordOperation(ActivityNames.Cache.AddOrUpdate, success: false);
            throw;
        }
    }

    /// <inheritdoc/>
    public void AddOrUpdate(string name, Span<char> plaintext)
    {
        using var activity = HkdfGuardTelemetry.Cache.ActivitySource.StartActivity(ActivityNames.Cache.AddOrUpdate);
        if (HkdfGuardTelemetry.Cache.EnableSensitiveLogging)
            HkdfGuardTelemetry.Cache.LogSensitiveOperation(activity, ActivityNames.Cache.AddOrUpdate,
                (AttributeNames.Name, name), (AttributeNames.PlaintextLength, plaintext.Length));

        try
        {
            Data[name] = EncryptChars(name, plaintext);
            RecordOperation(ActivityNames.Cache.AddOrUpdate, success: true);
            LogCompleted(ActivityNames.Cache.AddOrUpdate, name);
        }
        catch (Exception ex)
        {
            HkdfGuardTelemetry.Cache.RecordFailure(activity, ex, name);
            logger?.OperationFailed(ActivityNames.Cache.AddOrUpdate, HkdfGuardTelemetry.Cache.LoggedException(ex));
            RecordOperation(ActivityNames.Cache.AddOrUpdate, success: false);
            throw;
        }
    }

    /// <inheritdoc/>
    protected override void OnDecryptFailed(Exception exception)
        => logger?.OperationFailed(ActivityNames.Cache.Decrypt, HkdfGuardTelemetry.Cache.LoggedException(exception));

    // Only once it has: an entry that says "completed" must not precede the outcome.
    private void LogCompleted(string operationName, string name)
    {
        if (HkdfGuardTelemetry.Cache.EnableSensitiveLogging)
            logger?.SensitiveOperationLogged(operationName, name);
    }

    private static void RecordOperation(string operationName, bool success)
        => CacheMetrics.Operations.Add(1,
            new KeyValuePair<string, object?>(AttributeNames.OperationName, operationName),
            new KeyValuePair<string, object?>(AttributeNames.Result, success ? "success" : "error"));
}
