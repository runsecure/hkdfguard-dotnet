using System.Collections.Concurrent;
using System.Diagnostics;

namespace HkdfGuard.Cache.Test.TestHelpers;

/// <summary>
/// Collects everything HkdfGuard's failed activities show - status and exception events - that were
/// started in the test that created it, not one running beside it.
/// </summary>
internal sealed class RecordedFailures : IDisposable
{
    private readonly ActivityListener _listener;
    private readonly Activity _test = new Activity("test").Start();
    private readonly ConcurrentQueue<string> _texts = new();

    public RecordedFailures()
    {
        _listener = new ActivityListener
        {
            ShouldListenTo = source => source.Name.StartsWith("HkdfGuard", StringComparison.Ordinal),
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllData,
            ActivityStopped = activity =>
            {
                if (activity.TraceId != _test.TraceId || activity.Status != ActivityStatusCode.Error)
                    return;
                var events = activity.Events.SelectMany(e => e.Tags).Select(tag => $"{tag.Key}={tag.Value}");
                _texts.Enqueue($"{activity.OperationName}: {activity.StatusDescription}\n{string.Join('\n', events)}");
            },
        };
        ActivitySource.AddActivityListener(_listener);
    }

    /// <summary>One text per failed activity, starting with the activity's name.</summary>
    public IReadOnlyCollection<string> Texts => _texts;

    public void Dispose()
    {
        _listener.Dispose();
        _test.Dispose();
    }
}
