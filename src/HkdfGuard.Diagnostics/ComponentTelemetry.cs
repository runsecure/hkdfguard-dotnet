using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace HkdfGuard.Diagnostics;

/// <summary>
/// One component's telemetry surface: an ActivitySource and Meter sharing that component's scope
/// name, an EnableSensitiveLogging toggle, and the RecordException/LogSensitiveOperation helpers
/// every operation across the library calls through. A single implementation shared by every
/// component in <see cref="HkdfGuardTelemetry"/> - replacing what used to be six near-identical,
/// hand-duplicated Diagnostics classes.
/// </summary>
public sealed class ComponentTelemetry
{
    private readonly ComponentTelemetry? _sharedFlagOwner;

    /// <summary>
    /// This component's ActivitySource/Meter scope name - e.g. "HkdfGuard.Cache".
    /// </summary>
    public string SourceName { get; }

    public ActivitySource ActivitySource { get; }

    public Meter Meter { get; }

    /// <param name="sourceName">This component's ActivitySource/Meter scope name.</param>
    internal ComponentTelemetry(string sourceName)
    {
        SourceName = sourceName;
        ActivitySource = new ActivitySource(sourceName);
        Meter = new Meter(sourceName);
    }

    /// <param name="sourceName">This component's ActivitySource/Meter scope name.</param>
    /// <param name="sharedFlagOwner">EnableSensitiveLogging delegates to this component's own
    /// flag instead of keeping an independent one - e.g. Cache/DataProtection/EncryptedConfiguration
    /// all share Root's flag.</param>
    internal ComponentTelemetry(string sourceName, ComponentTelemetry sharedFlagOwner)
        : this(sourceName)
    {
        _sharedFlagOwner = sharedFlagOwner;
    }

    /// <summary>
    /// When enabled, sensitive operations emit additional debug telemetry (operation metadata such
    /// as buffer lengths and identifiers). Raw key, plaintext, and ciphertext bytes are never
    /// logged, regardless of this setting. Components constructed with a sharedFlagOwner read and
    /// write that owner's flag instead of keeping their own.
    /// </summary>
    public bool EnableSensitiveLogging
    {
        get => _sharedFlagOwner?.EnableSensitiveLogging ?? field;
        set
        {
            if (_sharedFlagOwner is not null)
                _sharedFlagOwner.EnableSensitiveLogging = value;
            else
                field = value;
        }
    }

    /// <summary>
    /// What replaces a secret's name in a failure that is logged or traced while sensitive logging is off.
    /// </summary>
    public const string RedactedName = "[redacted]";

    /// <summary>
    /// Records an exception on the current activity and marks it as errored. The exception is recorded
    /// as it is: for one that may name a secret, use <see cref="RecordFailure"/>.
    /// </summary>
    public static void RecordException(Activity? activity, Exception exception)
    {
        // A redacted exception is recorded under the type of the one it stands for.
        var tags = exception is RedactedException redacted
            ? new TagList { { "exception.type", redacted.OriginalType } }
            : default;
        activity?.AddException(exception, tags);
        activity?.SetStatus(ActivityStatusCode.Error, exception.Message);
    }

    /// <summary>
    /// Records exception on activity as <see cref="LoggedException"/> gives it - naming no secret unless
    /// sensitive logging is on - and marks the activity as errored. names is also noted on the exception
    /// (<see cref="NoteQuotedNames"/>), so whatever records it further up leaves them out too.
    /// </summary>
    /// <param name="activity">The activity; nothing is recorded if null, but names are still noted</param>
    /// <param name="exception">The failure</param>
    /// <param name="names">Every name the failure could quote; a null or empty one is ignored</param>
    public void RecordFailure(Activity? activity, Exception exception, params IEnumerable<string?> names)
    {
        NoteQuotedNames(exception, names);
        if (activity is not null)
            RecordException(activity, LoggedException(exception));
    }

    /// <summary>
    /// exception as a log entry or an activity may show it: exception itself while this component's
    /// <see cref="EnableSensitiveLogging"/> is on; otherwise one whose Message, StackTrace and ToString()
    /// are exception's with every occurrence of each of names, and of the names noted on it
    /// (<see cref="NoteQuotedNames"/>), replaced by <see cref="RedactedName"/>. Pass every name the
    /// failure could quote: the name looked up, and any secret or key name it involved.
    /// <para>
    /// A name is matched ignoring ASCII case - as written, as escaped in a URL, and as Go's %q and JSON
    /// encoders escape it - wherever it appears, inside a longer word included, since a store may quote a
    /// name with something of its own attached (an AWS Secrets Manager ARN ends "name-AbCdEf"). So a
    /// message can lose more than the name: "db-password" becomes "db-[redacted]word" for a secret
    /// named "pass". Only a name of one or two bytes is matched as a whole token. Longer names are
    /// replaced first.
    /// </para>
    /// <para>
    /// The result has no InnerException and doesn't lead back to exception: log and trace it, and keep
    /// exception itself to throw.
    /// </para>
    /// </summary>
    public Exception LoggedException(Exception exception, params IEnumerable<string?> names)
    {
        ArgumentNullException.ThrowIfNull(exception);
        if (EnableSensitiveLogging)
            return exception;

        var quoted = NameRedaction.NotedNames(exception);
        quoted.AddRange(names.Where(name => !string.IsNullOrEmpty(name))!);
        return new RedactedException(exception, quoted);
    }

    /// <summary>
    /// Notes that exception's text may quote names, for <see cref="LoggedException"/> to leave them out
    /// wherever the failure is recorded: here, or by a caller further up - a collection, say - that
    /// doesn't know which names its source used. The exception itself isn't changed. At most 256 names
    /// are kept for one exception.
    /// </summary>
    public static void NoteQuotedNames(Exception exception, params IEnumerable<string?> names)
    {
        ArgumentNullException.ThrowIfNull(exception);
        ArgumentNullException.ThrowIfNull(names);
        NameRedaction.Note(exception, names);
    }

    /// <summary>
    /// Emits a fixed-name (<see cref="EventNames.SensitiveOperation"/>) debug event when
    /// <see cref="EnableSensitiveLogging"/> is set, carrying operationName and every detail as
    /// attributes. Only pass non-sensitive metadata (lengths, identifiers, timings) as details -
    /// never raw key, plaintext, or ciphertext bytes.
    /// </summary>
    public void LogSensitiveOperation(Activity? activity, string operationName, params (string Key, object? Value)[] details)
    {
        if (!EnableSensitiveLogging || activity is null)
            return;

        var tags = new ActivityTagsCollection { [AttributeNames.OperationName] = operationName };
        foreach (var (key, value) in details)
            tags[key] = value;

        activity.AddEvent(new ActivityEvent(EventNames.SensitiveOperation, tags: tags));
    }
}
