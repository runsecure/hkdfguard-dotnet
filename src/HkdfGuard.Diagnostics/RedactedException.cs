namespace HkdfGuard.Diagnostics;

/// <summary>
/// A failure as a log entry or an activity shows it while sensitive logging is off: the text of the
/// exception it stands for, without the secrets' names that text quoted. It deliberately keeps no
/// reference to that exception, whose message a log sink walking InnerException would find. Never
/// thrown; see <see cref="ComponentTelemetry.LoggedException"/>.
/// </summary>
internal sealed class RedactedException : Exception
{
    private readonly string _text;

    internal RedactedException(Exception original, IEnumerable<string> names)
        : this(original, NameRedaction.Tokens(names))
    {
    }

    private RedactedException(Exception original, IReadOnlyList<(string Token, bool WholeToken)> tokens)
        : base(NameRedaction.Redact(original.Message, tokens))
    {
        OriginalType = original.GetType().ToString();
        HResult = original.HResult;
        StackTrace = original.StackTrace is { } stackTrace ? NameRedaction.Redact(stackTrace, tokens) : null;

        // The type leads an exception's text; it is put back whole, since a secret's name may be a word in it.
        var text = original.ToString();
        _text = text.StartsWith(OriginalType, StringComparison.Ordinal)
            ? OriginalType + NameRedaction.Redact(text[OriginalType.Length..], tokens)
            : NameRedaction.Redact(text, tokens);
    }

    /// <summary>The full name of the exception's type.</summary>
    internal string OriginalType { get; }

    /// <summary>The exception's stack trace.</summary>
    public override string? StackTrace { get; }

    /// <summary>The exception's text - its type, message, inner exceptions and stack trace - without the names.</summary>
    public override string ToString() => _text;
}
