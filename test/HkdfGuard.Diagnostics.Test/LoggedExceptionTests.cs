using System.Diagnostics;
using System.Text.Json;

namespace HkdfGuard.Diagnostics.Test;

/// <summary>What a failure shows once logged or traced: no secret's name, unless sensitive logging is on.</summary>
public sealed class LoggedExceptionTests : IDisposable
{
    private readonly ComponentTelemetry _telemetry = HkdfGuardTelemetry.Cache;
    private readonly bool _original = HkdfGuardTelemetry.Cache.EnableSensitiveLogging;

    public LoggedExceptionTests() => _telemetry.EnableSensitiveLogging = false;

    public void Dispose() => _telemetry.EnableSensitiveLogging = _original;

    private string Redact(string message, params string?[] names)
        => _telemetry.LoggedException(new InvalidOperationException(message), names).Message;

    [Fact]
    public void WithSensitiveLoggingOn_TheExceptionItselfIsReturned()
    {
        var failure = new InvalidOperationException("no 'db-password'");
        _telemetry.EnableSensitiveLogging = true;

        Assert.Same(failure, _telemetry.LoggedException(failure, "db-password"));
    }

    [Fact]
    public void EachComponentFollowsItsOwnFlag()
    {
        var failure = new InvalidOperationException("no 'db-password'");
        _telemetry.EnableSensitiveLogging = true;

        Assert.Same(failure, HkdfGuardTelemetry.DataProtection.LoggedException(failure, "db-password")); // shares Root's flag
        Assert.Equal("no '[redacted]'", HkdfGuardTelemetry.CryptoProviderManaged.LoggedException(failure, "db-password").Message);
    }

    [Theory]
    [InlineData("a 'db-password' b db-password", "db-password", "a '[redacted]' b [redacted]")]
    [InlineData("a 'DB-Password'", "db-password", "a '[redacted]'")]
    [InlineData("arn:secret:db-password-AbCdEf", "db-password", "arn:secret:[redacted]-AbCdEf")]
    [InlineData("db-password", "pass", "db-[redacted]word")]
    [InlineData("nothing here", "db-password", "nothing here")]
    [InlineData("nothing here", "", "nothing here")]
    [InlineData("nothing here", null, "nothing here")]
    // One or two bytes: only as a whole token.
    [InlineData("'db' db-x adb db_ db.", "db", "'[redacted]' db-x adb db_ [redacted].")]
    [InlineData("a cat sat on a mat", "a", "[redacted] cat sat on [redacted] mat")]
    // Only ASCII letters match in the other case.
    [InlineData("caf\u00C9 CAF\u00E9", "caf\u00E9", "caf\u00C9 [redacted]")]
    public void Names_AreReplaced(string message, string? name, string expected) => Assert.Equal(expected, Redact(message, name));

    [Fact]
    public void ALongerNameIsReplacedFirst_SoNoneOfItIsLeft()
        => Assert.Equal("'[redacted]' and '[redacted]'", Redact("'app/db-password' and 'app'", "app", "app/db-password"));

    [Theory]
    [InlineData("prod/my key", "GET https://store/prod%2Fmy%20key?x")]
    [InlineData("prod/my key", "GET https://store/prod/my%20key?x")]
    [InlineData("prod/my key", "GET https://store/?name=prod%2fmy+key")]
    [InlineData("team@prod:db", "GET https://store/team@prod:db")]
    [InlineData("team@prod:db", "GET https://store/team%40prod%3Adb")]
    [InlineData("a\"b\\c\td", """error "a\"b\\c\td" """)]
    [InlineData("caf\u00E9-key", """error "caf\u00e9-key" """)]
    [InlineData("caf\u00E9-key", """error "caf\u00E9-key" """)]
    [InlineData("a<b>&c", """error "a\u003cb\u003e\u0026c" """)]
    [InlineData("key-\U0001F511-x", """error "key-\ud83d\udd11-x" """)] // JSON's pair
    [InlineData("key-\U0001F511-x", """error "key-\U0001f511-x" """)] // Go's %+q
    [InlineData("bell-\u0007-x", """error "bell-\a-x" """)] // Go's %q
    [InlineData("app/key", """error "app\/key" """)]
    [InlineData("a-b", """error "a\u002db" """)] // everything but letters and digits escaped
    public void EscapedSpellings_AreReplaced(string name, string message)
    {
        var redacted = Redact(message, name);

        Assert.Contains(ComponentTelemetry.RedactedName, redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("key", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("prod", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("\\", redacted, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("it's \"quoted\" + more <\u00E9\u2028\u007F\n>")]
    [InlineData("back\\slash/and`tick")]
    public void WhatSystemTextJsonWrites_IsReplaced(string name)
        => Assert.Equal("{\"Name\":\"[redacted]\"}", Redact(JsonSerializer.Serialize(new { Name = name }), name));

    [Fact]
    public void ANameThatIsNotValidUtf16_DoesNotThrow()
        => Assert.Equal("no '[redacted]'", Redact("no 'bad\uD800name'", "bad\uD800name"));

    [Fact]
    public void TheResult_ShowsTheOriginalsText_AndDoesNotLeadBackToIt()
    {
        var failure = Throw(() => throw new HttpRequestException("reading db-password failed", new IOException("db-password reset")));

        var logged = _telemetry.LoggedException(failure, "db-password");

        Assert.Null(logged.InnerException);
        Assert.Empty(logged.Data);
        var text = logged.ToString();
        Assert.StartsWith("System.Net.Http.HttpRequestException: reading [redacted] failed", text);
        Assert.Contains("System.IO.IOException: [redacted] reset", text, StringComparison.Ordinal);
        Assert.Contains(nameof(TheResult_ShowsTheOriginalsText_AndDoesNotLeadBackToIt), logged.StackTrace, StringComparison.Ordinal);
        Assert.DoesNotContain("db-password", text, StringComparison.Ordinal);
        // The one thrown to the caller is as it was.
        Assert.Equal("reading db-password failed", failure.Message);
    }

    [Fact]
    public void ANameThatIsAWordInTheTypesName_LeavesTheTypeReadable()
        => Assert.StartsWith("System.InvalidOperationException: no '[redacted]'",
            _telemetry.LoggedException(new InvalidOperationException("no 'system'"), "system").ToString());

    [Fact]
    public void NotedNames_AreReplacedWhereverTheFailureIsRecorded_EvenInsideAnother()
    {
        var inner = new IOException("no 'db-password'");
        ComponentTelemetry.NoteQuotedNames(inner, "db-password", null, "");
        var wrapped = new AggregateException("more", new InvalidOperationException("because: " + inner.Message, inner));

        Assert.DoesNotContain("db-password", _telemetry.LoggedException(wrapped).ToString(), StringComparison.Ordinal);
        Assert.Equal("no 'db-password'", inner.Message);
        Assert.Empty(inner.Data);
    }

    [Fact]
    public void RecordFailure_RecordsTheOriginalType_WithoutTheName_AndNotesIt()
    {
        using var listener = new ActivityListener
        {
            ShouldListenTo = source => source.Name == _telemetry.SourceName,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllData,
        };
        ActivitySource.AddActivityListener(listener);
        using var activity = _telemetry.ActivitySource.StartActivity("test-activity");
        var failure = new IOException("no 'db-password'");

        _telemetry.RecordFailure(activity, failure, "db-password");

        Assert.Equal(ActivityStatusCode.Error, activity!.Status);
        Assert.Equal("no '[redacted]'", activity.StatusDescription);
        var tags = Assert.Single(activity.Events, e => e.Name == "exception").Tags.ToDictionary(t => t.Key, t => t.Value);
        Assert.Equal("System.IO.IOException", tags["exception.type"]);
        Assert.Equal("no '[redacted]'", tags["exception.message"]);
        Assert.Equal("System.IO.IOException: no '[redacted]'", tags["exception.stacktrace"]);
        Assert.Equal("no '[redacted]'", _telemetry.LoggedException(failure).Message);
    }

    [Fact]
    public void RecordFailure_WithoutAnActivity_StillNotesTheNames()
    {
        var failure = new IOException("no 'db-password'");

        _telemetry.RecordFailure(null, failure, "db-password");

        Assert.Equal("no '[redacted]'", _telemetry.LoggedException(failure).Message);
    }

    private static Exception Throw(Action action) => Record.Exception(action)!;
}
