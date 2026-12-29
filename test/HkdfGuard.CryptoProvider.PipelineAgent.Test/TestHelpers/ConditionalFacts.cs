namespace HkdfGuard.CryptoProvider.PipelineAgent.Test.TestHelpers;

/// <summary>A test of the fake tool, which is a shell script: hkdfguard-pipeline runs on Linux only.</summary>
public sealed class LinuxFactAttribute : FactAttribute
{
    public LinuxFactAttribute()
    {
        if (!OperatingSystem.IsLinux())
            Skip = "hkdfguard-pipeline runs on Linux only.";
    }
}

/// <summary>A test with several cases, as <see cref="LinuxFactAttribute"/>.</summary>
public sealed class LinuxTheoryAttribute : TheoryAttribute
{
    public LinuxTheoryAttribute()
    {
        if (!OperatingSystem.IsLinux())
            Skip = "hkdfguard-pipeline runs on Linux only.";
    }
}

/// <summary>A test for every platform but Linux.</summary>
public sealed class NotLinuxFactAttribute : FactAttribute
{
    public NotLinuxFactAttribute()
    {
        if (OperatingSystem.IsLinux())
            Skip = "For every platform but Linux.";
    }
}

/// <summary>Tests of the real tools: scripts/check-pipeline-agent.sh builds them and runs these.</summary>
public sealed class RealToolTheoryAttribute : TheoryAttribute
{
    public RealToolTheoryAttribute() => Skip = RealTools.SkipReason;
}

/// <inheritdoc cref="RealToolTheoryAttribute"/>
public sealed class RealToolFactAttribute : FactAttribute
{
    public RealToolFactAttribute() => Skip = RealTools.SkipReason;
}

internal static class RealTools
{
    /// <summary>hkdfguard-pipeline.</summary>
    public static readonly string? Pipeline = Variable("HKDFGUARD_TEST_PIPELINE_TOOL");

    /// <summary>hkdfguard, built with --cfg hkdfguard_test_paths.</summary>
    public static readonly string? Host = Variable("HKDFGUARD_TEST_PIPELINE_HOST_TOOL");

    public static readonly string? SkipReason = OperatingSystem.IsLinux() && Pipeline is not null && Host is not null
        ? null
        : "On Linux, run scripts/check-pipeline-agent.sh, or set HKDFGUARD_TEST_PIPELINE_TOOL and HKDFGUARD_TEST_PIPELINE_HOST_TOOL to hkdfguard-pipeline and a test build of hkdfguard.";

    private static string? Variable(string name) => Environment.GetEnvironmentVariable(name) is { Length: > 0 } value ? value : null;
}
