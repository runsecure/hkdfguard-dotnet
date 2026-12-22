namespace HkdfGuard.SecureFile.Test.TestHelpers;

/// <summary>
/// A test that needs the files it writes to be untrusted by default: reported as skipped when the
/// process runs as root, whose files are root's and so always trusted.
/// </summary>
public sealed class NotRootFactAttribute : FactAttribute
{
    public override string? Skip
    {
        get => base.Skip ?? (TrustedTempDirectory.RunningAsRoot ? "Running as root: files it writes are root's, which every trust check accepts." : null);
        set => base.Skip = value;
    }
}
