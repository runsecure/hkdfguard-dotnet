namespace HkdfGuard.SecureFile.Test;

/// <summary>Y12: the open tries again, briefly, after a Windows sharing violation, and only after one.</summary>
public sealed class TrustedFileSharingRetryTests : IDisposable
{
    private readonly string _path = Path.GetTempFileName();

    public void Dispose() => File.Delete(_path);

    private FileStream OpenFile() => new(_path, FileMode.Open, FileAccess.Read);

    private static IOException SharingViolation() => new("in use", TrustedFile.SharingViolation);

    [Fact]
    public void ASharingViolation_ThatClears_IsRiddenOut()
    {
        var failures = 2;
        var waits = new List<TimeSpan>();

        using var stream = TrustedFile.OpenRetrying(() => failures-- > 0 ? throw SharingViolation() : OpenFile(), waits.Add);

        Assert.NotNull(stream);
        Assert.Equal(TrustedFile.SharingRetryDelays.Take(2), waits);
    }

    [Fact]
    public void ASharingViolation_ThatLasts_IsThrown_AfterTheLastTry()
    {
        var attempts = 0;
        var waits = new List<TimeSpan>();

        var e = Assert.Throws<IOException>(() => TrustedFile.OpenRetrying(() => { attempts++; throw SharingViolation(); }, waits.Add));

        Assert.Equal(TrustedFile.SharingViolation, e.HResult);
        Assert.Equal(TrustedFile.SharingRetryDelays.Length + 1, attempts);
        Assert.Equal(TrustedFile.SharingRetryDelays, waits);
        Assert.True(waits.Aggregate(TimeSpan.Zero, (a, b) => a + b) < TimeSpan.FromSeconds(1));
    }

    [Fact]
    public void AnyOtherFailure_IsThrown_AtOnce()
    {
        var attempts = 0;
        var waits = new List<TimeSpan>();

        Assert.Throws<FileNotFoundException>(() => TrustedFile.OpenRetrying(() => { attempts++; throw new FileNotFoundException(); }, waits.Add));
        Assert.Throws<IOException>(() => TrustedFile.OpenRetrying(() => throw new IOException("lock", unchecked((int)0x80070021)), waits.Add));

        Assert.Equal(1, attempts);
        Assert.Empty(waits);
    }
}
