using HkdfGuard.SecureFile.Test.TestHelpers;

namespace HkdfGuard.SecureFile.Test;

/// <summary>Y4 and Y5 against the real file system.</summary>
public sealed class SecureFileSystemTests : IDisposable
{
    private readonly string _folder = Directory.CreateTempSubdirectory("hkdfguard-sfs-").FullName;

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    private string PathOf(string name) => Path.Join(_folder, name);

    [Fact]
    public void MoveWithoutReplacing_GivesTheFileItsNewName_AndRemovesTheOld()
    {
        File.WriteAllText(PathOf(".tmp"), "new");

        SecureFileSystem.MoveWithoutReplacing(PathOf(".tmp"), PathOf("target"));

        Assert.Equal("new", File.ReadAllText(PathOf("target")));
        Assert.False(File.Exists(PathOf(".tmp")));
    }

    [Fact]
    public void MoveWithoutReplacing_RefusesAFileThere_AndLeavesBoth()
    {
        File.WriteAllText(PathOf(".tmp"), "new");
        File.WriteAllText(PathOf("target"), "planted");

        Assert.Throws<IOException>(() => SecureFileSystem.MoveWithoutReplacing(PathOf(".tmp"), PathOf("target")));

        Assert.Equal("planted", File.ReadAllText(PathOf("target")));
        Assert.Equal("new", File.ReadAllText(PathOf(".tmp")));
    }

    [UnixFact]
    public void MoveWithoutReplacing_RefusesADanglingLinkThere()
    {
        File.WriteAllText(PathOf(".tmp"), "new");
        File.CreateSymbolicLink(PathOf("target"), PathOf("nowhere"));

        Assert.Throws<IOException>(() => SecureFileSystem.MoveWithoutReplacing(PathOf(".tmp"), PathOf("target")));

        Assert.False(File.Exists(PathOf("nowhere")));
    }

    // Racing writers: with File.Move(overwrite: false) on Unix, a file created between its check
    // and its rename is replaced. Here exactly one of many movers to one name may win.
    [Fact]
    public void MoveWithoutReplacing_LetsExactlyOneOfManyRacersWin()
    {
        const int racers = 32;
        for (var i = 0; i < racers; i++)
            File.WriteAllText(PathOf($".tmp{i}"), $"racer {i}");

        var won = 0;
        Parallel.For(0, racers, i =>
        {
            try
            {
                SecureFileSystem.MoveWithoutReplacing(PathOf($".tmp{i}"), PathOf("target"));
                Interlocked.Increment(ref won);
            }
            catch (IOException)
            {
            }
        });

        Assert.Equal(1, won);
        Assert.Equal(racers - 1, Directory.GetFiles(_folder, ".tmp*").Length);
    }

    [UnixFact]
    public void VerifyPrivateFolder_PassesAFolderThisUserMade()
    {
        var folder = PathOf("out");
        Directory.CreateDirectory(folder, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

        SecureFileSystem.VerifyPrivateFolder(folder);
    }

    [UnixFact]
    public void VerifyPrivateFolder_RefusesAGroupWritableFolder_AndOneBelowIt()
    {
        var folder = PathOf("shared");
        Directory.CreateDirectory(folder);
        File.SetUnixFileMode(folder, (UnixFileMode)0b111_111_101); // 0775
        var below = Path.Join(folder, "out");
        Directory.CreateDirectory(below, (UnixFileMode)0b111_101_101); // 0755

        Assert.Throws<IOException>(() => SecureFileSystem.VerifyPrivateFolder(folder));
        var e = Assert.Throws<IOException>(() => SecureFileSystem.VerifyPrivateFolder(below));
        Assert.Contains("swap what is below it", e.Message, StringComparison.Ordinal);
    }

    [UnixFact]
    public void VerifyPrivateFolder_RefusesALinkToAFolder()
    {
        var folder = PathOf("out");
        Directory.CreateDirectory(folder, (UnixFileMode)0b111_101_101);
        Directory.CreateSymbolicLink(PathOf("link"), folder);

        Assert.Throws<IOException>(() => SecureFileSystem.VerifyPrivateFolder(PathOf("link")));
    }

    [UnixFact]
    public void VerifyPrivateFolder_RefusesDotDot_WhichTheSystemResolvesThroughALink()
    {
        // <folder>/link/../out is <folder>/out as text, but elsewhere/out to the system.
        foreach (var folder in new[] { "out", "elsewhere", "elsewhere/inner", "elsewhere/out" })
            Directory.CreateDirectory(PathOf(folder), UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        Directory.CreateSymbolicLink(PathOf("link"), PathOf("elsewhere/inner"));

        foreach (var folder in new[] { PathOf("link") + "/../out", PathOf("out") + "/..", "..", "../out" })
            Assert.Throws<ArgumentException>("folder", () => SecureFileSystem.VerifyPrivateFolder(folder));

        // Only a whole component counts.
        Directory.CreateDirectory(PathOf("..out"), UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        SecureFileSystem.VerifyPrivateFolder(PathOf("..out"));
    }

    [Fact]
    public void VerifyPrivateFolder_RefusesAMissingFolder()
        => Assert.Throws<DirectoryNotFoundException>(() => SecureFileSystem.VerifyPrivateFolder(PathOf("missing")));
}
