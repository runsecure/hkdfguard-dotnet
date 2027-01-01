using HkdfGuard.Internal;

namespace HkdfGuard.SecureFile.Test;

/// <summary>
/// Y5: the rules for a folder a writer puts files in, against simulated file systems so they run
/// on every platform. SecureFileSystemTests runs them against the real one.
/// </summary>
public class UnixFolderChecksTests
{
    private const uint Root = 0;
    private const uint Writer = 1001;
    private const uint Other = 1002;
    private const uint SomeGroup = 2001;

    private const UnixFileMode Mode755 = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
                                         | UnixFileMode.GroupRead | UnixFileMode.GroupExecute
                                         | UnixFileMode.OtherRead | UnixFileMode.OtherExecute;
    private const UnixFileMode Mode775 = Mode755 | UnixFileMode.GroupWrite;
    private const UnixFileMode Mode777 = Mode775 | UnixFileMode.OtherWrite;
    private const UnixFileMode Mode1777 = Mode777 | UnixFileMode.StickyBit;

    private sealed class FileSystem
    {
        public Dictionary<string, UnixFileStatus> Entries { get; } = new(StringComparer.Ordinal);
        public Dictionary<string, string> Links { get; } = new(StringComparer.Ordinal);

        public FileSystem() => Dir("/");

        public FileSystem Dir(string path, uint owner = Root, UnixFileMode mode = Mode755, AclWriteGrant[]? acl = null)
        {
            Entries[path] = new UnixFileStatus(owner, owner, mode, UnixFileType.Directory, acl);
            return this;
        }

        public FileSystem File(string path, uint owner = Writer)
        {
            Entries[path] = new UnixFileStatus(owner, owner, Mode755, UnixFileType.RegularFile);
            return this;
        }

        public FileSystem Link(string path, string target, uint owner = Root)
        {
            Entries[path] = new UnixFileStatus(owner, owner, Mode777, UnixFileType.SymbolicLink);
            Links[path] = target;
            return this;
        }

        public string Verify(string path)
            => UnixFolderChecks.VerifyPrivateFolder(path, Writer, p => Entries.TryGetValue(p, out var s) ? s : null,
                p => Links.GetValueOrDefault(p));

        public string VerifyParent(string path)
            => UnixFolderChecks.VerifyParentFolder(path, Writer, p => Entries.TryGetValue(p, out var s) ? s : null,
                p => Links.GetValueOrDefault(p));
    }

    [Fact]
    public void AFolderToCreateIn_MayBeTmpOrATrustedLink_ButNotOneOthersControl()
    {
        var files = new FileSystem().Dir("/tmp", mode: Mode1777).Dir("/srv").Dir("/srv/shared", mode: Mode777).Dir("/srv/theirs", Other)
            .Link("/srv/root-link", "/tmp").Link("/srv/their-link", "/tmp", Other);

        Assert.Equal("/tmp", files.VerifyParent("/tmp"));
        Assert.Equal("/tmp", files.VerifyParent("/srv/root-link"));
        foreach (var refused in new[] { "/srv/shared", "/srv/theirs", "/srv/their-link" })
            Assert.Throws<IOException>(() => files.VerifyParent(refused));
        Assert.Throws<IOException>(() => files.Verify("/tmp"));
    }

    // /srv (root 755) / out (writer 755): the usual case.
    private static FileSystem Usual() => new FileSystem().Dir("/srv").Dir("/srv/out", Writer);

    [Fact]
    public void AFolderOnlyTheWriterAndRootCanChange_Passes()
        => Assert.Equal("/srv/out", Usual().Verify("/srv/out"));

    [Fact]
    public void AFolderRootOwns_Passes()
        => Assert.Equal("/srv", Usual().Verify("/srv"));

    [Fact]
    public void AFolderUnderTmp_Passes_SinceTheStickyBitKeepsOthersOut()
        => Assert.Equal("/tmp/out", new FileSystem().Dir("/tmp", Root, Mode1777).Dir("/tmp/out", Writer).Verify("/tmp/out"));

    [Theory]
    [InlineData(Other, Mode755, "owned by uid 1002")]
    [InlineData(Writer, Mode775, "group or others")]
    [InlineData(Writer, Mode777, "group or others")]
    [InlineData(Root, Mode1777, "group or others")] // the folder itself gets no sticky allowance
    public void TheFolderItself_MustBeTheWritersOrRoots_AndWritableByNoOneElse(uint owner, UnixFileMode mode, string reason)
    {
        var e = Assert.Throws<IOException>(() => new FileSystem().Dir("/srv").Dir("/srv/out", owner, mode).Verify("/srv/out"));
        Assert.Contains(reason, e.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(Other, Mode755)]          // its owner could rename out away and put another in its place
    [InlineData(Root, Mode775)]           // so could its group
    [InlineData(Writer, Mode777)]
    [InlineData(Other, Mode1777)]         // sticky, but its owner isn't root: it can still swap entries
    public void AFolderAbove_AnyoneElseCouldChange_IsRefused(uint owner, UnixFileMode mode)
        => Assert.Throws<IOException>(() => new FileSystem().Dir("/srv", owner, mode).Dir("/srv/out", Writer).Verify("/srv/out"));

    [Fact]
    public void AFolderAbove_TheWriterOwns_Passes()
        => Assert.Equal("/home/w/out", new FileSystem().Dir("/home").Dir("/home/w", Writer).Dir("/home/w/out", Writer).Verify("/home/w/out"));

    [Fact]
    public void AnAclEntryLettingSomeoneElseWrite_IsRefused_OnTheFolderOrAbove()
    {
        Assert.Throws<IOException>(() => Usual().Dir("/srv/out", Writer, Mode755, [new AclWriteGrant(false, Other)]).Verify("/srv/out"));
        Assert.Throws<IOException>(() => Usual().Dir("/srv", Root, Mode755, [new AclWriteGrant(true, SomeGroup)]).Verify("/srv/out"));
        Assert.Throws<IOException>(() => Usual().Dir("/srv/out", Writer, Mode755, [AclWriteGrant.Unknown]).Verify("/srv/out"));
    }

    [Fact]
    public void AnAclEntryForTheWriterOrRoot_Passes()
        => Assert.Equal("/srv/out", Usual().Dir("/srv/out", Writer, Mode755, [new AclWriteGrant(false, Writer), new AclWriteGrant(false, Root)]).Verify("/srv/out"));

    [Fact]
    public void ALinkAbove_OwnedByRoot_IsFollowed_AndItsTargetChecked()
    {
        var fs = new FileSystem().Link("/var", "private/var").Dir("/private").Dir("/private/var").Dir("/private/var/out", Writer);
        Assert.Equal("/private/var/out", fs.Verify("/var/out"));

        fs.Dir("/private/var", Other);
        Assert.Throws<IOException>(() => fs.Verify("/var/out"));
    }

    [Fact]
    public void ALinkAbove_OwnedBySomeoneElse_IsRefused()
        => Assert.Throws<IOException>(() => new FileSystem().Dir("/srv").Link("/srv/data", "/srv/real", Other).Dir("/srv/real").Dir("/srv/real/out", Writer)
            .Verify("/srv/data/out"));

    [Fact]
    public void TheFolderItself_BeingALink_IsRefused_EvenTheWriters()
    {
        var e = Assert.Throws<IOException>(() => Usual().Link("/srv/link", "/srv/out", Writer).Verify("/srv/link"));
        Assert.Contains("symbolic link", e.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void AFile_OrSomethingMissing_IsRefused()
    {
        Assert.Throws<IOException>(() => Usual().File("/srv/out/file").Verify("/srv/out/file"));
        Assert.Throws<DirectoryNotFoundException>(() => Usual().Verify("/srv/missing/out"));
    }

    [Fact]
    public void DotDot_GoesUpThroughWhatWasChecked()
        => Assert.Equal("/srv/out", Usual().Dir("/srv/other", Writer).Verify("/srv/other/../out"));

    [Fact]
    public void ALinkLoop_IsRefused()
        => Assert.Throws<IOException>(() => new FileSystem().Link("/a", "/b").Link("/b", "/a").Verify("/a/out"));
}
