using System.Runtime.InteropServices;
using System.Security;
using System.Text;
using HkdfGuard.Native.Interop.Internal;
using HkdfGuard.Native.Interop.Test.TestHelpers;

namespace HkdfGuard.Native.Interop.Test;

/// <summary>
/// The Linux loader's decisions - where the library is, whether every path to it and to its
/// dependencies can be trusted, and whether the dynamic linker's
/// environment could substitute anything - checked against simulated filesystems, so they run on
/// every platform. LinuxNativeLibraryLoaderSystemTests runs the same checks against the real
/// filesystem and the installed package.
/// </summary>
public class LinuxNativeLibraryLoaderTests
{
    private const uint Root = 0;
    private const uint User = 1000;

    private const UnixFileMode Mode755 = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
                                         | UnixFileMode.GroupRead | UnixFileMode.GroupExecute
                                         | UnixFileMode.OtherRead | UnixFileMode.OtherExecute;
    private const UnixFileMode Mode775 = Mode755 | UnixFileMode.GroupWrite;
    private const UnixFileMode Mode1777 = Mode755 | UnixFileMode.GroupWrite | UnixFileMode.OtherWrite | UnixFileMode.StickyBit;
    private const UnixFileMode Mode644 = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead;
    private const UnixFileMode Mode664 = Mode644 | UnixFileMode.GroupWrite;
    private const UnixFileMode Mode777 = Mode755 | UnixFileMode.GroupWrite | UnixFileMode.OtherWrite;

    private const string LibDir = "/usr/lib/x86_64-linux-gnu";
    private const string Library = $"{LibDir}/libhkdfguard.so.1";
    private const string Esys = $"{LibDir}/libtss2-esys.so.0.0.1";

    /// <summary>A simulated filesystem: what lstat sees, and what each symbolic link holds.</summary>
    private sealed class FileSystem
    {
        public Dictionary<string, UnixFileStatus> Entries { get; } = new(StringComparer.Ordinal);
        public Dictionary<string, string> Links { get; } = new(StringComparer.Ordinal);

        public FileSystem Dir(string path, uint owner = Root, UnixFileMode mode = Mode755)
        {
            Entries[path] = new UnixFileStatus(owner, owner, mode, UnixFileType.Directory);
            return this;
        }

        public FileSystem File(string path, uint owner = Root, UnixFileMode mode = Mode644)
        {
            Entries[path] = new UnixFileStatus(owner, owner, mode, UnixFileType.RegularFile);
            return this;
        }

        public FileSystem Link(string path, string target, uint owner = Root)
        {
            Entries[path] = new UnixFileStatus(owner, owner, Mode777, UnixFileType.SymbolicLink);
            Links[path] = target;
            return this;
        }

        public UnixFileStatus? Status(string path) => Entries.TryGetValue(path, out var status) ? status : null;

        public string? ReadLink(string path) => Links.GetValueOrDefault(path);

        public string? Resolve(string path, UnixFileType type = UnixFileType.RegularFile, bool allowMissing = false)
            => LinuxNativeLibraryLoader.ResolveTrusted(path, type, Status, ReadLink, allowMissing);
    }

    // A standard Debian/Ubuntu host with merged /usr: /lib is a root-owned link to usr/lib.
    private static FileSystem StandardHost() => new FileSystem()
        .Dir("/").Dir("/usr").Dir("/usr/lib").Dir(LibDir).Dir("/usr/lib64").Dir("/opt")
        .Link("/lib", "usr/lib")
        .Link("/lib64", "usr/lib64")
        .File(Library)
        .Link($"{LibDir}/HkdfGuard.Kms.Linux.v1.so", "libhkdfguard.so.1")
        .Link($"{LibDir}/libtss2-esys.so.0", "libtss2-esys.so.0.0.1")
        .File(Esys)
        .File($"{LibDir}/libc.so.6")
        .Dir("/home").Dir("/home/dev", User).Dir("/home/dev/lib", User).File("/home/dev/lib/libtss2-esys.so.0", User)
        .Dir("/tmp", Root, Mode1777);

    // --- Platform and location ------------------------------------------------------------------

    [Fact]
    public void CandidatePaths_AreThePackagesInstallLocations_ForEachArchitecture()
    {
        Assert.Equal(["/usr/lib/x86_64-linux-gnu/libhkdfguard.so.1", "/usr/lib64/libhkdfguard.so.1"], LinuxNativeLibraryLoader.CandidatePaths(Architecture.X64));
        Assert.Equal(["/usr/lib/aarch64-linux-gnu/libhkdfguard.so.1", "/usr/lib64/libhkdfguard.so.1"], LinuxNativeLibraryLoader.CandidatePaths(Architecture.Arm64));
    }

    [Theory]
    [InlineData(Architecture.X86)]
    [InlineData(Architecture.Arm)]
    [InlineData(Architecture.RiscV64)]
    public void CandidatePaths_RefuseEveryOtherArchitecture(Architecture architecture)
    {
        var ex = Assert.Throws<PlatformNotSupportedException>(() => LinuxNativeLibraryLoader.CandidatePaths(architecture));

        Assert.Contains(architecture.ToString(), ex.Message);
    }

    private const int Present = 0;
    private const int ENOENT = 2;
    private const int EACCES = 13;
    private const int ENOTDIR = 20;

    private static readonly string[] Candidates = LinuxNativeLibraryLoader.CandidatePaths(Architecture.X64);

    [Fact]
    public void ChoosePath_PrefersTheMultiarchDirectory()
        => Assert.Equal(Candidates[0], LinuxNativeLibraryLoader.ChoosePath(Candidates, _ => Present));

    [Theory]
    [InlineData(ENOENT)]
    [InlineData(ENOTDIR)]
    public void ChoosePath_UsesLib64_OnlyWhenThereIsNothingInTheMultiarchDirectory(int errno)
        => Assert.Equal(Candidates[1], LinuxNativeLibraryLoader.ChoosePath(Candidates, p => p == Candidates[0] ? errno : Present));

    [Fact]
    public void ChoosePath_WhenALocationCannotBeExamined_RefusesInsteadOfFallingBack()
    {
        var asked = new List<string>();
        var ex = Assert.Throws<SecurityException>(() => LinuxNativeLibraryLoader.ChoosePath(Candidates, p =>
        {
            asked.Add(p);
            return EACCES;
        }));

        Assert.Equal([Candidates[0]], asked);
        Assert.Contains("errno 13", ex.Message);
    }

    [Fact]
    public void ChoosePath_WithNothingInstalled_ThrowsNamingThePackageAndEveryLocation()
    {
        var ex = Assert.Throws<DllNotFoundException>(() => LinuxNativeLibraryLoader.ChoosePath(Candidates, _ => ENOENT));

        Assert.Contains("libhkdfguard1", ex.Message);
        Assert.Contains(Candidates[0], ex.Message);
        Assert.Contains(Candidates[1], ex.Message);
    }

    // --- Path integrity -------------------------------------------------------------------------

    [Fact]
    public void AStandardInstall_ResolvesToItself()
        => Assert.Equal(Library, StandardHost().Resolve(Library));

    [Fact]
    public void ARootOwnedLink_IsFollowed_AndItsTargetChecked()
    {
        var fs = StandardHost();

        Assert.Equal(Esys, fs.Resolve("/lib/x86_64-linux-gnu/libtss2-esys.so.0"));
        Assert.Equal(Library, fs.Resolve($"{LibDir}/HkdfGuard.Kms.Linux.v1.so"));
        Assert.Equal(LibDir, fs.Resolve("/lib/x86_64-linux-gnu/", UnixFileType.Directory));
    }

    [Fact]
    public void DotDot_IsResolvedAgainstTheRealDirectory_NotTheLinkThatLedThere()
    {
        // /opt/app -> ../usr/lib: "/opt/app/.." is /usr, not /opt.
        var fs = StandardHost().Link("/opt/app", "../usr/lib");

        Assert.Equal(Library, fs.Resolve("/opt/app/x86_64-linux-gnu/libhkdfguard.so.1"));
        Assert.Equal("/usr", fs.Resolve("/opt/app/..", UnixFileType.Directory));
        Assert.Equal("/", fs.Resolve("/..", UnixFileType.Directory));
        Assert.Equal(Library, fs.Resolve("/usr/./lib/x86_64-linux-gnu//libhkdfguard.so.1"));
    }

    [Theory]
    [InlineData("usr/lib/x86_64-linux-gnu/libhkdfguard.so.1")]
    [InlineData("./libhkdfguard.so.1")]
    [InlineData("")]
    public void ARelativePath_IsRefused(string path)
    {
        var ex = Assert.Throws<SecurityException>(() => StandardHost().Resolve(path));

        Assert.Contains("not an absolute path", ex.Message);
    }

    [Fact]
    public void AFileOwnedByAUser_IsRefused()
    {
        var fs = StandardHost().File(Library, User);

        var ex = Assert.Throws<SecurityException>(() => fs.Resolve(Library));
        Assert.Contains("uid 1000", ex.Message);
    }

    [Fact]
    public void ADirectoryOwnedByAUser_IsRefused_WhereverItIsOnThePath()
    {
        var fs = StandardHost().Dir("/usr/lib", User);

        var ex = Assert.Throws<SecurityException>(() => fs.Resolve(Library));
        Assert.Contains("'/usr/lib'", ex.Message);
    }

    [Theory]
    [InlineData("/", Mode775)]
    [InlineData("/usr", Mode775)]
    [InlineData(LibDir, Mode775)]
    [InlineData(LibDir, Mode777)]
    [InlineData(Library, Mode664)]
    public void AnythingWritableByGroupOrOthers_IsRefused_EvenWhenRootOwned(string path, UnixFileMode mode)
    {
        var fs = StandardHost();
        fs.Entries[path] = fs.Entries[path] with { Permissions = mode };

        var ex = Assert.Throws<SecurityException>(() => fs.Resolve(Library));
        Assert.Contains($"'{path}' is writable", ex.Message);
    }

    [Fact]
    public void AStickyWorldWritableDirectory_IsRefused()
    {
        var fs = StandardHost().File("/tmp/libtss2-esys.so.0");

        Assert.Throws<SecurityException>(() => fs.Resolve("/tmp/libtss2-esys.so.0"));
    }

    [Fact]
    public void ALinkOwnedByAUser_IsRefused_EvenWhenItPointsSomewhereTrusted()
    {
        var fs = StandardHost().Link("/opt/lib", "/usr/lib", User);

        var ex = Assert.Throws<SecurityException>(() => fs.Resolve("/opt/lib/x86_64-linux-gnu/libhkdfguard.so.1"));
        Assert.Contains("symbolic link owned by uid 1000", ex.Message);
    }

    [Fact]
    public void ARootOwnedLink_IntoAUsersDirectory_IsRefused()
    {
        var fs = StandardHost().Link("/opt/lib", "/home/dev/lib");

        var ex = Assert.Throws<SecurityException>(() => fs.Resolve("/opt/lib/libtss2-esys.so.0"));
        Assert.Contains("'/home/dev'", ex.Message);
    }

    [Fact]
    public void ALinkLoop_IsRefused()
    {
        var fs = StandardHost().Link("/opt/a", "/opt/b").Link("/opt/b", "/opt/a");

        var ex = Assert.Throws<SecurityException>(() => fs.Resolve("/opt/a/x"));
        Assert.Contains($"{LinuxNativeLibraryLoader.MaxSymbolicLinks} symbolic links", ex.Message);
    }

    [Fact]
    public void ALinkThatCannotBeRead_IsRefused()
    {
        var fs = StandardHost();
        fs.Entries["/opt/broken"] = new UnixFileStatus(Root, Root, Mode777, UnixFileType.SymbolicLink);

        var ex = Assert.Throws<SecurityException>(() => fs.Resolve("/opt/broken/x"));
        Assert.Contains("could not be read", ex.Message);
    }

    [Fact]
    public void AMissingPath_IsRefused_UnlessMissingIsAllowed()
    {
        var fs = StandardHost();

        var ex = Assert.Throws<SecurityException>(() => fs.Resolve($"{LibDir}/nothing.so"));
        Assert.Contains("does not exist", ex.Message);
        Assert.Null(fs.Resolve($"{LibDir}/nothing.so", allowMissing: true));
        Assert.Null(fs.Resolve("/opt/not/yet/created", UnixFileType.Directory, allowMissing: true));
    }

    [Fact]
    public void AMissingPath_UnderAnUntrustedDirectory_IsStillRefused()
    {
        // Something missing is only harmless if nobody but root could create it.
        var fs = StandardHost();

        Assert.Throws<SecurityException>(() => fs.Resolve("/home/dev/lib/nothing.so", allowMissing: true));
    }

    [Fact]
    public void TheWrongKindOfObject_IsRefused()
    {
        var fs = StandardHost();
        fs.Entries["/opt/fifo"] = new UnixFileStatus(Root, Root, Mode644, UnixFileType.Other);

        Assert.Contains("is a directory, not a regular file", Assert.Throws<SecurityException>(() => fs.Resolve(LibDir)).Message);
        Assert.Contains("is a regular file, not a directory", Assert.Throws<SecurityException>(() => fs.Resolve(Library, UnixFileType.Directory)).Message);
        Assert.Contains("is a special file", Assert.Throws<SecurityException>(() => fs.Resolve("/opt/fifo")).Message);
    }

    [Fact]
    public void APathThroughAFile_IsRefused()
    {
        var ex = Assert.Throws<SecurityException>(() => StandardHost().Resolve($"{Library}/x"));

        Assert.Contains("not a directory", ex.Message);
    }

    [Fact]
    public void AnUnexaminableRoot_IsRefused()
    {
        var ex = Assert.Throws<SecurityException>(() => LinuxNativeLibraryLoader.ResolveTrusted(Library, UnixFileType.RegularFile, _ => null, _ => null));

        Assert.Contains("'/'", ex.Message);
    }

    [Theory]
    [InlineData("/", "/")]
    [InlineData("/usr", "/")]
    [InlineData("/usr/lib", "/usr")]
    public void ParentOf_WalksUpToRoot(string path, string parent)
        => Assert.Equal(parent, LinuxNativeLibraryLoader.ParentOf(path));

    // --- Environment ----------------------------------------------------------------------------

    private static byte[] EnvironBlock(params string[] entries) => Encoding.UTF8.GetBytes(string.Join('\0', entries) + '\0');

    [Fact]
    public void ReadEnvironment_CollectsTheInitialAndCurrentValues_OfTheLinkersVariablesOnly()
    {
        var current = new Dictionary<string, string> { ["LD_LIBRARY_PATH"] = "/now", ["LD_PRELOAD"] = "/same.so" };
        var values = LinuxNativeLibraryLoader.ReadEnvironment(
            current.GetValueOrDefault,
            EnvironBlock("PATH=/usr/bin", "LD_LIBRARY_PATH=/at/exec", "LD_PRELOAD=/same.so", "LD_AUDIT=/a.so=b", "=junk", "NOEQUALS"));

        Assert.Equal(["/at/exec", "/now"], values["LD_LIBRARY_PATH"]);
        Assert.Equal(["/same.so"], values["LD_PRELOAD"]);
        Assert.Equal(["/a.so=b"], values["LD_AUDIT"]);
        Assert.Equal(3, values.Count);
    }

    [Fact]
    public void ReadEnvironment_WithoutProcEnviron_UsesTheCurrentEnvironment()
    {
        var values = LinuxNativeLibraryLoader.ReadEnvironment(n => n == "LD_PRELOAD" ? "x.so" : null, null);

        Assert.Equal(["x.so"], values["LD_PRELOAD"]);
        Assert.Empty(values["LD_LIBRARY_PATH"]);
    }

    [Theory]
    [InlineData("LD_AUDIT")]
    [InlineData("LD_PRELOAD")]
    [InlineData("LD_LIBRARY_PATH")]
    public void ReadEnvironment_RefusesALinkerVariableThatIsNotUtf8_RatherThanCheckingAnotherPath(string variable)
    {
        // "/opt/\xFFaudit.so": decoded lossily this was "/opt/\uFFFDaudit.so", a path that doesn't
        // exist and so passed, while the linker had loaded the real one.
        var block = Encoding.ASCII.GetBytes($"PATH=/usr/bin\0{variable}=/opt/").Concat(new byte[] { 0xFF }).Concat(Encoding.ASCII.GetBytes("audit.so\0")).ToArray();

        var e = Assert.Throws<SecurityException>(() => LinuxNativeLibraryLoader.ReadEnvironment(_ => null, block));
        Assert.Contains(variable, e.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void ReadEnvironment_IgnoresOtherVariablesThatAreNotUtf8()
    {
        var block = Encoding.ASCII.GetBytes("LANG=").Concat(new byte[] { 0xFF, 0 }).Concat(new byte[] { 0xFE, (byte)'=', (byte)'x', 0 })
            .Concat(EnvironBlock("LD_PRELOAD=/ok.so")).ToArray();

        var values = LinuxNativeLibraryLoader.ReadEnvironment(_ => null, block);

        Assert.Equal(["/ok.so"], values["LD_PRELOAD"]);
    }

    private static void VerifyEnvironment(FileSystem fs, string variable, params string[] values)
        => LinuxNativeLibraryLoader.VerifyEnvironment(
            new Dictionary<string, IReadOnlyList<string>> { [variable] = values },
            (p, type) => fs.Resolve(p, type, allowMissing: true));

    [Fact]
    public void AnUnsetEnvironment_Passes()
        => LinuxNativeLibraryLoader.VerifyEnvironment(new Dictionary<string, IReadOnlyList<string>>(), (_, _) => throw new InvalidOperationException("nothing to resolve"));

    [Theory]
    [InlineData("")]                                          // ignored by the dynamic linker
    [InlineData("/usr/lib/x86_64-linux-gnu")]
    [InlineData("/lib/x86_64-linux-gnu:/usr/lib64")]          // through root-owned links
    [InlineData("/usr/lib;/usr/lib64")]                        // ';' separates too
    [InlineData("/opt/not/installed/yet")]                     // missing, but only root could create it
    public void ALibraryPathOfRootControlledDirectories_Passes(string value)
        => VerifyEnvironment(StandardHost(), "LD_LIBRARY_PATH", value);

    [Theory]
    [InlineData("/home/dev/lib")]
    [InlineData("/usr/lib:/home/dev/lib")]
    [InlineData("/tmp")]
    [InlineData("/home/dev/lib/not-yet")]
    public void ALibraryPathWithADirectoryOthersCanWrite_IsRefused(string value)
    {
        var ex = Assert.Throws<SecurityException>(() => VerifyEnvironment(StandardHost(), "LD_LIBRARY_PATH", value));

        Assert.Contains("LD_LIBRARY_PATH", ex.Message);
        Assert.Contains("Remove it", ex.Message);
    }

    [Theory]
    [InlineData(":/usr/lib")]
    [InlineData("/usr/lib:")]
    [InlineData("/usr/lib::/usr/lib64")]
    public void ALibraryPathWithAnEmptyEntry_IsRefused_AsTheWorkingDirectory(string value)
    {
        var ex = Assert.Throws<SecurityException>(() => VerifyEnvironment(StandardHost(), "LD_LIBRARY_PATH", value));

        Assert.Contains("working directory", ex.Message);
    }

    [Theory]
    [InlineData("lib", "relative")]
    [InlineData("./lib", "relative")]
    [InlineData("$ORIGIN/lib", "dynamic string token")]
    [InlineData("/usr/${LIB}", "dynamic string token")]
    public void ALibraryPathThatCantBeCheckedInAdvance_IsRefused(string value, string reason)
    {
        var ex = Assert.Throws<SecurityException>(() => VerifyEnvironment(StandardHost(), "LD_LIBRARY_PATH", value));

        Assert.Contains(reason, ex.Message);
    }

    // --- The executable's DT_RPATH ----------------------------------------------------------------

    private static void VerifyExecutable(string executable, string? rpath, string? runpath = null)
        => LinuxNativeLibraryLoader.VerifyExecutableSearchPath(executable, (rpath, runpath),
            (p, type) => StandardHost().Resolve(p, type, allowMissing: true));

    [Theory]
    [InlineData(null, null)]
    [InlineData("", null)]
    [InlineData("/usr/lib:/opt/missing", null)]                 // missing, but only root could create it
    [InlineData("$ORIGIN/netcoredeps", null)]                   // the dotnet host's, beside it in /usr/lib
    [InlineData("${ORIGIN}/../lib64", null)]
    [InlineData("/home/dev/lib", "/usr/lib")]                    // a DT_RUNPATH makes the linker ignore it
    public void AnExecutableSearchPathOfRootControlledFolders_Passes(string? rpath, string? runpath)
        => VerifyExecutable("/usr/lib/dotnet", rpath, runpath);

    [Theory]
    [InlineData("/usr/lib/dotnet", "/home/dev/lib", "/home/dev/lib")]
    [InlineData("/usr/lib/dotnet", "/usr/lib:/tmp", "/tmp")]
    [InlineData("/home/dev/app", "$ORIGIN", "/home/dev")]         // an app built with its own folder on it
    [InlineData("/home/dev/app", "$ORIGIN/lib", "/home/dev/lib")]
    public void AnExecutableSearchPathWithAFolderOthersCanWrite_IsRefused(string executable, string rpath, string named)
    {
        var ex = Assert.Throws<SecurityException>(() => VerifyExecutable(executable, rpath));

        Assert.Contains("DT_RPATH", ex.Message);
        Assert.Contains($"'{named}'", ex.Message);
    }

    [Theory]
    [InlineData(":/usr/lib", "working directory")]
    [InlineData("/usr/lib::/usr/lib64", "working directory")]
    [InlineData("lib", "relative")]
    [InlineData("/usr/$LIB", "dynamic string token")]
    [InlineData("/usr/${PLATFORM}/lib", "dynamic string token")]
    public void AnExecutableSearchPathThatCantBeCheckedInAdvance_IsRefused(string rpath, string reason)
    {
        var ex = Assert.Throws<SecurityException>(() => VerifyExecutable("/usr/lib/dotnet", rpath));

        Assert.Contains(reason, ex.Message);
    }

    [Fact]
    public void EveryValueTheVariableHasHad_IsChecked()
    {
        // A clean current value must not hide what the process started with.
        Assert.Throws<SecurityException>(() => VerifyEnvironment(StandardHost(), "LD_LIBRARY_PATH", "/usr/lib", "/home/dev/lib"));
    }

    [Theory]
    [InlineData("LD_PRELOAD", "libjemalloc.so.2")]                        // a bare name: found by the checked search
    [InlineData("LD_PRELOAD", "/usr/lib/x86_64-linux-gnu/libc.so.6")]
    [InlineData("LD_PRELOAD", "libjemalloc.so.2 /lib/x86_64-linux-gnu/libc.so.6")]
    [InlineData("LD_PRELOAD", "   ")]
    [InlineData("LD_AUDIT", "/usr/lib/x86_64-linux-gnu/libc.so.6:libaudit.so")]
    public void PreloadingOrAuditingFromRootControlledLocations_Passes(string variable, string value)
        => VerifyEnvironment(StandardHost(), variable, value);

    [Theory]
    [InlineData("LD_PRELOAD", "/home/dev/lib/libtss2-esys.so.0")]
    [InlineData("LD_PRELOAD", "libjemalloc.so.2 /home/dev/lib/libtss2-esys.so.0")]
    [InlineData("LD_PRELOAD", "libjemalloc.so.2:/home/dev/lib/libtss2-esys.so.0")]
    [InlineData("LD_PRELOAD", "./evil.so")]
    [InlineData("LD_PRELOAD", "$LIB/evil.so")]
    [InlineData("LD_AUDIT", "/home/dev/lib/libtss2-esys.so.0")]
    [InlineData("LD_AUDIT", "lib/evil.so")]
    public void PreloadingOrAuditingFromAnywhereElse_IsRefused(string variable, string value)
    {
        var ex = Assert.Throws<SecurityException>(() => VerifyEnvironment(StandardHost(), variable, value));

        Assert.Contains(variable, ex.Message);
    }

    [Fact]
    public void ALocationThatCannotBeExamined_IsRefused()
    {
        var ex = Assert.Throws<SecurityException>(() => LinuxNativeLibraryLoader.VerifyEnvironment(
            new Dictionary<string, IReadOnlyList<string>> { ["LD_LIBRARY_PATH"] = ["/srv/lib"] },
            (_, _) => throw new IOException("statx('/srv') failed with errno 13.")));

        Assert.Contains("errno 13", ex.Message);
        Assert.IsType<IOException>(ex.InnerException);
    }

    // --- What was loaded ------------------------------------------------------------------------

    [Fact]
    public void VerifyLoadedImage_Accepts_TheVerifiedPath()
        => LinuxNativeLibraryLoader.VerifyLoadedImage(Library, Library);

    [Fact]
    public void VerifyLoadedImage_Refuses_AnotherFile()
    {
        var ex = Assert.Throws<SecurityException>(() => LinuxNativeLibraryLoader.VerifyLoadedImage(Library, "/usr/lib64/libhkdfguard.so.1"));

        Assert.Contains("/usr/lib64/libhkdfguard.so.1", ex.Message);
    }

    [Fact]
    public void VerifyLoadedImage_Refuses_WhenTheLoadedFileHasNoProbeExport()
    {
        var ex = Assert.Throws<SecurityException>(() => LinuxNativeLibraryLoader.VerifyLoadedImage(Library, null));

        Assert.Contains(LinuxNativeLibraryLoader.ProbeExport, ex.Message);
    }

    [Fact]
    public void TheProbeExport_IsOneTheBindingCalls()
        => Assert.Equal("hkdfguard_wrap_dek", LinuxNativeLibraryLoader.ProbeExport);

    // The installed library's closure, as ldd reports it on Ubuntu 24.04.
    private static readonly Dictionary<string, string[]> Needed = new()
    {
        [Library] = ["libtss2-esys.so.0", "libgcc_s.so.1", "libc.so.6"],
        [Esys] = ["libtss2-mu.so.0", "libcrypto.so.3", "libc.so.6"],
        [$"{LibDir}/libtss2-mu.so.0.0.1"] = ["libc.so.6"],
        [$"{LibDir}/libcrypto.so.3"] = ["libc.so.6"],
        [$"{LibDir}/libgcc_s.so.1"] = ["libc.so.6"],
        [$"{LibDir}/libc.so.6"] = ["ld-linux-x86-64.so.2"],
        [$"{LibDir}/ld-linux-x86-64.so.2"] = [],
    };

    private static readonly Dictionary<string, string> Loaded = new()
    {
        ["libtss2-esys.so.0"] = "/lib/x86_64-linux-gnu/libtss2-esys.so.0",
        ["libtss2-mu.so.0"] = "/lib/x86_64-linux-gnu/libtss2-mu.so.0",
        ["libcrypto.so.3"] = "/lib/x86_64-linux-gnu/libcrypto.so.3",
        ["libgcc_s.so.1"] = "/lib/x86_64-linux-gnu/libgcc_s.so.1",
        ["libc.so.6"] = "/lib/x86_64-linux-gnu/libc.so.6",
        ["ld-linux-x86-64.so.2"] = "/lib64/ld-linux-x86-64.so.2",
    };

    private static FileSystem HostWithClosure() => StandardHost()
        .Link($"{LibDir}/libtss2-mu.so.0", "libtss2-mu.so.0.0.1").File($"{LibDir}/libtss2-mu.so.0.0.1")
        .File($"{LibDir}/libcrypto.so.3").File($"{LibDir}/libgcc_s.so.1")
        .Link("/usr/lib64/ld-linux-x86-64.so.2", "../lib/x86_64-linux-gnu/ld-linux-x86-64.so.2").File($"{LibDir}/ld-linux-x86-64.so.2");

    private static void VerifyDependencies(FileSystem fs, Dictionary<string, string> loaded, List<string>? read = null)
        => LinuxNativeLibraryLoader.VerifyDependencies(
            Library,
            file =>
            {
                read?.Add(file);
                return Needed[file];
            },
            loaded.GetValueOrDefault,
            p => fs.Resolve(p)!);

    [Fact]
    public void ATrustedDependencyClosure_Passes_AndEveryFileInItIsRead_Once()
    {
        var read = new List<string>();
        VerifyDependencies(HostWithClosure(), Loaded, read);

        Assert.Equal(Needed.Keys.Order(), read.Order());
    }

    [Fact]
    public void ADirectDependency_LoadedFromAUsersDirectory_IsRefused()
    {
        var loaded = new Dictionary<string, string>(Loaded) { ["libtss2-esys.so.0"] = "/home/dev/lib/libtss2-esys.so.0" };

        var ex = Assert.Throws<SecurityException>(() => VerifyDependencies(HostWithClosure(), loaded));
        Assert.Contains("'libtss2-esys.so.0'", ex.Message);
        Assert.Contains(Library, ex.Message);
    }

    [Fact]
    public void ATransitiveDependency_LoadedFromAnUntrustedDirectory_IsRefused()
    {
        var fs = HostWithClosure().File("/tmp/libcrypto.so.3");
        var loaded = new Dictionary<string, string>(Loaded) { ["libcrypto.so.3"] = "/tmp/libcrypto.so.3" };

        var ex = Assert.Throws<SecurityException>(() => VerifyDependencies(fs, loaded));
        Assert.Contains("'libcrypto.so.3' (needed by '" + Esys + "')", ex.Message);
    }

    [Fact]
    public void ADependencyNothingAnswersTo_IsRefused()
    {
        var loaded = new Dictionary<string, string>(Loaded);
        loaded.Remove("libgcc_s.so.1");

        var ex = Assert.Throws<SecurityException>(() => VerifyDependencies(HostWithClosure(), loaded));
        Assert.Contains("libgcc_s.so.1", ex.Message);
    }

    [Fact]
    public void ADependencyThatCannotBeExamined_IsRefused()
    {
        var ex = Assert.Throws<SecurityException>(() => LinuxNativeLibraryLoader.VerifyDependencies(
            Library, _ => ["libc.so.6"], _ => "/lib/x86_64-linux-gnu/libc.so.6", _ => throw new IOException("statx failed with errno 13.")));

        Assert.IsType<IOException>(ex.InnerException);
    }

    // --- What would be loaded: the dynamic linker's list mode -----------------------------------

    [Fact]
    public void ParseListing_ReturnsEveryFile_SkippingTheVdso()
    {
        const string output = "\tlinux-vdso.so.1 (0x00007ffd2a5f2000)\n"
                              + "\tlibtss2-esys.so.0 => /lib/x86_64-linux-gnu/libtss2-esys.so.0 (0x00007f1c2a000000)\n"
                              + "\t/usr/lib/libpreloaded.so (0x00007f1c29e00000)\n"
                              + "\tlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007f1c29c00000)\n"
                              + "\t/lib64/ld-linux-x86-64.so.2 (0x00007f1c2a200000)\n";

        Assert.Equal(
            ["/lib/x86_64-linux-gnu/libtss2-esys.so.0", "/usr/lib/libpreloaded.so", "/lib/x86_64-linux-gnu/libc.so.6", "/lib64/ld-linux-x86-64.so.2"],
            LinuxNativeLibraryLoader.ParseListing("lib", output));
    }

    [Fact]
    public void ParseListing_OnArm64_SkipsTheNamelessFirstEntry()
    {
        // Ubuntu 24.04 arm64 (glibc 2.39), ld-linux-aarch64.so.1 --list of a shared library: the
        // listed object itself comes first, with no name. It was refused as an unreadable line, so
        // the loader refused the native library on every arm64 host.
        const string output = "\t (0x0000ffff86b00000)\n"
                              + "\tlinux-vdso.so.1 (0x0000ffff86b7c000)\n"
                              + "\tlibc.so.6 => /lib/aarch64-linux-gnu/libc.so.6 (0x0000ffff86940000)\n"
                              + "\t/lib/ld-linux-aarch64.so.1 (0x0000ffff86b40000)\n";

        Assert.Equal(["/lib/aarch64-linux-gnu/libc.so.6", "/lib/ld-linux-aarch64.so.1"], LinuxNativeLibraryLoader.ParseListing("lib", output));
    }

    [Theory]
    [InlineData("\t (0x)\n", "doesn't understand")]
    [InlineData("\t (0x12g4)\n", "doesn't understand")]
    [InlineData("\t(0x1000) extra\n", "doesn't understand")]
    [InlineData("\tlibmissing.so.1 => not found\n", "can't find 'libmissing.so.1'")]
    [InlineData("\tstatically linked\n", "doesn't understand")]
    [InlineData("\tlibx.so => /lib/libx.so\n", "doesn't understand")]
    [InlineData("\tlibx.so => relative/libx.so (0x1000)\n", "not an absolute path")]
    [InlineData("\tlibx.so => lib x.so (0x1000)\n", "not an absolute path")]
    public void ParseListing_ANameItCannotFind_OrALineItCannotRead_IsRefused(string output, string reason)
    {
        var ex = Assert.Throws<SecurityException>(() => LinuxNativeLibraryLoader.ParseListing("lib", output));

        Assert.Contains(reason, ex.Message);
    }

    [Fact]
    public void AnUnreadableStartupEnvironment_RefusesTheLoad()
    {
        // Python review L9, Ruby L7: checking only the current environment checked values the
        // dynamic linker may never have used.
        var ex = Assert.Throws<SecurityException>(() => LinuxNativeLibraryLoader.RequireInitialEnvironment(null));
        Assert.Contains("/proc/self/environ", ex.Message);

        byte[] block = [.. "LD_LIBRARY_PATH=/opt/lib\0"u8];
        Assert.Same(block, LinuxNativeLibraryLoader.RequireInitialEnvironment(block));
    }

    [Fact]
    public void TheStartupEnvironment_IsReadWhenThisAssemblyLoads_ForLaterUseIfItCantBeReadThen()
    {
        if (!OperatingSystem.IsLinux())
            return;

        // The module initializer has run: the copy is there even before any load.
        Assert.NotNull(LinuxNative.ReadInitialEnvironment());
    }

    [Fact]
    public void ListingEnvironment_IsOnlyTheStartupLibraryPathAndPreload()
    {
        var initial = Encoding.UTF8.GetBytes("HOME=/root\0LD_LIBRARY_PATH=/opt/lib\0LD_AUDIT=/opt/audit.so\0PATH=/usr/bin\0LD_PRELOAD=/opt/pre.so\0LD_LIBRARY_PATHX=/x\0");

        Assert.Equal(
            new Dictionary<string, string> { ["LD_LIBRARY_PATH"] = "/opt/lib", ["LD_PRELOAD"] = "/opt/pre.so" },
            LinuxNativeLibraryLoader.ListingEnvironment(initial));
        Assert.Empty(LinuxNativeLibraryLoader.ListingEnvironment(null));
        Assert.Empty(LinuxNativeLibraryLoader.ListingEnvironment([]));
    }

    [Fact]
    public void ListingEnvironment_WhenTheStartupEnvironmentCantBeRead_UsesTheRuntimesCopy()
    {
        // A non-dumpable process, or one past a privilege change, can't read /proc/self/environ. Running
        // the listing with neither variable would let the linker vouch for a resolution dlopen won't make.
        var current = new Dictionary<string, string> { ["LD_LIBRARY_PATH"] = "/opt/lib", ["LD_PRELOAD"] = "/opt/pre.so", ["LD_AUDIT"] = "/opt/a.so", ["HOME"] = "/root" };

        Assert.Equal(
            new Dictionary<string, string> { ["LD_LIBRARY_PATH"] = "/opt/lib", ["LD_PRELOAD"] = "/opt/pre.so" },
            LinuxNativeLibraryLoader.ListingEnvironment(null, current.GetValueOrDefault));
        Assert.Empty(LinuxNativeLibraryLoader.ListingEnvironment(null, _ => null));

        // When /proc/self/environ was read, it alone decides, whatever the runtime's copy says now.
        Assert.Equal(
            new Dictionary<string, string> { ["LD_PRELOAD"] = "/opt/startup.so" },
            LinuxNativeLibraryLoader.ListingEnvironment(Encoding.UTF8.GetBytes("LD_PRELOAD=/opt/startup.so\0"), current.GetValueOrDefault));
    }

    [Fact]
    public void ListingEnvironment_KeepsTheLastValue_AsTheDynamicLinkerDoes()
        => Assert.Equal(
            new Dictionary<string, string> { ["LD_PRELOAD"] = "/opt/second.so" },
            LinuxNativeLibraryLoader.ListingEnvironment(Encoding.UTF8.GetBytes("LD_PRELOAD=/opt/first.so\0LD_PRELOAD=/opt/second.so")));

    [Fact]
    public void ListingEnvironment_RefusesAValueThatIsNotUtf8()
    {
        byte[] initial = [.. "LD_LIBRARY_PATH=/opt/"u8, 0xFF, .. "lib"u8, 0];

        var ex = Assert.Throws<SecurityException>(() => LinuxNativeLibraryLoader.ListingEnvironment(initial));
        Assert.Contains("LD_LIBRARY_PATH", ex.Message);
    }

    [Fact]
    public void VerifyListing_RefusesTheFirstUntrustedPath()
    {
        var fs = HostWithClosure();
        string Trusted(string p) => fs.Resolve(p)!;

        LinuxNativeLibraryLoader.VerifyListing("lib", ["/lib/x86_64-linux-gnu/libc.so.6", "/lib64/ld-linux-x86-64.so.2"], Trusted);

        var ex = Assert.Throws<SecurityException>(() => LinuxNativeLibraryLoader.VerifyListing(
            "lib", ["/lib/x86_64-linux-gnu/libc.so.6", "/home/dev/lib/libtss2-esys.so.0", "/tmp/missing.so"], Trusted));
        Assert.Contains("/home/dev/lib/libtss2-esys.so.0", ex.Message);
        Assert.Contains("nothing was loaded", ex.Message);
        Assert.DoesNotContain("/tmp/missing.so", ex.Message);
    }

    [Fact]
    public void VerifyListing_APathThatCannotBeExamined_IsRefused()
    {
        var ex = Assert.Throws<SecurityException>(() => LinuxNativeLibraryLoader.VerifyListing(
            "lib", ["/lib/x86_64-linux-gnu/libc.so.6"], _ => throw new IOException("statx failed with errno 13.")));

        Assert.IsType<IOException>(ex.InnerException);
    }
}

/// <summary>DT_NEEDED parsing, against synthetic ELF images and, where installed, the real library.</summary>
public class ElfDependenciesTests
{
    private const ulong LoadAddress = 0x40_0000;

    /// <summary>
    /// A minimal 64-bit little-endian ELF image: one PT_LOAD mapping the whole file at
    /// <see cref="LoadAddress"/>, one PT_DYNAMIC, and a string table holding the given names.
    /// </summary>
    private static byte[] Elf(string[] needed, bool withDynamic = true, bool withStringTable = true, ulong? stringTableAddressOverride = null, ulong? neededOffsetOverride = null, int stringTableSizeAdjustment = 0, bool withStringTableSize = true, byte[]? rpath = null, byte[]? runpath = null)
    {
        const int header = 64, phdrs = 2 * 56;
        var strings = new List<byte> { 0 };
        var offsets = new List<ulong>();
        foreach (var name in needed)
        {
            offsets.Add(neededOffsetOverride ?? (ulong)strings.Count);
            strings.AddRange(Encoding.UTF8.GetBytes(name));
            strings.Add(0);
        }

        var dynamicEntries = new List<(long Tag, ulong Value)>();
        dynamicEntries.AddRange(offsets.Select(o => (1L, o)));
        foreach (var (tag, value) in new[] { (15L, rpath), (29L, runpath) })
        {
            if (value is null)
                continue;
            dynamicEntries.Add((tag, (ulong)strings.Count));
            strings.AddRange(value);
            strings.Add(0);
        }
        var stringTableOffset = header + phdrs + (dynamicEntries.Count + 3) * 16;
        if (withStringTable)
        {
            dynamicEntries.Add((5, stringTableAddressOverride ?? LoadAddress + (ulong)stringTableOffset));
            if (withStringTableSize)
                dynamicEntries.Add((10, (ulong)(strings.Count + stringTableSizeAdjustment)));
        }
        dynamicEntries.Add((0, 0));

        var image = new byte[stringTableOffset + strings.Count];
        image[0] = 0x7F; image[1] = (byte)'E'; image[2] = (byte)'L'; image[3] = (byte)'F';
        image[4] = 2; image[5] = 1; image[6] = 1;
        BitConverter.TryWriteBytes(image.AsSpan(32), (ulong)header);   // e_phoff
        BitConverter.TryWriteBytes(image.AsSpan(54), (ushort)56);      // e_phentsize
        BitConverter.TryWriteBytes(image.AsSpan(56), (ushort)2);       // e_phnum

        void ProgramHeader(int index, uint type, ulong offset, ulong address, ulong size)
        {
            var at = header + index * 56;
            BitConverter.TryWriteBytes(image.AsSpan(at), type);
            BitConverter.TryWriteBytes(image.AsSpan(at + 8), offset);
            BitConverter.TryWriteBytes(image.AsSpan(at + 16), address);
            BitConverter.TryWriteBytes(image.AsSpan(at + 32), size);
        }

        var dynamicOffset = header + phdrs;
        ProgramHeader(0, 1, 0, LoadAddress, (ulong)image.Length);
        ProgramHeader(1, withDynamic ? 2u : 4u, (ulong)dynamicOffset, LoadAddress + (ulong)dynamicOffset, (ulong)(dynamicEntries.Count * 16));
        for (var i = 0; i < dynamicEntries.Count; i++)
        {
            BitConverter.TryWriteBytes(image.AsSpan(dynamicOffset + i * 16), dynamicEntries[i].Tag);
            BitConverter.TryWriteBytes(image.AsSpan(dynamicOffset + i * 16 + 8), dynamicEntries[i].Value);
        }

        strings.ToArray().CopyTo(image, stringTableOffset);
        return image;
    }

    private static IReadOnlyList<string> Parse(byte[] image)
        => ElfDependencies.ReadNeeded("test.so", (offset, count) => offset + count <= image.Length ? image.AsSpan((int)offset, count).ToArray() : null);

    [Fact]
    public void ReadsEveryNeededName_InOrder()
        => Assert.Equal(["libtss2-esys.so.0", "libc.so.6"], Parse(Elf(["libtss2-esys.so.0", "libc.so.6"])));

    private static (string? RPath, string? RunPath) SearchPaths(byte[] image)
        => ElfDependencies.ReadSearchPaths("test.so", (offset, count) => offset + count <= image.Length ? image.AsSpan((int)offset, count).ToArray() : null);

    [Fact]
    public void ReadsTheSearchPaths()
    {
        Assert.Equal(("$ORIGIN/netcoredeps:/opt/lib", null), SearchPaths(Elf(["libc.so.6"], rpath: "$ORIGIN/netcoredeps:/opt/lib"u8.ToArray())));
        Assert.Equal((null, "/opt/run"), SearchPaths(Elf([], runpath: "/opt/run"u8.ToArray())));
        Assert.Equal(("/a", "/b"), SearchPaths(Elf([], rpath: "/a"u8.ToArray(), runpath: "/b"u8.ToArray())));
        Assert.Equal((null, null), SearchPaths(Elf(["libc.so.6"])));
        Assert.Equal((null, null), SearchPaths(Elf([], withDynamic: false, rpath: "/a"u8.ToArray())));
        Assert.Equal(["libc.so.6"], Parse(Elf(["libc.so.6"], rpath: "/a"u8.ToArray())));
    }

    [Fact]
    public void ASearchPathThatIsntUtf8_OrHasNoStringTable_IsRefused()
    {
        var ex = Assert.Throws<SecurityException>(() => SearchPaths(Elf([], rpath: [(byte)'/', 0xFF, (byte)'a'])));
        Assert.Contains("isn't valid UTF-8", ex.Message);

        ex = Assert.Throws<SecurityException>(() => SearchPaths(Elf([], withStringTable: false, rpath: "/a"u8.ToArray())));
        Assert.Contains("no string table", ex.Message);
    }

    [Fact]
    public void AnObjectWithNoDependencies_HasNone()
    {
        Assert.Empty(Parse(Elf([])));
        Assert.Empty(Parse(Elf([], withStringTable: false)));
        Assert.Empty(Parse(Elf(["ignored.so"], withDynamic: false)));
    }

    public static TheoryData<string, byte[]> MalformedImages()
    {
        var notElf = Elf(["x.so"]);
        notElf[1] = (byte)'X';
        var elf32 = Elf(["x.so"]);
        elf32[4] = 1;
        var bigEndian = Elf(["x.so"]);
        bigEndian[5] = 2;
        var noProgramHeaders = Elf(["x.so"]);
        BitConverter.TryWriteBytes(noProgramHeaders.AsSpan(56), (ushort)0);
        var hugeOffset = Elf(["x.so"]);
        BitConverter.TryWriteBytes(hugeOffset.AsSpan(32), ulong.MaxValue);
        var hugeDynamic = Elf(["x.so"]);
        BitConverter.TryWriteBytes(hugeDynamic.AsSpan(64 + 56 + 32), (ulong)(2 << 20));
        // A PT_LOAD at the largest file offset: the string table's offset would overflow a long.
        var hugeLoadOffset = Elf(["x.so"]);
        BitConverter.TryWriteBytes(hugeLoadOffset.AsSpan(64 + 8), (ulong)long.MaxValue);

        return new TheoryData<string, byte[]>
        {
            { "not an ELF file", notElf },
            { "not a 64-bit little-endian", elf32 },
            { "not a 64-bit little-endian", bigEndian },
            { "program header table is malformed", noProgramHeaders },
            { "out of range", hugeOffset },
            { "implausibly large", hugeDynamic },
            { "string table's file offset is out of range", hugeLoadOffset },
            { "runs past the end", Elf(["x.so"])[..40] },
            { "runs past the end", Elf(["x.so"])[..^3] },
            { "no string table", Elf(["x.so"], withStringTable: false) },
            { "no string table", Elf(["x.so"], withStringTableSize: false) }, // DT_STRTAB without DT_STRSZ
            { "outside every loaded segment", Elf(["x.so"], stringTableAddressOverride: 0x10) },
            { "runs past its string table", Elf(["x.so"], neededOffsetOverride: 4096) },
            { "runs past its string table", Elf(["x.so"], stringTableSizeAdjustment: -1) }, // no terminating NUL
        };
    }

    [Theory]
    [MemberData(nameof(MalformedImages))]
    public void AMalformedImage_IsRefused(string reason, byte[] image)
    {
        var ex = Assert.Throws<SecurityException>(() => Parse(image));

        Assert.Contains("test.so", ex.Message);
        Assert.Contains(reason, ex.Message);
    }

    [Fact]
    public void AFileThatCantBeRead_IsRefused_AsAnyOtherFailedCheck()
    {
        var missing = Path.Join(Path.GetTempPath(), $"hkdfguard-missing-{Guid.NewGuid():N}.so");

        foreach (var read in new Action[] { () => ElfDependencies.ReadNeeded(missing), () => ElfDependencies.ReadSearchPaths(missing), () => ElfDependencies.ReadInterpreter(missing) })
        {
            var ex = Assert.Throws<SecurityException>(read);
            Assert.Contains(missing, ex.Message);
            Assert.IsAssignableFrom<IOException>(ex.InnerException);
        }

        // A read that fails part way, as well as an open.
        var path = Path.GetTempFileName();
        try
        {
            var thrown = Assert.Throws<SecurityException>(() => ElfDependencies.ReadFile<int>(path, (_, _) => throw new UnauthorizedAccessException("no")));
            Assert.IsType<UnauthorizedAccessException>(thrown.InnerException);
        }
        finally
        {
            File.Delete(path);
        }
    }

    // FileStream's own open takes a shared flock on Unix, which any reader holding an exclusive one
    // would make fail; the loaders' reads mustn't.
    [Fact]
    public void ReadsAFileAnotherReaderHoldsAnExclusiveLockOn()
    {
        if (OperatingSystem.IsWindows())
            return; // sharing modes are the system's there
        var path = Path.GetTempFileName();
        try
        {
            var image = Elf(["libc.so.6"], rpath: "/a"u8.ToArray());
            File.WriteAllBytes(path, image);
            using var locker = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None);

            Assert.Equal(["libc.so.6"], ElfDependencies.ReadNeeded(path));
            Assert.Equal(("/a", null), ElfDependencies.ReadSearchPaths(path));
            Assert.Null(ElfDependencies.ReadInterpreter(path));
            Assert.Equal(image, MacOsNativeLibraryLoader.ReadHead(path));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void ReadsFromAFile()
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(path, Elf(["libc.so.6"]));
            Assert.Equal(["libc.so.6"], ElfDependencies.ReadNeeded(path));

            File.WriteAllBytes(path, Elf(["libc.so.6"])[..100]);
            Assert.Throws<SecurityException>(() => ElfDependencies.ReadNeeded(path));
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>A 64-bit little-endian ELF image whose only program header (a PT_INTERP unless <paramref name="type"/> says otherwise) holds <paramref name="interpreter"/>.</summary>
    private static byte[] ElfWithInterpreter(byte[] interpreter, ulong? sizeOverride = null, uint type = 3)
    {
        const int header = 64, phdr = 56;
        var image = new byte[header + phdr + interpreter.Length];
        image[0] = 0x7F; image[1] = (byte)'E'; image[2] = (byte)'L'; image[3] = (byte)'F';
        image[4] = 2; image[5] = 1; image[6] = 1;
        BitConverter.TryWriteBytes(image.AsSpan(32), (ulong)header);   // e_phoff
        BitConverter.TryWriteBytes(image.AsSpan(54), (ushort)phdr);    // e_phentsize
        BitConverter.TryWriteBytes(image.AsSpan(56), (ushort)1);       // e_phnum
        BitConverter.TryWriteBytes(image.AsSpan(header), type);
        BitConverter.TryWriteBytes(image.AsSpan(header + 8), (ulong)(header + phdr));
        BitConverter.TryWriteBytes(image.AsSpan(header + 32), sizeOverride ?? (ulong)interpreter.Length);
        interpreter.CopyTo(image, header + phdr);
        return image;
    }

    private static string? ParseInterpreter(byte[] image)
        => ElfDependencies.ReadInterpreter("test", (offset, count) => offset + count <= image.Length ? image.AsSpan((int)offset, count).ToArray() : null);

    [Fact]
    public void ReadsTheInterpreterPath()
        => Assert.Equal("/lib64/ld-linux-x86-64.so.2", ParseInterpreter(ElfWithInterpreter("/lib64/ld-linux-x86-64.so.2\0"u8.ToArray())));

    [Fact]
    public void AnObjectWithNoInterpreter_HasNone()
    {
        Assert.Null(ParseInterpreter(ElfWithInterpreter("/lib64/ld-linux-x86-64.so.2\0"u8.ToArray(), type: 4)));
        Assert.Null(ParseInterpreter(Elf(["libc.so.6"])));
    }

    public static TheoryData<string, byte[]> MalformedInterpreters() => new()
    {
        { "empty or implausibly long", ElfWithInterpreter([], sizeOverride: 0) },
        { "empty or implausibly long", ElfWithInterpreter(new byte[4097]) },
        { "not a NUL-terminated string", ElfWithInterpreter("/lib64/ld-linux-x86-64.so.2"u8.ToArray()) },
        { "not a NUL-terminated string", ElfWithInterpreter([0]) },
        { "runs past the end", ElfWithInterpreter("/lib/ld.so\0"u8.ToArray(), sizeOverride: 64) },
        { "not an ELF file", [0x7F, (byte)'E', (byte)'L', (byte)'G', .. new byte[200]] },
    };

    [Theory]
    [MemberData(nameof(MalformedInterpreters))]
    public void AMalformedInterpreter_IsRefused(string reason, byte[] image)
    {
        var ex = Assert.Throws<SecurityException>(() => ParseInterpreter(image));

        Assert.Contains("'test'", ex.Message);
        Assert.Contains(reason, ex.Message);
    }

    [Fact]
    public void AProgramHeaderTableTooLargeToBePlausible_IsRefused()
    {
        var image = Elf(["libc.so.6"]);
        BitConverter.TryWriteBytes(image.AsSpan(54), ushort.MaxValue); // e_phentsize
        BitConverter.TryWriteBytes(image.AsSpan(56), (ushort)4096);    // e_phnum

        Assert.Contains("implausibly large", Assert.Throws<SecurityException>(() => Parse(image)).Message);
        Assert.Contains("implausibly large", Assert.Throws<SecurityException>(() => ParseInterpreter(image)).Message);
    }

    [InstalledLinuxLibraryFact]
    public void TheInstalledLibrary_NeedsTpm2TssAndLibc()
    {
        var needed = ElfDependencies.ReadNeeded(InstalledLinuxLibraryFactAttribute.InstalledPath!);

        Assert.Contains("libtss2-esys.so.0", needed);
        Assert.Contains("libc.so.6", needed);
    }
}
