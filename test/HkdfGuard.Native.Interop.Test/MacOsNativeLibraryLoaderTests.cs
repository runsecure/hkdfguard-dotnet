using System.Runtime.InteropServices;
using System.Security;
using HkdfGuard.Internal;
using HkdfGuard.Native.Interop.Internal;
using HkdfGuard.Native.Interop.Test.TestHelpers;

namespace HkdfGuard.Native.Interop.Test;

/// <summary>
/// The macOS loader's decisions - which install to use and whether its path and signature can be
/// trusted - checked against simulated filesystems, so they run on every platform. The thin macOS
/// system-call layer (MacOsNative) only runs on a Mac.
/// </summary>
public class MacOsNativeLibraryLoaderTests
{
    private const uint Root = 0;
    private const uint User = 501;
    private const uint OtherUser = 502;
    private const uint Wheel = 0;
    private const uint Admin = 80;
    private const uint Staff = 20;
    private const string Home = "/Users/dev";

    private const UnixFileMode Mode755 = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
                                         | UnixFileMode.GroupRead | UnixFileMode.GroupExecute
                                         | UnixFileMode.OtherRead | UnixFileMode.OtherExecute;
    private const UnixFileMode Mode775 = Mode755 | UnixFileMode.GroupWrite;
    private const UnixFileMode Mode1775 = Mode775 | UnixFileMode.StickyBit;
    private const UnixFileMode Mode644 = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead;
    private const UnixFileMode Mode700 = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;

    private static readonly uint[] SystemOwners = [Root];
    private static readonly uint[] UserOwners = [Root, User];

    private static UnixFileStatus Dir(uint owner, uint group, UnixFileMode mode) => new(owner, group, mode, UnixFileType.Directory);
    private static UnixFileStatus File(uint owner, uint group, UnixFileMode mode) => new(owner, group, mode, UnixFileType.RegularFile);

    // A standard system install, on folders as macOS ships them.
    private static Dictionary<string, UnixFileStatus> SystemInstall() => new()
    {
        ["/"] = Dir(Root, Wheel, Mode755),
        ["/Library"] = Dir(Root, Wheel, Mode755),
        ["/Library/Application Support"] = Dir(Root, Admin, Mode755),
        ["/Library/Application Support/HkdfGuard"] = Dir(Root, Wheel, Mode755),
        ["/Library/Application Support/HkdfGuard/v1"] = Dir(Root, Wheel, Mode755),
        [MacOsNativeLibraryLoader.SystemPath] = File(Root, Wheel, Mode644),
    };

    // A standard per-user install under a user-owned home.
    private static Dictionary<string, UnixFileStatus> UserInstall() => new()
    {
        ["/"] = Dir(Root, Wheel, Mode755),
        ["/Users"] = Dir(Root, Admin, Mode755),
        [Home] = Dir(User, Staff, Mode755),
        [$"{Home}/.hkdfguard"] = Dir(User, Staff, Mode700),
        [$"{Home}/.hkdfguard/v1"] = Dir(User, Staff, Mode700),
        [MacOsNativeLibraryLoader.UserPath(Home)] = File(User, Staff, Mode644),
    };

    private static void Verify(Dictionary<string, UnixFileStatus> filesystem, string path, uint[] owners)
        => MacOsNativeLibraryLoader.VerifyLocation(path, p => filesystem[p], owners);

    // --- Extended ACLs --------------------------------------------------------------------------

    private static Dictionary<string, UnixFileStatus> WithGrant(Dictionary<string, UnixFileStatus> filesystem, string path, AclWriteGrant grant)
    {
        filesystem[path] = filesystem[path] with { AclWriteGrants = [grant] };
        return filesystem;
    }

    [Fact]
    public void VerifyLocation_RefusesAnAclLettingAnotherUserWriteTheInstallFolder()
    {
        var fs = WithGrant(SystemInstall(), "/Library/Application Support/HkdfGuard/v1", new AclWriteGrant(false, OtherUser));

        var ex = Assert.Throws<SecurityException>(() => Verify(fs, MacOsNativeLibraryLoader.SystemPath, SystemOwners));
        Assert.Contains("access control list entry that lets uid 502", ex.Message);
    }

    [Fact]
    public void VerifyLocation_RefusesAnAclLettingAGroupWriteTheFile_EvenTheAdminGroup()
    {
        var fs = WithGrant(SystemInstall(), MacOsNativeLibraryLoader.SystemPath, new AclWriteGrant(true, Admin));

        var ex = Assert.Throws<SecurityException>(() => Verify(fs, MacOsNativeLibraryLoader.SystemPath, SystemOwners));
        Assert.Contains("group 80", ex.Message);
    }

    [Fact]
    public void VerifyLocation_RefusesAnAclEntryWhosePrincipalCantBeResolved()
    {
        var fs = WithGrant(UserInstall(), $"{Home}/.hkdfguard", AclWriteGrant.Unknown);

        Assert.Throws<SecurityException>(() => Verify(fs, MacOsNativeLibraryLoader.UserPath(Home), UserOwners));
    }

    [Fact]
    public void VerifyLocation_AcceptsAnAclGrantToTheInstallsOwner()
    {
        var user = WithGrant(UserInstall(), $"{Home}/.hkdfguard/v1", new AclWriteGrant(false, User));
        Verify(user, MacOsNativeLibraryLoader.UserPath(Home), UserOwners);
    }

    [Theory]
    [InlineData("/")]
    [InlineData("/Library")]
    [InlineData("/Library/Application Support")]
    public void VerifyLocation_RefusesAnAdministrativeGroupsAclGrant_EvenOnASharedSystemDirectory(string directory)
    {
        // The entry can grant deleting what is in the folder, whatever its sticky bit says.
        foreach (var group in new[] { Wheel, Admin })
        {
            var fs = SystemInstall();
            fs[directory] = Dir(Root, Admin, Mode1775);

            var ex = Assert.Throws<SecurityException>(
                () => Verify(WithGrant(fs, directory, new AclWriteGrant(true, group)), MacOsNativeLibraryLoader.SystemPath, SystemOwners));

            Assert.Contains($"'{directory}' has an access control list entry", ex.Message);
        }
    }

    [InstalledMacOsLibraryFact]
    public void VerifyLocation_TheInstalledLibrary_WithItsRealAcls_IsAccepted()
    {
        var (path, isSystem) = MacOsTestEnvironment.InstalledLibrary!.Value;
        uint[] owners = isSystem ? [0] : [0, MacOsNative.GetEffectiveUserId()];

        MacOsNativeLibraryLoader.VerifyLocation(path, MacOsNative.GetStatus, owners);
    }

    // --- Platform -------------------------------------------------------------------------------

    [Theory]
    [InlineData(13, 0)]
    [InlineData(15, 4)]
    [InlineData(26, 0)]
    public void RequireSupportedPlatform_AcceptsArm64_OnMacOs13OrLater(int major, int minor)
    {
        MacOsNativeLibraryLoader.RequireSupportedPlatform(Architecture.Arm64, new Version(major, minor));
    }

    [Fact]
    public void RequireSupportedPlatform_RefusesX64_NamingRosetta()
    {
        var ex = Assert.Throws<PlatformNotSupportedException>(() =>
            MacOsNativeLibraryLoader.RequireSupportedPlatform(Architecture.X64, new Version(15, 0)));

        Assert.Contains("Apple silicon", ex.Message);
        Assert.Contains("Rosetta", ex.Message);
    }

    [Theory]
    [InlineData(Architecture.X86)]
    [InlineData(Architecture.Arm)]
    public void RequireSupportedPlatform_RefusesEveryOtherArchitecture(Architecture architecture)
    {
        var ex = Assert.Throws<PlatformNotSupportedException>(() =>
            MacOsNativeLibraryLoader.RequireSupportedPlatform(architecture, new Version(15, 0)));

        Assert.Contains(architecture.ToString(), ex.Message);
    }

    [Fact]
    public void RequireSupportedPlatform_RefusesMacOsOlderThan13()
    {
        var ex = Assert.Throws<PlatformNotSupportedException>(() =>
            MacOsNativeLibraryLoader.RequireSupportedPlatform(Architecture.Arm64, new Version(12, 7, 6)));

        Assert.Contains("macOS 13", ex.Message);
        Assert.Contains("12.7.6", ex.Message);
    }

    // --- Locations ------------------------------------------------------------------------------

    [Fact]
    public void TheTwoLocations_AreTheAgreedPaths()
    {
        Assert.Equal("/Library/Application Support/HkdfGuard/v1/libhkdfguard.dylib", MacOsNativeLibraryLoader.SystemPath);
        Assert.Equal("/Users/dev/.hkdfguard/v1/libhkdfguard.dylib", MacOsNativeLibraryLoader.UserPath("/Users/dev"));
        Assert.Equal("/Users/dev/.hkdfguard/v1/libhkdfguard.dylib", MacOsNativeLibraryLoader.UserPath("/Users/dev/"));
    }

    // lstat results for ChoosePath's probe.
    private const int Present = 0;
    private const int ENOENT = 2;
    private const int EACCES = 13;
    private const int ENOTDIR = 20;

    [Fact]
    public void ChoosePath_PrefersTheSystemInstall_EvenWhenAUserInstallExists()
    {
        var (path, isSystem) = MacOsNativeLibraryLoader.ChoosePath(_ => Present, Home, allowUserInstall: true);

        Assert.Equal(MacOsNativeLibraryLoader.SystemPath, path);
        Assert.True(isSystem);
    }

    [Theory]
    [InlineData(ENOENT)]
    [InlineData(ENOTDIR)] // a parent of the system path is a file: still just "not there"
    public void ChoosePath_UsesTheUserInstall_OnlyWhenThereIsNoSystemInstall(int systemErrno)
    {
        var user = MacOsNativeLibraryLoader.UserPath(Home);

        var (path, isSystem) = MacOsNativeLibraryLoader.ChoosePath(p => p == user ? Present : systemErrno, Home, allowUserInstall: true);

        Assert.Equal(user, path);
        Assert.False(isSystem);
    }

    [Theory]
    [InlineData(EACCES)] // e.g. root installed HkdfGuard/ as 0700: the install exists but can't be seen
    [InlineData(62)]     // ELOOP
    [InlineData(5)]      // EIO
    public void ChoosePath_WhenTheSystemInstallCannotBeExamined_RefusesInsteadOfFallingBack(int errno)
    {
        var probed = new List<string>();

        var ex = Assert.Throws<SecurityException>(() =>
            MacOsNativeLibraryLoader.ChoosePath(p => { probed.Add(p); return errno; }, Home, allowUserInstall: true));

        Assert.Contains(MacOsNativeLibraryLoader.SystemPath, ex.Message);
        Assert.Contains($"errno {errno}", ex.Message);
        Assert.Equal([MacOsNativeLibraryLoader.SystemPath], probed); // the user install was never even considered
    }

    [Fact]
    public void ChoosePath_WhenTheUserInstallCannotBeExamined_Refuses()
    {
        var ex = Assert.Throws<SecurityException>(() =>
            MacOsNativeLibraryLoader.ChoosePath(p => p == MacOsNativeLibraryLoader.SystemPath ? ENOENT : EACCES, Home, allowUserInstall: true));

        Assert.Contains(MacOsNativeLibraryLoader.UserPath(Home), ex.Message);
    }

    [Fact]
    public void ChoosePath_WithNeitherInstallUsable_ThrowsNamingBothLocations()
    {
        var ex = Assert.Throws<DllNotFoundException>(() =>
            MacOsNativeLibraryLoader.ChoosePath(_ => ENOENT, Home, allowUserInstall: true));

        Assert.Contains(MacOsNativeLibraryLoader.SystemPath, ex.Message);
        Assert.Contains(MacOsNativeLibraryLoader.UserPath(Home), ex.Message);
    }

    [Theory]
    [InlineData(null)]             // no account database entry, or it couldn't be read
    [InlineData("")]               // an entry with no home directory
    [InlineData("relative/home")]  // never resolved against the working directory
    public void ChoosePath_WithNoUsableAccountHome_ConsidersOnlyTheSystemInstall(string? home)
    {
        var probed = new List<string>();

        var ex = Assert.Throws<DllNotFoundException>(() =>
            MacOsNativeLibraryLoader.ChoosePath(p => { probed.Add(p); return p.EndsWith(".dylib") && !p.StartsWith('/') ? Present : ENOENT; }, home, allowUserInstall: true));

        Assert.Equal([MacOsNativeLibraryLoader.SystemPath], probed);
        Assert.Contains(MacOsNativeLibraryLoader.SystemPath, ex.Message);
        Assert.DoesNotContain(".hkdfguard", ex.Message);
    }

    [Fact]
    public void ChoosePath_WithNoUsableAccountHome_StillUsesTheSystemInstall()
    {
        var (path, isSystem) = MacOsNativeLibraryLoader.ChoosePath(_ => Present, null, allowUserInstall: false);

        Assert.Equal(MacOsNativeLibraryLoader.SystemPath, path);
        Assert.True(isSystem);
    }

    [Fact]
    public void ChoosePath_WithoutTheOptIn_RefusesAUserInstall_AndSaysHowToAllowIt()
    {
        var user = MacOsNativeLibraryLoader.UserPath(Home);

        var ex = Assert.Throws<SecurityException>(() =>
            MacOsNativeLibraryLoader.ChoosePath(p => p == user ? Present : ENOENT, Home, allowUserInstall: false));

        Assert.Contains(user, ex.Message);
        Assert.Contains("AllowMacUserInstall()", ex.Message);
        Assert.Contains(MacOsNativeLibraryLoader.SystemPath, ex.Message);
    }

    [Fact]
    public void ChoosePath_WithoutTheOptIn_StillUsesTheSystemInstall_AndReportsNothingInstalled()
    {
        Assert.Equal((MacOsNativeLibraryLoader.SystemPath, true),
            MacOsNativeLibraryLoader.ChoosePath(_ => Present, Home, allowUserInstall: false));
        Assert.Throws<DllNotFoundException>(() => MacOsNativeLibraryLoader.ChoosePath(_ => ENOENT, Home, allowUserInstall: false));
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(true, true)] // allowed before it was loaded: nothing left to change
    public void AllowUserInstall_BeforeTheLibraryIsLoaded_OrAgain_IsAccepted(bool allowed, bool loaded)
        => Assert.True(MacOsNativeLibraryLoader.AllowUserInstall(allowed, loaded));

    [Fact]
    public void AllowUserInstall_OnceTheLibraryIsLoadedWithoutIt_Throws()
    {
        var ex = Assert.Throws<InvalidOperationException>(() => MacOsNativeLibraryLoader.AllowUserInstall(allowed: false, loaded: true));

        Assert.Contains("already loaded", ex.Message);
    }

    // --- The library's version ------------------------------------------------------------------

    private const uint Arm64 = 0x0100000C;
    private const uint X86_64 = 0x01000007;

    // A thin Mach-O 64 header followed by the given load commands, each as (cmd, cmdsize, body).
    private static byte[] MachO(uint cpuType, params (uint Cmd, uint Size, uint? Version)[] commands)
    {
        var body = new List<byte>();
        foreach (var (cmd, size, version) in commands)
        {
            var command = new byte[size];
            BitConverter.GetBytes(cmd).CopyTo(command, 0);
            BitConverter.GetBytes(size).CopyTo(command, 4);
            if (version is { } v && size >= 24)
                BitConverter.GetBytes(v).CopyTo(command, 16);
            body.AddRange(command);
        }
        var header = new byte[32];
        BitConverter.GetBytes(0xFEEDFACFu).CopyTo(header, 0);
        BitConverter.GetBytes(cpuType).CopyTo(header, 4);
        BitConverter.GetBytes((uint)commands.Length).CopyTo(header, 16);
        BitConverter.GetBytes((uint)body.Count).CopyTo(header, 20);
        return [.. header, .. body];
    }

    private static byte[] Dylib(uint version, uint cpuType = Arm64) =>
        MachO(cpuType, (0x19, 72, null), (0xD, 48, version), (0x32, 32, null)); // LC_SEGMENT_64, LC_ID_DYLIB, LC_BUILD_VERSION

    private static void PutBigEndian(byte[] buffer, int at, uint value)
    {
        buffer[at] = (byte)(value >> 24); buffer[at + 1] = (byte)(value >> 16); buffer[at + 2] = (byte)(value >> 8); buffer[at + 3] = (byte)value;
    }

    // A universal file: a FAT_MAGIC header with one 20-byte entry per slice, slices at 4 KiB boundaries.
    private static byte[] Fat(params (uint CpuType, byte[] Slice)[] slices)
    {
        const int align = 4096;
        var file = new byte[align * (slices.Length + 1)];
        PutBigEndian(file, 0, 0xCAFEBABE);
        PutBigEndian(file, 4, (uint)slices.Length);
        for (var i = 0; i < slices.Length; i++)
        {
            var offset = align * (i + 1);
            PutBigEndian(file, 8 + i * 20, slices[i].CpuType);
            PutBigEndian(file, 8 + i * 20 + 8, (uint)offset);
            PutBigEndian(file, 8 + i * 20 + 12, (uint)slices[i].Slice.Length);
            slices[i].Slice.CopyTo(file, offset);
        }
        return file;
    }

    [Theory]
    [InlineData(0x0000_0904u)] // the minimum itself, 0.9.4
    [InlineData(0x0000_0905u)] // 0.9.5
    [InlineData(0x0000_0A00u)] // 0.10.0
    [InlineData(0x0001_0000u)] // 1.0.0
    public void VerifyVersion_AcceptsTheMinimumAndNewer(uint version)
    {
        Assert.Equal(version, MacOsNativeLibraryLoader.ReadLibraryVersion(Dylib(version)));
        MacOsNativeLibraryLoader.VerifyVersion("/x.dylib", Dylib(version));
    }

    [Theory]
    [InlineData(0x0000_0903u, "0.9.3")] // the last release before native encrypt and decrypt
    [InlineData(0x0000_0900u, "0.9.0")]
    [InlineData(0x0000_08FFu, "0.8.255")]
    [InlineData(0x0000_0000u, "0.0.0")]
    public void VerifyVersion_RefusesAnOlderRelease_NamingBothVersions(uint version, string shown)
    {
        var ex = Assert.Throws<SecurityException>(() => MacOsNativeLibraryLoader.VerifyVersion("/x.dylib", Dylib(version)));

        Assert.Contains($"version {shown}", ex.Message);
        Assert.Contains("(0.9.4)", ex.Message);
    }

    public static TheoryData<string, byte[]> UnreadableLibraries() => new()
    {
        { "empty", [] },
        { "truncated header", Dylib(0x0000_0900)[..20] },
        { "wrong magic", [.. new byte[] { 0x7F, (byte)'E', (byte)'L', (byte)'F' }, .. Dylib(0x0000_0900)[4..]] },
        { "x86_64 only", Dylib(0x0000_0900, X86_64) },
        { "no LC_ID_DYLIB", MachO(Arm64, (0x19, 72, null), (0x32, 32, null)) },
        { "LC_ID_DYLIB too short", MachO(Arm64, (0xD, 16, null)) },
        { "cmdsize zero", MachO(Arm64, (0x19, 8, null)) is var z ? Patch(z, 36, 0) : [] },
        { "cmdsize not a multiple of 8", Patch(Dylib(0x0000_0900), 36, 70) },
        { "cmdsize past the commands", Patch(Dylib(0x0000_0900), 36, 0x7FFF_FFF8) },
        { "sizeofcmds past the data", Patch(Dylib(0x0000_0900), 20, 0x7FFF_FFF8) },
        { "ncmds larger than sizeofcmds allows", Patch(Dylib(0x0000_0900), 16, 1000) },
        { "more commands than there are", Patch(Dylib(0x0000_0900), 16, 4) },
        { "a later command cut short", Patch(Dylib(0x0000_0900), 32 + 72 + 48 + 4, 64) },
        { "a second LC_ID_DYLIB too short", MachO(Arm64, (0xD, 48, 0x0000_0900u), (0xD, 16, null)) },
    };

    private static byte[] Patch(byte[] data, int at, uint value, bool bigEndian = false)
    {
        var copy = (byte[])data.Clone();
        if (bigEndian)
            PutBigEndian(copy, at, value);
        else
            BitConverter.GetBytes(value).CopyTo(copy, at);
        return copy;
    }

    [Theory]
    [MemberData(nameof(UnreadableLibraries))]
    public void VerifyVersion_RefusesAFileWhoseVersionCannotBeRead(string why, byte[] data)
    {
        Assert.Null(MacOsNativeLibraryLoader.ReadLibraryVersion(data));
        var ex = Assert.Throws<SecurityException>(() => MacOsNativeLibraryLoader.VerifyVersion("/x.dylib", data));
        Assert.Contains("version can be read", ex.Message);
        Assert.NotEmpty(why);
    }

    public static TheoryData<string, byte[]> UniversalFiles() => new()
    {
        { "an arm64 slice beside an x86_64 one", Fat((X86_64, Dylib(0x0000_0800, X86_64)), (Arm64, Dylib(0x0000_0902))) },
        // Two genuine releases in one file: the first slice is what a reader would take, and
        // nothing signed says it is the one dyld maps.
        { "a current release in front of an old one", Fat((Arm64, Dylib(0x0001_0000)), (Arm64, Dylib(0x0000_0800))) },
        { "a single arm64 slice", Fat((Arm64, Dylib(0x0000_0900))) },
        { "FAT_MAGIC_64", Patch(Fat((Arm64, Dylib(0x0000_0900))), 0, 0xCAFEBABF, bigEndian: true) },
    };

    [Theory]
    [MemberData(nameof(UniversalFiles))]
    public void VerifyVersion_RefusesAUniversalFile_WhateverItsSlicesHold(string why, byte[] data)
    {
        Assert.True(MacOsNativeLibraryLoader.IsUniversal(data));
        Assert.Null(MacOsNativeLibraryLoader.ReadLibraryVersion(data));

        var ex = Assert.Throws<SecurityException>(() => MacOsNativeLibraryLoader.VerifyVersion("/x.dylib", data));

        Assert.Contains("universal", ex.Message);
        Assert.NotEmpty(why);
    }

    [Fact]
    public void IsUniversal_IsFalseForAThinLibrary_AndForTooLittleToTell()
    {
        Assert.False(MacOsNativeLibraryLoader.IsUniversal(Dylib(0x0000_0900)));
        Assert.False(MacOsNativeLibraryLoader.IsUniversal([0xCA, 0xFE, 0xBA]));
    }

    [Fact]
    public void ReadLibraryVersion_TakesTheFirstLcIdDylib()
    {
        var twice = MachO(Arm64, (0xD, 48, 0x0000_0902u), (0xD, 48, 0x0000_0800u));

        Assert.Equal(0x0000_0902u, MacOsNativeLibraryLoader.ReadLibraryVersion(twice));
    }

    // --- The libraries the library loads --------------------------------------------------------

    // A dylib_command naming a library: cmd, cmdsize, name offset (24), timestamp, versions, name.
    private static byte[] Loads(uint cmd, string name, int size = 0, uint nameAt = 24, bool terminated = true)
    {
        var text = System.Text.Encoding.UTF8.GetBytes(name);
        var length = size != 0 ? size : (24 + text.Length + (terminated ? 1 : 0) + 7) / 8 * 8;
        var command = new byte[length];
        BitConverter.GetBytes(cmd).CopyTo(command, 0);
        BitConverter.GetBytes((uint)length).CopyTo(command, 4);
        BitConverter.GetBytes(nameAt).CopyTo(command, 8);
        text.AsSpan(0, Math.Clamp(length - 24, 0, text.Length)).CopyTo(command.AsSpan(Math.Min(24, length)));
        return command;
    }

    // Version 0.9.0, then the given commands as they are.
    private static byte[] DylibLoading(params byte[][] commands)
    {
        var library = Dylib(0x0000_0900);
        BitConverter.GetBytes(3u + (uint)commands.Length).CopyTo(library, 16);
        BitConverter.GetBytes((uint)(library.Length - 32 + commands.Sum(c => c.Length))).CopyTo(library, 20);
        return [.. library, .. commands.SelectMany(c => c)];
    }

    [Fact]
    public void ReadDependencies_ListsEveryFormOfLoadCommandThatNamesALibrary()
    {
        var library = DylibLoading(
            Loads(0xC, "/usr/lib/libSystem.B.dylib"),
            Loads(0x8000_0018, "/System/Library/Frameworks/LocalAuthentication.framework/Versions/A/LocalAuthentication"),
            Loads(0x8000_001F, "@rpath/libreexported.dylib"),
            Loads(0x20, "/usr/lib/liblazy.dylib"),
            Loads(0x8000_0023, "/usr/lib/libupward.dylib"),
            Loads(0xC, "exactly8", terminated: false)); // fills its command: no terminator

        Assert.Equal(
            ["/usr/lib/libSystem.B.dylib", "/System/Library/Frameworks/LocalAuthentication.framework/Versions/A/LocalAuthentication",
             "@rpath/libreexported.dylib", "/usr/lib/liblazy.dylib", "/usr/lib/libupward.dylib", "exactly8"],
            MacOsNativeLibraryLoader.ReadDependencies(library));
        Assert.Empty(MacOsNativeLibraryLoader.ReadDependencies(Dylib(0x0000_0900))!);
    }

    public static TheoryData<string, byte[]> UnreadableDependencies() => new()
    {
        { "a load command too short for its header", DylibLoading(Loads(0xC, "", size: 16)) },
        { "a name offset inside the header", DylibLoading(Loads(0xC, "/usr/lib/libx.dylib", nameAt: 16)) },
        { "a name offset past the command", DylibLoading(Loads(0xC, "/usr/lib/libx.dylib", nameAt: 4096)) },
        { "not a library at all", [1, 2, 3] },
    };

    [Theory]
    [MemberData(nameof(UnreadableDependencies))]
    public void RefuseShadowedDependencies_RefusesALibraryWhoseLoadCommandsCannotBeRead(string why, byte[] data)
    {
        Assert.Null(MacOsNativeLibraryLoader.ReadDependencies(data));
        var ex = Assert.Throws<SecurityException>(() => MacOsNativeLibraryLoader.RefuseShadowedDependencies(data, _ => "/tmp/decoy", _ => false));
        Assert.Contains("load commands", ex.Message);
        Assert.NotEmpty(why);
    }

    [Theory]
    [InlineData("/tmp/decoy", "/tmp/decoy/libobjc.A.dylib")]
    [InlineData("/opt/a:/tmp/decoy/", "/tmp/decoy/LocalAuthentication")]
    public void RefuseShadowedDependencies_Refuses_WhenADyldLibraryPathDirectoryHoldsSomethingTheLibraryLoads(string searchPath, string decoy)
    {
        var library = DylibLoading(
            Loads(0xC, "/usr/lib/libobjc.A.dylib"),
            Loads(0xC, "/System/Library/Frameworks/LocalAuthentication.framework/Versions/A/LocalAuthentication"));

        var ex = Assert.Throws<SecurityException>(() =>
            MacOsNativeLibraryLoader.RefuseShadowedDependencies(library, n => n == "DYLD_LIBRARY_PATH" ? searchPath : null, p => p == decoy));

        Assert.Contains(decoy, ex.Message);
        Assert.Contains("DYLD_LIBRARY_PATH", ex.Message);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("/tmp/decoy")]
    public void RefuseShadowedDependencies_AllowsLoading_WhenNothingOnDyldLibraryPathHasADependencysName(string? searchPath)
    {
        // The name ending in a slash has no leaf to look for: the directory itself must not count.
        var library = DylibLoading(Loads(0xC, "/usr/lib/libobjc.A.dylib"), Loads(0xC, "/usr/lib/"), Loads(0xC, "/usr/lib/libobjc.A.dylib"));
        var asked = new List<string>();

        MacOsNativeLibraryLoader.RefuseShadowedDependencies(library, n => n == "DYLD_LIBRARY_PATH" ? searchPath : null, p => { asked.Add(p); return false; });

        Assert.Equal(searchPath == "/tmp/decoy" ? ["/tmp/decoy/libobjc.A.dylib"] : [], asked);
    }

    // --- Unchanged between verification and load ------------------------------------------------

    // The loader's Load method, as source: it runs only on macOS, so its order is pinned by reading it.
    private static string LoadSource()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            if (!System.IO.File.Exists(Path.Combine(dir.FullName, "HkdfGuard.sln")))
                continue;
            var source = System.IO.File.ReadAllText(Path.Combine(dir.FullName, "src", "HkdfGuard.Native.Interop", "Internal", "MacOsNativeLibraryLoader.cs"));
            return source[source.IndexOf("public static IntPtr Load()", StringComparison.Ordinal)..];
        }

        throw new InvalidOperationException("HkdfGuard.sln not found above the test output.");
    }

    private static readonly MacOsFileIdentity Genuine = new(16777220, 4242, 180_000, 1_700_000_000, 5, 1_700_000_000, 7);

    [Fact]
    public void IdentityPaths_AreTheFileAndItsTwoInstallDirectories()
    {
        Assert.Equal(
            ["/Users/app/.hkdfguard/v1/libhkdfguard.dylib", "/Users/app/.hkdfguard/v1", "/Users/app/.hkdfguard"],
            MacOsNativeLibraryLoader.IdentityPaths(MacOsNativeLibraryLoader.UserPath("/Users/app")));
        Assert.Equal(
            [MacOsNativeLibraryLoader.SystemPath, "/Library/Application Support/HkdfGuard/v1", "/Library/Application Support/HkdfGuard"],
            MacOsNativeLibraryLoader.IdentityPaths(MacOsNativeLibraryLoader.SystemPath));
    }

    [Fact]
    public void Snapshot_RecordsEachPathsIdentity_InOrder()
    {
        var path = MacOsNativeLibraryLoader.UserPath("/Users/app");

        var snapshot = MacOsNativeLibraryLoader.Snapshot(path, p => Genuine with { Inode = (ulong)p.Length });

        Assert.Equal(MacOsNativeLibraryLoader.IdentityPaths(path), snapshot.Select(s => s.Path));
        Assert.Equal(MacOsNativeLibraryLoader.IdentityPaths(path).Select(p => (ulong)p.Length), snapshot.Select(s => s.Identity.Inode));
    }

    [Fact]
    public void Snapshot_WhenAPathCannotBeExamined_RefusesRatherThanLeakingAnIoError()
    {
        var ex = Assert.Throws<SecurityException>(() =>
            MacOsNativeLibraryLoader.Snapshot(MacOsNativeLibraryLoader.SystemPath, _ => throw new IOException("lstat failed with errno 2.")));

        Assert.Contains("errno 2", ex.Message);
        Assert.IsType<IOException>(ex.InnerException);
    }

    private static readonly Dictionary<string, MacOsFileIdentity> Changes = new()
    {
        { "another file (inode)", Genuine with { Inode = 4243 } },
        { "another volume (device)", Genuine with { Device = 16777221 } },
        { "another size", Genuine with { Size = 180_001 } },
        { "written (modification seconds)", Genuine with { ModifiedSeconds = 1_700_000_001 } },
        { "written (modification nanoseconds)", Genuine with { ModifiedNanoseconds = 6 } },
        // Swapped out and back: the same file again, but renaming it moved its change time.
        { "renamed away and back (change seconds)", Genuine with { ChangedSeconds = 1_700_000_001 } },
        { "renamed away and back (change nanoseconds)", Genuine with { ChangedNanoseconds = 8 } },
    };

    [Theory]
    [InlineData("another file (inode)")]
    [InlineData("another volume (device)")]
    [InlineData("another size")]
    [InlineData("written (modification seconds)")]
    [InlineData("written (modification nanoseconds)")]
    [InlineData("renamed away and back (change seconds)")]
    [InlineData("renamed away and back (change nanoseconds)")]
    public void VerifyUnchanged_RefusesAnyChange_ToTheFileOrEitherDirectory(string why)
    {
        var changed = Changes[why];
        (string, MacOsFileIdentity)[] verified = [("/i/v1/lib", Genuine), ("/i/v1", Genuine), ("/i", Genuine)];

        for (var at = 0; at < verified.Length; at++)
        {
            var after = ((string, MacOsFileIdentity)[])verified.Clone();
            after[at] = (verified[at].Item1, changed);

            var before = Assert.Throws<SecurityException>(() => MacOsNativeLibraryLoader.VerifyUnchanged(verified, after, loaded: false));
            var later = Assert.Throws<SecurityException>(() => MacOsNativeLibraryLoader.VerifyUnchanged(verified, after, loaded: true));

            Assert.Contains($"'{verified[at].Item1}'", before.Message);
            Assert.Contains("refusing to load", before.Message);
            Assert.Contains($"'{verified[at].Item1}'", later.Message);
            Assert.Contains("unloaded", later.Message);
        }
    }

    [Fact]
    public void VerifyUnchanged_AllowsLoading_WhenNothingChanged()
    {
        (string, MacOsFileIdentity)[] verified = [("/i/v1/lib", Genuine), ("/i/v1", Genuine with { Inode = 2 }), ("/i", Genuine with { Inode = 3 })];

        MacOsNativeLibraryLoader.VerifyUnchanged(verified, ((string, MacOsFileIdentity)[])verified.Clone(), loaded: false);
        MacOsNativeLibraryLoader.VerifyUnchanged(verified, ((string, MacOsFileIdentity)[])verified.Clone(), loaded: true);
    }

    [Fact]
    public void Load_ComparesTheSnapshot_BeforeTheLoadAndAfterIt_AndChecksTheSignatureAgain()
    {
        // Pins the order in Load, which only runs on macOS: snapshot, checks, compare, dlopen, compare, signature.
        var source = LoadSource();
        string[] order =
        [
            "var verified = Snapshot(path, MacOsNative.GetIdentity);",
            "VerifyLocation(path,",
            "VerifySignature(path, MacOsNative.CheckCodeSignature);",
            "VerifyNotRevoked(path, MacOsNative.CheckCodeSignatureRevocation);",
            "RefuseShadowedDependencies(head,",
            "loaded: false);",
            "NativeLibrary.Load(path);",
            "VerifyLoadedImage(path, loaded);",
            "loaded: true);",
        ];
        var at = 0;
        foreach (var step in order)
        {
            var found = source.IndexOf(step, at, StringComparison.Ordinal);
            Assert.True(found >= 0, $"{step} is missing or out of order");
            at = found + step.Length;
        }
        Assert.True(source.IndexOf("VerifySignature(path, MacOsNative.CheckCodeSignature);", at, StringComparison.Ordinal) > 0, "no signature check after the load");
    }


    [Fact]
    public void GetAccountHomeDirectory_OnMacOs_IsAnExistingAbsoluteFolder_NotTakenFromHome()
    {
        if (!OperatingSystem.IsMacOS())
            return;

        var home = MacOsNative.GetAccountHomeDirectory();

        Assert.NotNull(home);
        Assert.StartsWith("/", home);
        Assert.True(Directory.Exists(home), home);
    }

    [Fact]
    public void TheInstalledLibrary_WhenPresent_PassesTheVersionCheck()
    {
        var path = MacOsNativeLibraryLoader.SystemPath;
        if (!System.IO.File.Exists(path))
            return; // not installed on this host

        var head = System.IO.File.ReadAllBytes(path).AsSpan(0, Math.Min((int)new FileInfo(path).Length, MacOsNativeLibraryLoader.VersionReadLimit)).ToArray();
        var version = MacOsNativeLibraryLoader.ReadLibraryVersion(head);

        Assert.NotNull(version);
        Assert.True(version >= MacOsNativeLibraryLoader.MinimumLibraryVersion, $"installed version {MacOsNativeLibraryLoader.FormatVersion(version!.Value)}");
        MacOsNativeLibraryLoader.VerifyVersion(path, head);
    }

    [Theory]
    [InlineData("/a/b/c.dylib", "/a/b")]
    [InlineData("/a/b/", "/a")]
    [InlineData("/a", "/")]
    [InlineData("/", null)]
    public void ParentOf_WalksSlashSeparatedPathsUpToRoot(string path, string? parent)
    {
        Assert.Equal(parent, MacOsNativeLibraryLoader.ParentOf(path));
    }

    // --- Path integrity ---------------------------------------------------------------------------

    [Fact]
    public void AStandardSystemInstall_Passes()
    {
        Verify(SystemInstall(), MacOsNativeLibraryLoader.SystemPath, SystemOwners);
    }

    [Fact]
    public void AStandardUserInstall_Passes()
    {
        Verify(UserInstall(), MacOsNativeLibraryLoader.UserPath(Home), UserOwners);
    }

    [Fact]
    public void ASystemInstall_OwnedByAUser_IsRefused()
    {
        var fs = SystemInstall();
        fs["/Library/Application Support/HkdfGuard/v1"] = Dir(User, Staff, Mode755);

        var ex = Assert.Throws<SecurityException>(() => Verify(fs, MacOsNativeLibraryLoader.SystemPath, SystemOwners));

        Assert.Contains("owned by uid 501", ex.Message);
        Assert.Contains("owned by root.", ex.Message);
    }

    [Fact]
    public void AUserInstall_OwnedByAnotherUser_IsRefused()
    {
        var fs = UserInstall();
        fs[MacOsNativeLibraryLoader.UserPath(Home)] = File(OtherUser, Staff, Mode644);

        var ex = Assert.Throws<SecurityException>(() => Verify(fs, MacOsNativeLibraryLoader.UserPath(Home), UserOwners));

        Assert.Contains("owned by uid 502", ex.Message);
        Assert.Contains("root or the current user", ex.Message);
    }

    [Fact]
    public void AnyWorldWritableComponent_IsRefused()
    {
        var fs = UserInstall();
        fs[$"{Home}/.hkdfguard"] = Dir(User, Staff, Mode700 | UnixFileMode.OtherWrite);

        var ex = Assert.Throws<SecurityException>(() => Verify(fs, MacOsNativeLibraryLoader.UserPath(Home), UserOwners));

        Assert.Contains("writable by every user", ex.Message);
    }

    [Fact]
    public void AGroupWritableComponent_OwnedByAUser_IsRefused()
    {
        var fs = UserInstall();
        fs[Home] = Dir(User, Staff, Mode775);

        var ex = Assert.Throws<SecurityException>(() => Verify(fs, MacOsNativeLibraryLoader.UserPath(Home), UserOwners));

        Assert.Contains("writable by group 20", ex.Message);
    }

    [Fact]
    public void AGroupWritableRootDirectory_IsRefused_UnlessTheGroupIsWheelOrAdmin()
    {
        var fs = SystemInstall();
        fs["/Library/Application Support"] = Dir(Root, Staff, Mode1775);

        Assert.Throws<SecurityException>(() => Verify(fs, MacOsNativeLibraryLoader.SystemPath, SystemOwners));

        fs["/Library/Application Support"] = Dir(Root, Wheel, Mode1775);
        Verify(fs, MacOsNativeLibraryLoader.SystemPath, SystemOwners);
    }

    [Theory]
    [InlineData("/")]
    [InlineData("/Library")]
    [InlineData("/Library/Application Support")]
    public void TheSystemDirectoriesAboveASystemInstall_MayBeAdminWritable_OnlyIfSticky(string directory)
    {
        var fs = SystemInstall();
        fs[directory] = Dir(Root, Admin, Mode1775);

        Verify(fs, MacOsNativeLibraryLoader.SystemPath, SystemOwners);

        // Without the sticky bit an administrator could rename the install's folder aside with no password.
        foreach (var group in new[] { Wheel, Admin })
        {
            fs[directory] = Dir(Root, group, Mode775);
            var ex = Assert.Throws<SecurityException>(() => Verify(fs, MacOsNativeLibraryLoader.SystemPath, SystemOwners));
            Assert.Contains($"'{directory}' is writable by group {group}", ex.Message);
            Assert.Contains("chmod g-w", ex.Message);
        }
    }

    [Fact]
    public void Users_MayBeAdminWritable_AboveAUserInstall_OnlyIfSticky()
    {
        var fs = UserInstall();
        fs["/Users"] = Dir(Root, Admin, Mode1775);

        Verify(fs, MacOsNativeLibraryLoader.UserPath(Home), UserOwners);

        fs["/Users"] = Dir(Root, Admin, Mode775);
        Assert.Throws<SecurityException>(() => Verify(fs, MacOsNativeLibraryLoader.UserPath(Home), UserOwners));
    }

    [Theory]
    [InlineData("/Library/Application Support/HkdfGuard")]
    [InlineData("/Library/Application Support/HkdfGuard/v1")]
    public void TheInstallsOwnDirectories_AreNeverAdminWritable_EvenWhenRootOwned(string directory)
    {
        foreach (var group in new[] { Wheel, Admin })
        {
            var fs = SystemInstall();
            fs[directory] = Dir(Root, group, Mode1775);

            var ex = Assert.Throws<SecurityException>(() => Verify(fs, MacOsNativeLibraryLoader.SystemPath, SystemOwners));

            Assert.Contains($"'{directory}' is writable by group {group}", ex.Message);
        }
    }

    [Fact]
    public void TheLibraryFile_IsNeverAdminWritable_EvenWhenRootOwned()
    {
        var fs = SystemInstall();
        fs[MacOsNativeLibraryLoader.SystemPath] = File(Root, Admin, Mode644 | UnixFileMode.GroupWrite);

        Assert.Throws<SecurityException>(() => Verify(fs, MacOsNativeLibraryLoader.SystemPath, SystemOwners));
    }

    [Fact]
    public void AnotherRootOwnedDirectory_IsNotAdminWritable_JustBecauseItLooksLikeASystemOne()
    {
        // The exception is by exact path: a root-owned, admin-writable directory elsewhere - here
        // a home directory a user install sits under - gets no exception.
        var fs = UserInstall();
        fs[Home] = Dir(Root, Admin, Mode1775);

        Assert.Throws<SecurityException>(() => Verify(fs, MacOsNativeLibraryLoader.UserPath(Home), UserOwners));
    }

    [Fact]
    public void ASymbolicLinkedDirectory_IsRefused()
    {
        var fs = UserInstall();
        fs[$"{Home}/.hkdfguard"] = new UnixFileStatus(User, Staff, Mode755, UnixFileType.SymbolicLink);

        var ex = Assert.Throws<SecurityException>(() => Verify(fs, MacOsNativeLibraryLoader.UserPath(Home), UserOwners));

        Assert.Contains("is not a directory (it is a symbolic link)", ex.Message);
    }

    [Theory]
    [InlineData((int)UnixFileType.SymbolicLink, "symbolic link")]
    [InlineData((int)UnixFileType.Directory, "directory")]
    [InlineData((int)UnixFileType.Other, "special file")]
    public void TheLibraryItself_MustBeARegularFile(int fileType, string described)
    {
        var type = (UnixFileType)fileType;
        var fs = SystemInstall();
        fs[MacOsNativeLibraryLoader.SystemPath] = new UnixFileStatus(Root, Wheel, Mode644, type);

        var ex = Assert.Throws<SecurityException>(() => Verify(fs, MacOsNativeLibraryLoader.SystemPath, SystemOwners));

        Assert.Contains($"(it is a {described})", ex.Message);
    }

    [Fact]
    public void ADirectoryThatIsARegularFile_IsDescribedAsSuch()
    {
        var fs = SystemInstall();
        fs["/Library/Application Support/HkdfGuard"] = File(Root, Wheel, Mode755);

        var ex = Assert.Throws<SecurityException>(() => Verify(fs, MacOsNativeLibraryLoader.SystemPath, SystemOwners));

        Assert.Contains("(it is a regular file)", ex.Message);
    }

    // --- Code signature ---------------------------------------------------------------------------

    [Fact]
    public void TheCodeRequirement_PinsTheHkdfGuardTeam()
    {
        Assert.Equal("MFW3T8R8J3", MacOsNativeLibraryLoader.TeamId);
        Assert.Equal(
            "identifier \"libhkdfguard\" and anchor apple generic"
            + " and certificate 1[field.1.2.840.113635.100.6.2.6] exists"
            + " and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"
            + " and certificate leaf[subject.OU] = \"MFW3T8R8J3\"",
            MacOsNativeLibraryLoader.CodeRequirement);
    }

    [Fact]
    public void VerifySignature_PassesTheRequirement_AndAcceptsSuccess()
    {
        string? checkedRequirement = null;

        MacOsNativeLibraryLoader.VerifySignature("/x.dylib", (_, requirement) =>
        {
            checkedRequirement = requirement;
            return 0;
        });

        Assert.Equal(MacOsNativeLibraryLoader.CodeRequirement, checkedRequirement);
    }

    [Theory]
    [InlineData(-67050)] // errSecCSReqFailed: signed, but not by this team
    [InlineData(-67062)] // errSecCSUnsigned
    public void VerifySignature_RefusesAnyFailure(int osStatus)
    {
        var ex = Assert.Throws<SecurityException>(() => MacOsNativeLibraryLoader.VerifySignature("/x.dylib", (_, _) => osStatus));

        Assert.Contains("MFW3T8R8J3", ex.Message);
        Assert.Contains(osStatus.ToString(), ex.Message);
    }

    [Theory]
    [InlineData(-67820)]       // errSecCertificateRevoked
    [InlineData(-66992)]       // errSecCSRevokedNotarization
    [InlineData(-2147409652)]  // CSSMERR_TP_CERT_REVOKED
    public void VerifyNotRevoked_RefusesADefiniteRevocation(int osStatus)
    {
        string? checkedRequirement = null;
        var ex = Assert.Throws<SecurityException>(() => MacOsNativeLibraryLoader.VerifyNotRevoked("/x.dylib", (_, requirement) =>
        {
            checkedRequirement = requirement;
            return osStatus;
        }));

        Assert.Equal(MacOsNativeLibraryLoader.CodeRequirement, checkedRequirement);
        Assert.Contains("revoked", ex.Message);
        Assert.Contains(osStatus.ToString(), ex.Message);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-67635)] // errSecIncompleteCertRevocationCheck
    [InlineData(-67636)] // errSecNetworkFailure: the revocation servers unreachable
    [InlineData(-67050)] // anything else; the first pass already decided validity
    public void VerifyNotRevoked_LetsTheLoadContinue_WhenRevocationCannotBeEstablished(int osStatus)
        => MacOsNativeLibraryLoader.VerifyNotRevoked("/x.dylib", (_, _) => osStatus);

    [InstalledMacOsLibraryFact]
    public void TheInstalledLibrary_PassesTheRevocationPass()
    {
        // The real Security framework call with kSecCSEnforceRevocationChecks. Online this is 0;
        // offline it may be a network or incomplete-check status, which the policy lets through.
        var status = MacOsNative.CheckCodeSignatureRevocation(MacOsTestEnvironment.InstalledLibrary!.Value.Path, MacOsNativeLibraryLoader.CodeRequirement);

        Assert.False(MacOsRevocationPolicy.Refuses(status), $"OSStatus {status}");
        MacOsNativeLibraryLoader.VerifyNotRevoked(MacOsTestEnvironment.InstalledLibrary!.Value.Path, MacOsNative.CheckCodeSignatureRevocation);
    }

    // --- What dyld mapped for the library's dependencies ----------------------------------------

    private static readonly string[] Dependencies =
    [
        "/System/Library/Frameworks/Security.framework/Versions/A/Security",
        "/usr/lib/libSystem.B.dylib",
        "@rpath/libswiftCore.dylib",
    ];

    [Fact]
    public void VerifyLoadedDependencies_Passes_WhenEachIsMappedFromItsOwnPath()
        => MacOsNativeLibraryLoader.VerifyLoadedDependencies(Dependencies,
        [
            "/usr/local/share/dotnet/dotnet",
            "/System/Library/Frameworks/Security.framework/Versions/A/Security",
            "/usr/lib/libSystem.B.dylib",
            "/usr/lib/swift/libswiftSecurity.dylib", // another leaf that merely ends the same
            "/tmp/elsewhere/libswiftCore.dylib",     // an @rpath name has no one path to compare
        ]);

    [Theory]
    [InlineData("/tmp/fallback/libSystem.B.dylib", "/usr/lib/libSystem.B.dylib")]
    [InlineData("/Users/dev/Frameworks/Security.framework/Versions/A/Security", "/System/Library/Frameworks/Security.framework/Versions/A/Security")]
    [InlineData("/usr/local/lib/Security", "/System/Library/Frameworks/Security.framework/Versions/A/Security")]
    public void VerifyLoadedDependencies_Refuses_ALeafNameMappedFromAnotherPath(string impostor, string dependency)
    {
        var ex = Assert.Throws<SecurityException>(() => MacOsNativeLibraryLoader.VerifyLoadedDependencies(Dependencies,
            ["/System/Library/Frameworks/Security.framework/Versions/A/Security", "/usr/lib/libSystem.B.dylib", impostor]));

        Assert.Contains($"'{impostor}'", ex.Message);
        Assert.Contains($"'{dependency}'", ex.Message);
    }

    [InstalledMacOsLibraryFact]
    public void TheInstalledLibrarysDependencies_AreMappedFromTheirOwnPaths()
    {
        // The real list dyld keeps, once the installed library is loaded: its own load commands'
        // names and the images' must agree, or every load would be refused.
        if (!OperatingSystem.IsMacOS())
            return; // the attribute skips it; this tells the analyzer
        var path = MacOsTestEnvironment.InstalledLibrary!.Value.Path;
        var handle = NativeLibrary.Load(path);
        try
        {
            var dependencies = MacOsNativeLibraryLoader.ReadDependencies(MacOsNativeLibraryLoader.ReadHead(path))!;
            var loaded = MacOsNative.GetLoadedImagePaths();

            Assert.Contains(loaded, image => image == "/usr/lib/libSystem.B.dylib");
            Assert.All(dependencies.Where(d => d.StartsWith('/')), d => Assert.Contains(d, loaded));
            MacOsNativeLibraryLoader.VerifyLoadedDependencies(dependencies, loaded);
        }
        finally
        {
            NativeLibrary.Free(handle);
        }
    }

    // --- What dyld loads ------------------------------------------------------------------------
    // dlopen("/abs/path/libX.dylib") first looks for libX.dylib in each DYLD_LIBRARY_PATH directory.

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("/opt/lib:/usr/local/lib")] // set, but no libhkdfguard.dylib in either
    public void RefuseShadowing_AllowsLoading_WhenNothingOnDyldLibraryPathHasTheLibrarysName(string? searchPath)
    {
        MacOsNativeLibraryLoader.RefuseShadowing(n => n == "DYLD_LIBRARY_PATH" ? searchPath : null, _ => false);
    }

    [Theory]
    [InlineData("DYLD_INSERT_LIBRARIES")]
    [InlineData("DYLD_FRAMEWORK_PATH")]
    [InlineData("DYLD_VERSIONED_LIBRARY_PATH")]
    [InlineData("DYLD_VERSIONED_FRAMEWORK_PATH")]
    [InlineData("DYLD_IMAGE_SUFFIX")]
    [InlineData("DYLD_FALLBACK_LIBRARY_PATH")]     // where dyld looks when a dependency isn't at its path
    [InlineData("DYLD_FALLBACK_FRAMEWORK_PATH")]
    public void RefuseShadowing_Refuses_WhenADyldVariableThatInjectsOrSubstitutesCodeIsSet(string variable)
    {
        var ex = Assert.Throws<SecurityException>(() =>
            MacOsNativeLibraryLoader.RefuseShadowing(n => n == variable ? "/tmp/inject.dylib" : null, _ => false));

        Assert.Contains(variable, ex.Message);
        Assert.Equal(variable, Assert.Single(MacOsNativeLibraryLoader.RefusedDyldVariables, v => v == variable));
        // Set but empty is the same as unset.
        MacOsNativeLibraryLoader.RefuseShadowing(n => n == variable ? "" : null, _ => false);
    }

    [Theory]
    [InlineData("/tmp/decoy", "/tmp/decoy/libhkdfguard.dylib")]
    [InlineData("/opt/lib:/tmp/decoy/:/usr/local/lib", "/tmp/decoy/libhkdfguard.dylib")] // any entry; a trailing slash is fine
    public void RefuseShadowing_Refuses_WhenADyldLibraryPathDirectoryHoldsALibraryOfTheSameName(string searchPath, string decoy)
    {
        var ex = Assert.Throws<SecurityException>(() =>
            MacOsNativeLibraryLoader.RefuseShadowing(n => n == "DYLD_LIBRARY_PATH" ? searchPath : null, p => p == decoy));

        Assert.Contains(decoy, ex.Message);
        Assert.Contains("DYLD_LIBRARY_PATH", ex.Message);
    }

    [Theory]
    [InlineData("Security")]
    [InlineData("CoreFoundation")]
    [InlineData("libSystem.B.dylib")]
    public void RefuseShadowing_Refuses_WhenADyldLibraryPathDirectoryHoldsASystemLibraryTheLoaderVerifiesWith(string leafName)
    {
        var decoy = $"/tmp/decoy/{leafName}";

        var ex = Assert.Throws<SecurityException>(() =>
            MacOsNativeLibraryLoader.RefuseShadowing(n => n == "DYLD_LIBRARY_PATH" ? "/tmp/decoy" : null, p => p == decoy));

        Assert.Contains(decoy, ex.Message);
        Assert.Contains("system library", ex.Message);
    }

    [Fact]
    public void ShadowableLeafNames_MatchTheSystemLibrariesMacOsNativeBinds()
    {
        // MacOsNative is macOS-only; read its private library paths by reflection so this runs everywhere.
        var paths = typeof(MacOsNativeLibraryLoader).Assembly.GetType("HkdfGuard.Native.Interop.Internal.MacOsNative")!
            .GetFields(System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)
            .Where(f => f.IsLiteral && f.FieldType == typeof(string) && ((string)f.GetRawConstantValue()!).StartsWith('/'))
            .Select(f => Path.GetFileName((string)f.GetRawConstantValue()!))
            .ToArray();

        Assert.NotEmpty(paths);
        Assert.All(paths, leaf => Assert.Contains(leaf, MacOsNativeLibraryLoader.ShadowableLeafNames));
        Assert.Contains(MacOsNativeLibraryLoader.FileName, MacOsNativeLibraryLoader.ShadowableLeafNames);
    }

    [Fact]
    public void Load_RefusesAShadowingEnvironment_BeforeAnyOtherCheck()
    {
        // Pins the order in Load: RefuseShadowing is the first call after the platform check, so
        // no system library (Security.framework above all) is called while a substitute could load.
        var source = System.IO.File.ReadAllText(Path.Combine(RepositoryRoot(), "src", "HkdfGuard.Native.Interop", "Internal", "MacOsNativeLibraryLoader.cs"));
        var refuse = source.IndexOf("RefuseShadowing(Environment.GetEnvironmentVariable", StringComparison.Ordinal);
        Assert.True(refuse > 0);
        foreach (var later in new[] { "ChoosePath(MacOsNative.Probe", "VerifyLocation(path", "VerifySignature(path", "NativeLibrary.Load(path)" })
            Assert.True(source.IndexOf(later, StringComparison.Ordinal) > refuse, $"{later} runs before RefuseShadowing");

        static string RepositoryRoot()
        {
            for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
            {
                if (System.IO.File.Exists(Path.Combine(dir.FullName, "HkdfGuard.sln")))
                    return dir.FullName;
            }

            throw new InvalidOperationException("HkdfGuard.sln not found above the test output.");
        }
    }

    [Fact]
    public void RefuseShadowing_ConsultsOnlyTheDyldVariablesItChecks()
    {
        var asked = new List<string>();

        MacOsNativeLibraryLoader.RefuseShadowing(name => { asked.Add(name); return null; }, _ => true);

        Assert.Equal([.. MacOsNativeLibraryLoader.RefusedDyldVariables, "DYLD_LIBRARY_PATH"], asked);
    }

    [Fact]
    public void VerifyLoadedImage_Accepts_TheVerifiedPath()
    {
        MacOsNativeLibraryLoader.VerifyLoadedImage(MacOsNativeLibraryLoader.SystemPath, MacOsNativeLibraryLoader.SystemPath);
    }

    [Fact]
    public void VerifyLoadedImage_Refuses_WhenDyldLoadedAnotherFile()
    {
        var ex = Assert.Throws<SecurityException>(() =>
            MacOsNativeLibraryLoader.VerifyLoadedImage(MacOsNativeLibraryLoader.SystemPath, "/tmp/decoy/libhkdfguard.dylib"));

        Assert.Contains("/tmp/decoy/libhkdfguard.dylib", ex.Message);
        Assert.Contains(MacOsNativeLibraryLoader.SystemPath, ex.Message);
        Assert.Contains("unloaded", ex.Message);
    }

    [Fact]
    public void VerifyLoadedImage_Refuses_WhenTheLoadedFileHasNoProbeExport()
    {
        var ex = Assert.Throws<SecurityException>(() =>
            MacOsNativeLibraryLoader.VerifyLoadedImage(MacOsNativeLibraryLoader.SystemPath, null));

        Assert.Contains(MacOsNativeLibraryLoader.ProbeExport, ex.Message);
    }

    [Fact]
    public void TheProbeExport_IsOneTheBindingCalls()
    {
        Assert.Equal("hkdfguard_wrap_dek", MacOsNativeLibraryLoader.ProbeExport);
    }

    [Theory]
    [InlineData("Windows", "HkdfGuard.Kms.Windows.v1", 1)] // Windows library on Windows: the Windows loader
    [InlineData("OSX", "hkdfguard_v1", 2)]      // macOS library on macOS: the macOS loader
    [InlineData("Linux", "HkdfGuard.Kms.Linux.v1", 3)] // Linux library on Linux: the Linux loader
    [InlineData("Windows", "wintrust.dll", 9)]  // any other import: the system library loader
    [InlineData("OSX", "libSystem.B.dylib", 9)]
    [InlineData("Linux", "libc.so.6", 9)]
    public void Resolver_SendsEachPlatformsLibraryToItsOwnLoader_AndEverythingElseToTheSystemLoader(string platform, string libraryName, int expected)
    {
        var routed = NativeLibraryResolver.Route(libraryName, p => p == OSPlatform.Create(platform), () => 1, () => 2, () => 3, _ => 9);

        Assert.Equal(expected, (int)routed);
    }

    [Theory]
    [InlineData("OSX", "HkdfGuard.Kms.Windows.v1")]
    [InlineData("Linux", "HkdfGuard.Kms.Windows.v1")]
    [InlineData("Windows", "hkdfguard_v1")]
    [InlineData("Linux", "hkdfguard_v1")]
    [InlineData("Windows", "HkdfGuard.Kms.Linux.v1")]
    [InlineData("OSX", "HkdfGuard.Kms.Linux.v1")]
    public void Resolver_RefusesAKmsLibraryNameOnTheWrongPlatform_InsteadOfFallingBackToTheDefaultSearch(string platform, string libraryName)
    {
        var loaded = false;
        IntPtr Load() { loaded = true; return 1; }

        var refused = Assert.Throws<PlatformNotSupportedException>(
            () => NativeLibraryResolver.Route(libraryName, p => p == OSPlatform.Create(platform), Load, Load, Load, _ => Load()));

        Assert.Contains(libraryName, refused.Message);
        Assert.False(loaded);
    }

    [Theory]
    [InlineData("Windows", "wintrust.dll", @"C:\Windows\system32\wintrust.dll")]
    [InlineData("Windows", "KERNEL32.DLL", @"C:\Windows\system32\KERNEL32.DLL")]
    [InlineData("Windows", "version", null)]                     // no extension: not one of this assembly's imports
    [InlineData("Windows", @"C:\app\wintrust.dll", null)]         // a path is never rebased
    [InlineData("Windows", @"..\wintrust.dll", null)]
    [InlineData("Windows", "../wintrust.dll", null)]
    [InlineData("Windows", "libc.so.6", null)]
    [InlineData("Linux", "libc.so.6", "libc.so.6")]              // by name: the copy already loaded
    [InlineData("Linux", "libcrypto.so.3", null)]
    [InlineData("Linux", "wintrust.dll", null)]
    [InlineData("OSX", "/usr/lib/libSystem.B.dylib", "/usr/lib/libSystem.B.dylib")]
    [InlineData("OSX", "libSystem.B.dylib", null)]               // only an absolute path is loaded as it is
    [InlineData("FreeBSD", "libc.so.6", null)]
    public void SystemLibraryPath_IsWhereTheSystemKeepsTheLibrary_OrNullForAnythingElse(string platform, string libraryName, string? expected)
    {
        var path = NativeLibraryResolver.SystemLibraryPath(libraryName, p => p == OSPlatform.Create(platform), @"C:\Windows\system32");

        Assert.Equal(expected, path);
    }

    [Fact]
    public void SystemLibraryPath_ToleratesASystemDirectoryWithATrailingSeparator()
    {
        Assert.Equal(@"C:\Windows\system32\version.dll", NativeLibraryResolver.SystemLibraryPath("version.dll", p => p == OSPlatform.Windows, @"C:\Windows\system32\"));
    }

    [WindowsFact]
    public void Resolve_LoadsASystemImportFromTheSystemDirectory_NotBySearching()
    {
        var handle = NativeLibraryResolver.Resolve("wintrust.dll", typeof(NativeLibraryResolver).Assembly, DllImportSearchPath.AssemblyDirectory);

        Assert.NotEqual(IntPtr.Zero, handle);
        var module = System.Diagnostics.Process.GetCurrentProcess().Modules.Cast<System.Diagnostics.ProcessModule>().Single(m => m.BaseAddress == handle);
        Assert.Equal(Path.Combine(Environment.SystemDirectory, "wintrust.dll"), module.FileName, ignoreCase: true);
    }

    [WindowsFact]
    public void Resolve_LeavesANameThatIsNoSystemImport_ToTheDefault()
    {
        Assert.Equal(IntPtr.Zero, NativeLibraryResolver.Resolve("not a library", typeof(NativeLibraryResolver).Assembly, null));
    }

    [WindowsFact]
    public void Resolve_NeverFallsBackToASearch_WhenTheSystemDirectoryHasNoSuchLibrary()
    {
        Assert.Throws<DllNotFoundException>(() =>
            NativeLibraryResolver.Resolve("hkdfguard-no-such-system-library.dll", typeof(NativeLibraryResolver).Assembly, null));
    }
}
