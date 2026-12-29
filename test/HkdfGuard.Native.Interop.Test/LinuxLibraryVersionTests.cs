using System.Runtime.InteropServices;
using System.Security;
using System.Text;
using HkdfGuard.Native.Interop.Internal;

namespace HkdfGuard.Native.Interop.Test;

public class LinuxLibraryVersionTests
{
    private const string Library = "/usr/lib/x86_64-linux-gnu/libhkdfguard.so.1";

    // A dpkg status file holding other packages around one libhkdfguard1 stanza.
    private static byte[] Status(string stanza) => Encoding.UTF8.GetBytes(
        "Package: libc6\nStatus: install ok installed\nPriority: optional\nArchitecture: amd64\nMulti-Arch: same\n"
        + "Version: 2.39-0ubuntu8.4\nDescription: GNU C Library: Shared libraries\n"
        + " Contains the standard libraries that are used by nearly all programs on\n the system.\n"
        + " Package: libhkdfguard1\n Version: 9.9.9\n\n"
        + stanza
        + "\n\nPackage: zlib1g\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1:1.3.dfsg-3.1ubuntu2.1\n");

    private static string Stanza(string version, string status = "install ok installed", string architecture = "amd64")
        => $"Package: libhkdfguard1\nStatus: {status}\nPriority: optional\nSection: libs\nArchitecture: {architecture}\nMulti-Arch: same\nVersion: {version}\nDescription: HkdfGuard native KMS library";

    private static void Require(byte[] status)
        => LinuxLibraryVersion.RequireMinimum(Library, "amd64", LinuxLibraryVersion.InstalledVersion(status, LinuxLibraryVersion.PackageName, "amd64"));

    [Fact]
    public void TheMinimum_IsZeroNineFour() => Assert.Equal(new Version(0, 9, 4), LinuxLibraryVersion.Minimum);

    [Theory]
    [InlineData("0.9.4")]
    [InlineData("0.9.4-1")]
    [InlineData("0.9.4-1ubuntu1~24.04")]
    [InlineData("1:0.9.4-1")]
    [InlineData("0.9.4+build.7-1")]
    [InlineData("0.9.4.1")]
    [InlineData("0.9.5~rc1")]
    public void ReleasesFromTheMinimum_ThatHaveNoNote_AreAccepted(string version) => Require(Status(Stanza(version)));

    // From 0.9.5 on, the package's file has a version note: one without isn't the package's.
    [Theory]
    [InlineData("0.9.5")]
    [InlineData("0.9.5-1")]
    [InlineData("0.9.5-1~ubuntu24.04.1")]
    [InlineData("0.9.10")]
    [InlineData("0.10.0-1")]
    [InlineData("1.0.0")]
    [InlineData("1:0.9.5-1")]
    public void WithoutANote_APackageWhoseFileWouldHaveOne_IsRefused(string version)
    {
        var ex = Assert.Throws<SecurityException>(() => Require(Status(Stanza(version))));

        Assert.Contains("not that package's", ex.Message);
        Assert.Contains(version, ex.Message);
        Assert.Contains(Library, ex.Message);
    }

    [Theory]
    [InlineData("0.9.4")]
    [InlineData("0.9.5")]
    [InlineData("0.9.5-rc.1")]
    [InlineData("0.9.10")]
    [InlineData("0.10.0")]
    [InlineData("1.0.0")]
    [InlineData("1.0.0-alpha-2")]
    [InlineData("65535.65535.65535")]
    public void AStatedVersion_FromTheMinimumOn_IsAccepted(string version) => LinuxLibraryVersion.RequireStated(Library, version);

    [Theory]
    [InlineData("0.9.3")]
    [InlineData("0.9.4-rc.1")]
    [InlineData("0.8.65535")]
    [InlineData("0.0.0")]
    public void AnOlderStatedVersion_IsRefused(string version)
    {
        var ex = Assert.Throws<SecurityException>(() => LinuxLibraryVersion.RequireStated(Library, version));

        Assert.Contains("older than the minimum", ex.Message);
        Assert.Contains("0.9.4", ex.Message);
        Assert.Contains(version, ex.Message);
        Assert.Contains(Library, ex.Message);
    }

    [Theory]
    [InlineData("")]
    [InlineData("0.9")]
    [InlineData("0.9.5.1")]
    [InlineData("v0.9.5")]
    [InlineData("0.9.5-")]
    [InlineData("0.9.5~rc1")]
    [InlineData("0.9.5 ")]
    [InlineData("0.9.5\n")]
    [InlineData("0.9.5\0")]
    [InlineData("1:0.9.5")]
    [InlineData("+1.0.0")]
    [InlineData("1.0.65536")]
    [InlineData("1..0")]
    [InlineData("1.0.0-a\nb")]
    public void AStatedVersionThatCannotBeRead_IsRefused(string version)
    {
        var ex = Assert.Throws<SecurityException>(() => LinuxLibraryVersion.RequireStated(Library, version));

        Assert.Contains("can't read", ex.Message);
        Assert.Contains(Library, ex.Message);
        Assert.DoesNotContain('\n', ex.Message);
    }

    // apt-mark hold changes only the selection, the first word of Status: the package is still installed.
    [Theory]
    [InlineData("install")]
    [InlineData("hold")]
    [InlineData("deinstall")]
    [InlineData("purge")]
    [InlineData("unknown")]
    public void AnInstalledPackage_IsAccepted_WhateverItsSelection(string selection)
    {
        Require(Status(Stanza("0.9.4-1", $"{selection} ok installed")));

        var ex = Assert.Throws<SecurityException>(() => Require(Status(Stanza("0.9.3-1", $"{selection} ok installed"))));
        Assert.Contains("older than the minimum", ex.Message);
    }

    [Theory]
    [InlineData("0.9.3")]
    [InlineData("0.9.3-9")]
    [InlineData("0.9.2")]
    [InlineData("0.9.0")]
    [InlineData("0.8.65535")]
    [InlineData("0.0.0")]
    [InlineData("0.9.4~rc1")]
    [InlineData("0.9.4~rc1-1")]
    [InlineData("9:0.9.3-1")]
    public void AnOlderPackage_IsRefused(string version)
    {
        var ex = Assert.Throws<SecurityException>(() => Require(Status(Stanza(version))));

        Assert.Contains("older than the minimum", ex.Message);
        Assert.Contains("0.9.4", ex.Message);
        Assert.Contains(version, ex.Message);
        Assert.Contains(Library, ex.Message);
    }

    [Theory]
    [InlineData("0.9")]
    [InlineData("0.9.")]
    [InlineData("v0.9.2")]
    [InlineData("0.9.x")]
    [InlineData("2024.65536.1")]
    [InlineData(".9.2")]
    [InlineData("-1")]
    [InlineData("0..2")]
    public void AVersionThatCannotBeRead_IsRefused(string version)
    {
        var ex = Assert.Throws<SecurityException>(() => Require(Status(Stanza(version))));

        Assert.Contains("not one this package can read", ex.Message);
    }

    public static TheoryData<string, byte[]> NotInstalled => new()
    {
        { "no database", [] },
        { "no such package", Status("Package: other\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0.0") },
        { "removed, config left", Status(Stanza("1.0.0", "deinstall ok config-files")) },
        { "half installed", Status(Stanza("1.0.0", "install ok half-installed")) },
        { "unpacked only", Status(Stanza("1.0.0", "install ok unpacked")) },
        { "reinstall required", Status(Stanza("1.0.0", "install reinstreq installed")) },
        { "status missing a field", Status(Stanza("1.0.0", "ok installed")) },
        { "status with extra fields", Status(Stanza("1.0.0", "hold ok installed extra")) },
        { "no status", Encoding.UTF8.GetBytes("Package: libhkdfguard1\nArchitecture: amd64\nVersion: 1.0.0") },
        { "another architecture", Status(Stanza("1.0.0", architecture: "arm64")) },
        { "no version", Status("Package: libhkdfguard1\nStatus: install ok installed\nArchitecture: amd64") },
        { "a repeated version field", Status(Stanza("0.9.0") + "\nVersion: 1.0.0") },
        { "only inside a description", Encoding.UTF8.GetBytes("Package: libc6\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2.39\nDescription: text\n Package: libhkdfguard1\n Status: install ok installed\n Architecture: amd64\n Version: 1.0.0\n") },
    };

    [Theory]
    [MemberData(nameof(NotInstalled))]
    public void ALibraryWithNoInstalledRecord_IsRefused(string reason, byte[] status)
    {
        var ex = Assert.Throws<SecurityException>(() => Require(status));

        Assert.True(ex.Message.Contains("can't be established"), reason);
        Assert.Contains("libhkdfguard1", ex.Message);
        Assert.Contains("hkdfguard-libs", ex.Message);
    }

    [Theory]
    [InlineData("\n")]
    [InlineData("\r\n")]
    public void TheStanzaForTheProcessArchitecture_IsTheOneRead(string newline)
    {
        var text = Encoding.UTF8.GetString(Status(Stanza("0.9.1", architecture: "arm64") + "\n\n" + Stanza("0.9.4-1")));
        var status = Encoding.UTF8.GetBytes(text.Replace("\n", newline));

        Assert.Equal("0.9.4-1", LinuxLibraryVersion.InstalledVersion(status, "libhkdfguard1", "amd64"));
        Assert.Equal("0.9.1", LinuxLibraryVersion.InstalledVersion(status, "libhkdfguard1", "arm64"));
        Assert.Equal("1:1.3.dfsg-3.1ubuntu2.1", LinuxLibraryVersion.InstalledVersion(status, "zlib1g", "amd64"));
        Assert.Null(LinuxLibraryVersion.InstalledVersion(status, "", "amd64"));
        Assert.Null(LinuxLibraryVersion.InstalledVersion(status, "libhkdfguard1", null));
        Assert.Null(LinuxLibraryVersion.InstalledVersion(status, "libhkdfguard", "amd64"));
    }

    [Fact]
    public void TheLastStanza_NeedsNoLineEnd()
        => Assert.Equal("0.9.4", LinuxLibraryVersion.InstalledVersion(
            "Package: libhkdfguard1\nStatus: install ok installed\nArchitecture: amd64\nVersion: 0.9.4"u8, "libhkdfguard1", "amd64"));

    [Theory]
    [InlineData(Architecture.X64, "amd64")]
    [InlineData(Architecture.Arm64, "arm64")]
    [InlineData(Architecture.X86, null)]
    public void PackageArchitecture_CoversTheArchitecturesTheLibraryIsBuiltFor(Architecture architecture, string? expected)
        => Assert.Equal(expected, LinuxLibraryVersion.PackageArchitecture(architecture));

    [Theory]
    [InlineData("hkdfguard-libs 0.9.4\n", "0.9.4")]
    [InlineData("libhkdfguard1 1.0.0\n", "1.0.0")]
    [InlineData("hkdfguard-libs 0.9.4", "0.9.4")]
    [InlineData("", null)]
    [InlineData("\n", null)]
    [InlineData("glibc 2.39\n", null)] // another package owns the file
    [InlineData("hkdfguard-libs 0.9.4\nhkdfguard-evil 9.9.9\n", null)] // owned twice
    [InlineData("hkdfguard-libs 0.9.4\nhkdfguard-libs 0.9.5\n", null)] // two installed versions
    [InlineData("hkdfguard-libs\n", null)]
    [InlineData("hkdfguard-libs 0.9.4 extra\n", null)]
    [InlineData("file /usr/lib64/libhkdfguard.so.1 is not owned", null)] // rpm's own message
    public void RpmOwnerVersion_IsTheOneOwningPackagesVersion_WhenItIsTheLibrarysPackage(string output, string? expected)
        => Assert.Equal(expected, LinuxLibraryVersion.RpmOwnerVersion(output, LinuxLibraryVersion.RpmPackageNames));

    [Fact]
    public async Task RpmsOutput_IsRefused_WhenItIsLongerThanAnAnswerCouldBe()
    {
        Assert.Equal("abc", await LinuxLibraryVersion.ReadLimitedAsync(new StringReader("abc")));
        Assert.Null(await LinuxLibraryVersion.ReadLimitedAsync(new StringReader(new string('a', (64 << 10) + 1))));
    }
}
