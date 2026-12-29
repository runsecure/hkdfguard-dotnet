using HkdfGuard.SecureFile;

namespace HkdfGuard.SecureFile.Test;

/// <summary>
/// P-9 (27 December 2026 review): a filesystem whose owners and modes someone else chooses is refused.
/// The classification and the rule run on every platform; TrustedFileTests reads real files.
/// </summary>
public class UnixFilesystemTests
{
    private const uint Deployer = 1001;
    private const string KeyFile = "/etc/hkdfguard/v1.key";

    private const string Mountinfo = """
        22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
        36 22 0:42 / /mnt/a rw,nosuid shared:9 - fuse.sshfs host:/ rw,user_id=1000,group_id=1000
        37 22 0:43 / /mnt/b rw - fuse.csi driver rw,user_id=0,group_id=0,allow_other
        38 22 0:44 / /mnt/c rw - virtiofs share rw
        39 22 0:45 / /mnt/d rw - fuse.odd x rw,group_id=0
        40 22 0:46 / /mnt/e rw - fuse.odd x rw,user_id=many
        not a mount
        """;

    private static UnixFilesystem Linux(uint magic) => UnixFilesystem.FromLinux(magic, () => throw new InvalidOperationException("asked who mounted it"));

    [Theory]
    [InlineData(0xef53u)]     // ext4
    [InlineData(0x794c7630u)] // overlayfs: a container's own
    [InlineData(0x01021994u)] // tmpfs
    [InlineData(0x6a656a63u)] // Docker Desktop's bind mounts, accepted on purpose
    public void ALocalLinuxFilesystem_IsReliedOn(uint magic) => Assert.Equal(default, Linux(magic));

    [Theory]
    [InlineData(0x6969u, "nfs")]
    [InlineData(0x517bu, "smb")]
    [InlineData(0xff534d42u, "cifs")]
    [InlineData(0xfe534d42u, "smb2")]
    [InlineData(0x01021997u, "9p")]
    [InlineData(0x00c36400u, "ceph")]
    [InlineData(0x5346414fu, "afs")]
    [InlineData(0x6b414653u, "afs")]
    [InlineData(0x73757245u, "coda")]
    [InlineData(0x564cu, "ncp")]
    [InlineData(0x0bd00bd0u, "lustre")]
    [InlineData(0x47504653u, "gpfs")]
    [InlineData(0x786f4256u, "vboxsf")]
    [InlineData(0xbacbacbcu, "vmhgfs")]
    [InlineData(0x7c7c6673u, "prl_fs")]
    [InlineData(0x19830326u, "beegfs")]
    [InlineData(0x7461636fu, "ocfs2")]
    [InlineData(0x01161970u, "gfs2")]
    [InlineData(0x20030528u, "orangefs")]
    [InlineData(0xaad7aaeau, "panfs")]
    [InlineData(0xbeefdeadu, "snfs")]
    [InlineData(0x61636673u, "acfs")]
    [InlineData(0x013111a8u, "ibrix")]
    public void ALinuxNetworkFilesystem_IsRecognised(uint magic, string name)
        => Assert.Equal(new UnixFilesystem(UnixFilesystemKind.Network, name), Linux(magic));

    [Fact]
    public void Fuse_CarriesWhoMountedIt()
        => Assert.Equal(new UnixFilesystem(UnixFilesystemKind.UserMounted, "fuse", 1000), UnixFilesystem.FromLinux(UnixFilesystem.FuseMagic, () => 1000));

    [Theory]
    [InlineData(42u, 1000u)]
    [InlineData(43u, 0u)]
    [InlineData(1u, null)]  // no such device
    [InlineData(44u, null)] // virtiofs: the host serves it
    [InlineData(45u, null)] // names no user
    [InlineData(46u, null)] // names something that isn't one
    public void TheFuseMountsUser_IsFoundByDevice(uint minor, uint? user)
        => Assert.Equal(user, UnixFilesystem.FuseMountUser(Mountinfo, 0, minor));

    [Fact]
    public void AMacOsFilesystem_IsReliedOn_OnlyWhenLocal_KeepingOwners_AndMountedByRoot()
    {
        const uint local = UnixFilesystem.MacOsLocal;

        Assert.Equal(default, UnixFilesystem.FromMacOs(local, "apfs", 0));
        Assert.Equal(new UnixFilesystem(UnixFilesystemKind.Network, "smbfs"), UnixFilesystem.FromMacOs(0, "smbfs", 0));
        Assert.Equal(new UnixFilesystem(UnixFilesystemKind.OwnersIgnored, "exfat"), UnixFilesystem.FromMacOs(local | UnixFilesystem.MacOsIgnoreOwnership, "exfat", 0));
        Assert.Equal(new UnixFilesystem(UnixFilesystemKind.UserMounted, "apfs", 501), UnixFilesystem.FromMacOs(local, "apfs", 501));
    }

    private static string Resolve(string on, UnixFilesystem filesystem)
    {
        UnixFileStatus? Status(string path) => new UnixFileStatus(0, 0, UnixFileMode.UserRead,
            path == KeyFile ? UnixFileType.RegularFile : UnixFileType.Directory, Filesystem: path == on ? filesystem : default);
        return UnixKeyFileChecks.ResolveTrusted(KeyFile, new KeyFileTrust { UnixUserIds = [Deployer] }, Status, _ => null);
    }

    [Theory]
    [InlineData(UnixFilesystemKind.Network, "nfs", null, "network or host-shared filesystem (nfs)")]
    [InlineData(UnixFilesystemKind.OwnersIgnored, "exfat", null, "ownership ignored")]
    [InlineData(UnixFilesystemKind.UserMounted, "fuse", 1002u, "mounted by uid 1002")]
    [InlineData(UnixFilesystemKind.UserMounted, "fuse", null, "mounted by an unknown account")]
    public void AnUnreliableFilesystem_IsRefused_ForTheFileAndEveryFolder(object kind, string name, uint? user, string why)
    {
        foreach (var item in (string[])["/", "/etc/hkdfguard", KeyFile])
        {
            var e = Assert.Throws<UnauthorizedAccessException>(() => Resolve(item, new UnixFilesystem((UnixFilesystemKind)kind, name, user)));
            Assert.Contains($"'{item}' is on a", e.Message);
            Assert.Contains(why, e.Message);
        }
    }

    [Theory]
    [InlineData(0u)]
    [InlineData(Deployer)]
    public void AFilesystem_RootOrATrustedUserMounted_IsAccepted(uint user)
        => Assert.Equal(KeyFile, Resolve(KeyFile, new UnixFilesystem(UnixFilesystemKind.UserMounted, "fuse", user)));

    // As s390x lays it out too: the magic's half of the word is the second one there.
    [Theory]
    [InlineData(0x6969UL, 0x6969u)]
    [InlineData(0xffffffff_ff534d42UL, 0xff534d42u)] // sign-extended
    public void TheMagic_IsReadFromTheWholeWord_InThisMachinesByteOrder(ulong word, uint magic)
    {
        var buffer = new byte[16];
        System.Runtime.InteropServices.MemoryMarshal.Write(buffer, word);

        Assert.Equal(magic, UnixFilesystem.MagicOf(buffer));
    }
}
