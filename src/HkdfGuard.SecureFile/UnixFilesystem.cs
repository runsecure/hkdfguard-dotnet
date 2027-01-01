using System.Globalization;
using System.Runtime.InteropServices;

namespace HkdfGuard.SecureFile;

/// <summary>How far a filesystem's owners and permissions can be relied on.</summary>
internal enum UnixFilesystemKind
{
    /// <summary>This machine's kernel stores and enforces every owner and mode.</summary>
    Local,

    /// <summary>Another machine (a file server, or a virtual machine's host) holds the files, and
    /// decides who may write them whatever lstat reports here.</summary>
    Network,

    /// <summary>A macOS volume mounted with ownership ignored, where whoever asks is treated as each
    /// file's owner.</summary>
    OwnersIgnored,

    /// <summary>A FUSE filesystem, whose daemon makes up every owner, mode and file, or a macOS volume
    /// an ordinary user mounted, such as a disk image.</summary>
    UserMounted,
}

/// <summary>
/// The filesystem a path is on: statfs's answer, reduced to what UnixKeyFileChecks needs. The
/// default value is a local filesystem.
/// </summary>
/// <param name="Name">Its type, for messages, such as "nfs".</param>
/// <param name="MountedBy">For <see cref="UnixFilesystemKind.UserMounted"/>, the user who mounted it,
/// or null if that couldn't be found.</param>
internal readonly record struct UnixFilesystem(UnixFilesystemKind Kind, string? Name = null, uint? MountedBy = null)
{
    // FUSE_SUPER_MAGIC (linux/magic.h): f_type for every FUSE filesystem, and for virtiofs.
    internal const uint FuseMagic = 0x65735546;

    // macOS statfs f_flags (sys/mount.h).
    internal const uint MacOsLocal = 0x0000_1000;           // MNT_LOCAL
    internal const uint MacOsIgnoreOwnership = 0x0020_0000; // MNT_IGNORE_OWNERSHIP

    /// <summary>
    /// statfs's f_type, a word at the start of struct statfs on every 64-bit Linux, whose low 32 bits
    /// are all the kernel sets. Read as a word, so it is right whichever half comes first.
    /// </summary>
    internal static uint MagicOf(ReadOnlySpan<byte> statfs) => (uint)MemoryMarshal.Read<ulong>(statfs);

    /// <summary>
    /// Classifies a Linux filesystem by statfs's f_type; any type not known to be otherwise is local.
    /// </summary>
    /// <param name="mountUser">For FUSE, the user who mounted it, or null if that can't be found.</param>
    internal static UnixFilesystem FromLinux(uint magic, Func<uint?> mountUser)
        => magic == FuseMagic ? new UnixFilesystem(UnixFilesystemKind.UserMounted, "fuse", mountUser())
            : LinuxNetworkName(magic) is { } name ? new UnixFilesystem(UnixFilesystemKind.Network, name)
            : default;

    // The f_type (linux/magic.h, and the out-of-tree drivers' own) of filesystems whose files another
    // machine holds. Docker Desktop's bind mounts ("fakeowner", 0x6a656a63) are left out on purpose,
    // as in the Node port: that is how a developer mounts files into a container.
    private static string? LinuxNetworkName(uint magic) => magic switch
    {
        0x6969 => "nfs",
        0x517b => "smb",
        0xff534d42 => "cifs",
        0xfe534d42 => "smb2",
        0x01021997 => "9p",
        0x00c36400 => "ceph",
        0x5346414f or 0x6b414653 => "afs",
        0x73757245 => "coda",
        0x564c => "ncp",
        0x0bd00bd0 => "lustre",
        0x47504653 => "gpfs",
        0x786f4256 => "vboxsf",
        0xbacbacbc => "vmhgfs",
        0x7c7c6673 => "prl_fs",
        0x19830326 => "beegfs",
        0x7461636f => "ocfs2",
        0x01161970 => "gfs2",
        0x20030528 => "orangefs",
        0xaad7aaea => "panfs",
        0xbeefdead => "snfs",
        0x61636673 => "acfs",
        0x013111a8 => "ibrix",
        _ => null,
    };

    /// <summary>
    /// The user_id option of the FUSE mount whose device is major:minor, in the text of
    /// /proc/self/mountinfo. Null when no FUSE mount has that device, or it names no user: virtiofs, a
    /// virtual machine host's folder, reports FUSE's magic number but isn't a FUSE mount there.
    /// </summary>
    internal static uint? FuseMountUser(string mountinfo, uint major, uint minor)
    {
        const string UserOption = "user_id=";
        var device = string.Create(CultureInfo.InvariantCulture, $"{major}:{minor}");
        foreach (var line in mountinfo.Split('\n'))
        {
            // "36 35 0:42 / /mnt rw,nosuid shared:1 - fuse.sshfs host:/ rw,user_id=1000,group_id=1000"
            var halves = line.Split(" - ", 2);
            if (halves.Length < 2)
                continue;
            var mount = halves[0].Split(' ');
            var superblock = halves[1].Split(' ');
            if (mount.Length < 3 || mount[2] != device || superblock.Length < 3 || !superblock[0].StartsWith("fuse", StringComparison.Ordinal))
                continue;

            var user = Array.Find(superblock[2].Split(','), o => o.StartsWith(UserOption, StringComparison.Ordinal));
            return uint.TryParse(user?[UserOption.Length..], NumberStyles.None, CultureInfo.InvariantCulture, out var id) ? id : null;
        }

        return null;
    }

    /// <summary>Classifies a macOS filesystem by statfs's f_flags, f_fstypename and f_owner (who mounted it).</summary>
    internal static UnixFilesystem FromMacOs(uint flags, string name, uint owner)
        => (flags & MacOsLocal) == 0 ? new UnixFilesystem(UnixFilesystemKind.Network, name)
            : (flags & MacOsIgnoreOwnership) != 0 ? new UnixFilesystem(UnixFilesystemKind.OwnersIgnored, name)
            : owner != 0 ? new UnixFilesystem(UnixFilesystemKind.UserMounted, name, owner)
            : default;
}
