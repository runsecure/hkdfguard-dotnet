using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using HkdfGuard.Internal;

namespace HkdfGuard.SecureFile;

/// <summary>
/// The system calls UnixKeyFileChecks needs that .NET doesn't expose: the owner, group, permissions
/// and type of a path itself, never what a symbolic link points to, and the filesystem it is on. Linux uses statx
/// from glibc's libc.so.6 (2.28 or later), whose struct has one layout on every architecture; macOS
/// uses lstat from libSystem, on arm64 only, whose struct stat this reads.
/// </summary>
[SupportedOSPlatform("linux")]
[SupportedOSPlatform("macos")]
[ExcludeFromCodeCoverage(Justification = "Thin P/Invoke bindings to libc; the policy they feed is covered by UnixKeyFileChecksTests on every platform, and these run against the real filesystem in its Unix-only tests.")]
internal static unsafe partial class UnixNative
{
    private const string LinuxLibC = "libc.so.6";
    private const string MacOsLibSystem = "/usr/lib/libSystem.B.dylib";

    private const int AtFdCwd = -100;
    private const int AtSymlinkNoFollow = 0x100;

    // struct statx: stx_mask u32 @0, stx_uid u32 @20, stx_gid u32 @24, stx_mode u16 @28; 256 bytes.
    private const int StatxBufferSize = 256;
    private const uint StatxType = 0x1, StatxMode = 0x2, StatxUid = 0x8, StatxGid = 0x10;
    private const uint StatxRequired = StatxType | StatxMode | StatxUid | StatxGid;

    // macOS arm64 struct stat: st_mode u16 @4, st_uid u32 @16, st_gid u32 @20; 144 bytes.
    private const int StatBufferSize = 256;

    // struct statfs, larger on macOS (2168 bytes) than on Linux (120).
    // Linux, 64-bit: f_type is a word @0. macOS arm64: f_owner u32 @56, f_flags u32 @64, f_fstypename char[16] @72.
    private const int StatfsBufferSize = 4096;

    private const ushort FileTypeMask = 0xF000;  // S_IFMT
    private const ushort RegularFile = 0x8000;   // S_IFREG
    private const ushort DirectoryType = 0x4000; // S_IFDIR
    private const ushort SymbolicLink = 0xA000;  // S_IFLNK
    private const ushort Socket = 0xC000;        // S_IFSOCK
    private const ushort PermissionMask = 0x0FFF;

    // Before any import here is resolved: libc.so.6 and libSystem are loaded only from the system.
    static UnixNative() => SystemLibraryResolver.EnsureRegistered();

    private const int EPERM = 1;
    private const int ENOENT = 2;
    private const int EACCES = 13;
    private const int ENOTDIR = 20;
    private const int ENODATA = 61;
    private const int ENOTSUP = 95;

    /// <summary>
    /// Describes the path itself, never what a symbolic link points to. Null when nothing is there
    /// (ENOENT or ENOTDIR).
    /// </summary>
    /// <exception cref="UnauthorizedAccessException">This account may not look (EACCES).</exception>
    /// <exception cref="IOException">The call failed for any other reason.</exception>
    /// <exception cref="PlatformNotSupportedException">macOS on an Intel processor.</exception>
    public static UnixFileStatus? GetStatusOrNull(string path)
    {
        var errno = OperatingSystem.IsLinux() ? LinuxStatus(path, out var status) : MacOsStatus(path, out status);
        return errno switch
        {
            0 => status,
            ENOENT or ENOTDIR => null,
            EACCES => throw new UnauthorizedAccessException($"This account may not look up '{path}' (EACCES)."),
            _ => throw new IOException($"Could not look up '{path}' (errno {errno})."),
        };
    }

    // O_RDONLY is 0 on both; O_CLOEXEC differs.
    private const int LinuxOpenCloseOnExec = 0x80000;
    private const int MacOsOpenCloseOnExec = 0x1000000;
    private const int EINTR = 4;

    /// <summary>
    /// <paramref name="path"/> opened read-only with open(2), close-on-exec, as a handle .NET takes
    /// no lock through. FileStream's own open takes a shared flock (LOCK_SH | LOCK_NB) that fails
    /// while anyone else who can open the file holds an exclusive one, so any reader could stop it
    /// being read.
    /// </summary>
    /// <exception cref="FileNotFoundException">Nothing is there.</exception>
    /// <exception cref="UnauthorizedAccessException">This account may not read it.</exception>
    /// <exception cref="IOException">It could not be opened.</exception>
    public static Microsoft.Win32.SafeHandles.SafeFileHandle OpenForReading(string path)
    {
        var flags = OperatingSystem.IsLinux() ? LinuxOpenCloseOnExec : MacOsOpenCloseOnExec;
        int fd;
        do
        {
            fd = OperatingSystem.IsLinux() ? LinuxOpen(path, flags) : MacOsOpen(path, flags);
        }
        while (fd < 0 && Marshal.GetLastPInvokeError() == EINTR);

        if (fd >= 0)
            return new Microsoft.Win32.SafeHandles.SafeFileHandle(fd, ownsHandle: true);

        var errno = Marshal.GetLastPInvokeError();
        throw errno switch
        {
            ENOENT or ENOTDIR => new FileNotFoundException($"Could not find file '{path}'.", path),
            EACCES or EPERM => new UnauthorizedAccessException($"Access to the path '{path}' is denied."),
            _ => new IOException($"Could not open '{path}' (errno {errno})."),
        };
    }

    /// <summary>A symbolic link's target, exactly as stored (possibly relative).</summary>
    public static string? ReadLink(string path) => new FileInfo(path).LinkTarget;

    private const int EEXIST = 17; // the same on Linux and macOS

    /// <summary>
    /// Gives the file at <paramref name="existing"/> a second name, <paramref name="newPath"/>, with
    /// link(2), which fails if anything - a file, a folder, a symbolic link, dangling or not - is
    /// already at newPath. The no-replace half of a rename that never replaces: File.Move with
    /// overwrite false checks first and then renames, replacing whatever arrived in between.
    /// </summary>
    /// <exception cref="IOException">Something is already at newPath, or the link failed (a file
    /// system without hard links among the reasons).</exception>
    /// <exception cref="UnauthorizedAccessException">This account may not create it.</exception>
    public static void Link(string existing, string newPath)
    {
        if ((OperatingSystem.IsLinux() ? LinuxLink(existing, newPath) : MacOsLink(existing, newPath)) == 0)
            return;

        var errno = Marshal.GetLastPInvokeError();
        throw errno switch
        {
            EEXIST => new IOException($"'{newPath}' already exists."),
            EACCES or EPERM => new UnauthorizedAccessException($"Access to the path '{newPath}' is denied."),
            _ => new IOException($"Could not link '{newPath}' (errno {errno})."),
        };
    }

    /// <summary>The process's effective user id (geteuid), which owns what it creates.</summary>
    public static uint EffectiveUserId => OperatingSystem.IsLinux() ? LinuxGetEffectiveUserId() : MacOsGetEffectiveUserId();

    private static int LinuxStatus(string path, out UnixFileStatus status)
    {
        var buffer = stackalloc byte[StatxBufferSize];
        if (statx(AtFdCwd, path, AtSymlinkNoFollow, StatxRequired, buffer) != 0)
        {
            status = default;
            return Marshal.GetLastPInvokeError();
        }

        if ((*(uint*)buffer & StatxRequired) != StatxRequired)
            throw new IOException($"statx('{path}') did not report the file's type, mode and owner.");

        status = Decode(*(ushort*)(buffer + 28), *(uint*)(buffer + 20), *(uint*)(buffer + 24));
        // A symbolic link's own ACL decides nothing (Linux gives links none): only its owner is
        // checked, then its target.
        if (status.Type != UnixFileType.SymbolicLink)
        {
            // stx_dev_major u32 @136, stx_dev_minor u32 @140.
            status = status with
            {
                AclWriteGrants = LinuxAclWriteGrants(path),
                Filesystem = LinuxFilesystem(path, *(uint*)(buffer + 136), *(uint*)(buffer + 140)),
            };
        }

        return 0;
    }

    // The filesystem of path, which isn't a symbolic link (statfs would follow one).
    private static UnixFilesystem LinuxFilesystem(string path, uint major, uint minor)
    {
        var buffer = stackalloc byte[StatfsBufferSize];
        Statfs(path, buffer);
        return UnixFilesystem.FromLinux(UnixFilesystem.MagicOf(new ReadOnlySpan<byte>(buffer, sizeof(ulong))), () =>
        {
            try
            {
                return UnixFilesystem.FuseMountUser(File.ReadAllText("/proc/self/mountinfo"), major, minor);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                return null; // no /proc: an unknown user, which the checks refuse
            }
        });
    }

    private static UnixFilesystem MacOsFilesystem(string path)
    {
        var buffer = stackalloc byte[StatfsBufferSize];
        Statfs(path, buffer);
        var name = new ReadOnlySpan<byte>(buffer + 72, 16);
        var end = name.IndexOf((byte)0);
        return UnixFilesystem.FromMacOs(*(uint*)(buffer + 64), System.Text.Encoding.UTF8.GetString(end < 0 ? name : name[..end]), *(uint*)(buffer + 56));
    }

    private static void Statfs(string path, byte* buffer)
    {
        while ((OperatingSystem.IsLinux() ? LinuxStatfs(path, buffer) : MacOsStatfs(path, buffer)) != 0)
        {
            var errno = Marshal.GetLastPInvokeError();
            if (errno != EINTR)
                throw new IOException($"Could not examine the filesystem '{path}' is on (errno {errno}).");
        }
    }

    // The path's own POSIX access ACL, read without following a link (lgetxattr).
    private static AclWriteGrant[] LinuxAclWriteGrants(string path)
    {
        // An ACL is a 4-byte header and 8 bytes an entry; far fewer than this many entries fit.
        const int MaxLength = 4 + (8 * 1024);
        var buffer = stackalloc byte[MaxLength];
        var length = lgetxattr(path, LinuxAcl.AccessAttribute, buffer, MaxLength);
        if (length >= 0)
            return LinuxAcl.WriteGrants(new ReadOnlySpan<byte>(buffer, (int)length), path);

        var errno = Marshal.GetLastPInvokeError();
        return errno switch
        {
            // No ACL; a file system without them; a path that vanished, which the next look-up sees.
            ENODATA or ENOTSUP or ENOENT => [],
            _ => throw new IOException($"Could not read the access control list of '{path}' (errno {errno})."),
        };
    }

    private static int MacOsStatus(string path, out UnixFileStatus status)
    {
        // The x86_64 "lstat" symbol fills a different, older struct; Intel Macs aren't supported.
        if (RuntimeInformation.ProcessArchitecture != Architecture.Arm64)
            throw new PlatformNotSupportedException(
                $"Trusted files are read on Apple silicon Macs only; this process is {RuntimeInformation.ProcessArchitecture}.");

        var buffer = stackalloc byte[StatBufferSize];
        if (lstat(path, buffer) != 0)
        {
            status = default;
            return Marshal.GetLastPInvokeError();
        }

        status = Decode(*(ushort*)(buffer + 4), *(uint*)(buffer + 16), *(uint*)(buffer + 20));
        // A symbolic link's own ACL decides nothing: only its owner is checked, then its target.
        if (status.Type != UnixFileType.SymbolicLink && OperatingSystem.IsMacOS())
            status = status with { AclWriteGrants = MacOsAcl.WriteGrants(path), Filesystem = MacOsFilesystem(path) };
        return 0;
    }

    private static UnixFileStatus Decode(ushort mode, uint uid, uint gid)
    {
        var type = (mode & FileTypeMask) switch
        {
            RegularFile => UnixFileType.RegularFile,
            DirectoryType => UnixFileType.Directory,
            SymbolicLink => UnixFileType.SymbolicLink,
            Socket => UnixFileType.Socket,
            _ => UnixFileType.Other,
        };
        return new UnixFileStatus(uid, gid, (UnixFileMode)(mode & PermissionMask), type);
    }

    // SystemLibraryResolver loads libc.so.6 by its bare name, which the dynamic linker matches to the
    // copy the process already has. DefaultDllImportSearchPaths alone isn't enough: the runtime
    // tries the application's native search directories - a self-contained application's folder -
    // before it looks at the attribute, so a copy planted there was loaded (finding L1). The
    // attribute stays as a second line, should a resolver ever decline.
    [LibraryImport(LinuxLibC, EntryPoint = "statx", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static partial int statx(int dirfd, string path, int flags, uint mask, byte* buffer);

    [LibraryImport(LinuxLibC, EntryPoint = "lgetxattr", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static partial nint lgetxattr(string path, string name, byte* value, nuint size);

    [LibraryImport(LinuxLibC, EntryPoint = "statfs", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static partial int LinuxStatfs(string path, byte* buffer);

    [LibraryImport(MacOsLibSystem, EntryPoint = "statfs", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    private static partial int MacOsStatfs(string path, byte* buffer);

    // open is variadic; without O_CREAT its mode argument is never read, so none is passed.
    [LibraryImport(LinuxLibC, EntryPoint = "open", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static partial int LinuxOpen(string path, int flags);

    [LibraryImport(MacOsLibSystem, EntryPoint = "open", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    private static partial int MacOsOpen(string path, int flags);

    [LibraryImport(MacOsLibSystem, EntryPoint = "lstat", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    private static partial int lstat(string path, byte* buffer);

    [LibraryImport(LinuxLibC, EntryPoint = "link", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static partial int LinuxLink(string existing, string newPath);

    [LibraryImport(MacOsLibSystem, EntryPoint = "link", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    private static partial int MacOsLink(string existing, string newPath);

    [LibraryImport(LinuxLibC, EntryPoint = "geteuid")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static partial uint LinuxGetEffectiveUserId();

    [LibraryImport(MacOsLibSystem, EntryPoint = "geteuid")]
    private static partial uint MacOsGetEffectiveUserId();
}
