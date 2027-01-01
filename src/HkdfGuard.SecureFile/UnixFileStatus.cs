using HkdfGuard.Internal;

namespace HkdfGuard.SecureFile;

/// <summary>
/// What lstat reports about one path: who owns it, its permissions, and its type; and on macOS, who
/// its extended ACL lets change it (<see cref="AclWriteGrants"/>, empty or null when nobody), which
/// the permission bits don't show; and the filesystem it is on, which isn't read for a symbolic link:
/// that is stored in a directory that was itself checked.
/// </summary>
internal readonly record struct UnixFileStatus(uint OwnerId, uint GroupId, UnixFileMode Permissions, UnixFileType Type, AclWriteGrant[]? AclWriteGrants = null,
    UnixFilesystem Filesystem = default);

internal enum UnixFileType
{
    Other,
    RegularFile,
    Directory,
    SymbolicLink,
    Socket,
}
