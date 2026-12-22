using HkdfGuard.Internal;

namespace HkdfGuard.Native.Interop.Internal;

/// <summary>
/// What lstat reports about one path: who owns it, its permissions, and its type; and on macOS, who
/// its extended ACL lets change it (<see cref="AclWriteGrants"/>, empty or null when nobody), which
/// the permission bits don't show.
/// </summary>
internal readonly record struct UnixFileStatus(uint OwnerId, uint GroupId, UnixFileMode Permissions, UnixFileType Type, AclWriteGrant[]? AclWriteGrants = null);

internal enum UnixFileType
{
    Other,
    RegularFile,
    Directory,
    SymbolicLink,
}
