using System.Buffers.Binary;
using HkdfGuard.Internal;

namespace HkdfGuard.SecureFile;

/// <summary>
/// Reads who a Linux POSIX access ACL (the <c>system.posix_acl_access</c> attribute) lets change a
/// path. Under an ACL the mode's group bits are its mask, not the owning group's rights, so with the
/// owning group trusted, a named user's or group's write entry behind the mask passed the mode check
/// unseen: <c>setfacl -m u:www-data:rwx</c> on a <c>root:deploy 0775</c> folder.
/// </summary>
internal static class LinuxAcl
{
    /// <summary>The attribute's name.</summary>
    public const string AccessAttribute = "system.posix_acl_access";

    private const uint Version = 2;
    private const ushort NamedUser = 0x02;
    private const ushort NamedGroup = 0x08;
    private const ushort Mask = 0x10;
    private const ushort Write = 0x02;
    private const int HeaderLength = 4;
    private const int EntryLength = 8;

    /// <summary>
    /// Every named user and group the ACL lets write, once the mask is applied; empty for no
    /// attribute. The owner, owning group and others are the mode's to show, and are checked there.
    /// </summary>
    /// <exception cref="IOException">The attribute isn't a version 2 POSIX ACL.</exception>
    public static AclWriteGrant[] WriteGrants(ReadOnlySpan<byte> attribute, string path)
    {
        if (attribute.IsEmpty)
            return [];
        if (attribute.Length < HeaderLength || (attribute.Length - HeaderLength) % EntryLength != 0
            || BinaryPrimitives.ReadUInt32LittleEndian(attribute) != Version)
            throw new IOException($"The access control list of '{path}' isn't one this can read.");

        var entries = attribute[HeaderLength..];
        var mask = (ushort)0xFFFF;
        for (var i = 0; i < entries.Length; i += EntryLength)
        {
            if (BinaryPrimitives.ReadUInt16LittleEndian(entries[i..]) == Mask)
                mask = BinaryPrimitives.ReadUInt16LittleEndian(entries[(i + 2)..]);
        }

        var grants = new List<AclWriteGrant>();
        for (var i = 0; i < entries.Length; i += EntryLength)
        {
            var tag = BinaryPrimitives.ReadUInt16LittleEndian(entries[i..]);
            var permissions = BinaryPrimitives.ReadUInt16LittleEndian(entries[(i + 2)..]);
            if (tag is not (NamedUser or NamedGroup) || (permissions & mask & Write) == 0)
                continue;
            grants.Add(new AclWriteGrant(tag == NamedGroup, BinaryPrimitives.ReadUInt32LittleEndian(entries[(i + 4)..])));
        }

        return [.. grants];
    }
}
