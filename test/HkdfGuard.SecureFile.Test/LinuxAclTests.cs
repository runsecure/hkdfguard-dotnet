using System.Buffers.Binary;
using HkdfGuard.Internal;

namespace HkdfGuard.SecureFile.Test;

/// <summary>The POSIX access ACL reader's rules, on bytes laid out as Linux stores the attribute.</summary>
public sealed class LinuxAclTests
{
    private const ushort UserObj = 0x01, User = 0x02, GroupObj = 0x04, Group = 0x08, Mask = 0x10, Other = 0x20;

    private static byte[] Acl(params (ushort Tag, ushort Permissions, uint Id)[] entries)
    {
        var bytes = new byte[4 + (8 * entries.Length)];
        BinaryPrimitives.WriteUInt32LittleEndian(bytes, 2);
        for (var i = 0; i < entries.Length; i++)
        {
            var at = bytes.AsSpan(4 + (8 * i));
            BinaryPrimitives.WriteUInt16LittleEndian(at, entries[i].Tag);
            BinaryPrimitives.WriteUInt16LittleEndian(at[2..], entries[i].Permissions);
            BinaryPrimitives.WriteUInt32LittleEndian(at[4..], entries[i].Id);
        }

        return bytes;
    }

    [Fact]
    public void NoAttribute_GrantsNothing()
        => Assert.Empty(LinuxAcl.WriteGrants([], "/x"));

    [Fact]
    public void ANamedUserOrGroupThatMayWrite_IsAGrant()
    {
        // setfacl -m u:33:rwx,g:1001:rw on a 0775 folder: the mask is rwx.
        var grants = LinuxAcl.WriteGrants(Acl(
            (UserObj, 7, uint.MaxValue), (User, 7, 33), (GroupObj, 5, uint.MaxValue), (Group, 6, 1001),
            (Mask, 7, uint.MaxValue), (Other, 5, uint.MaxValue)), "/x");

        Assert.Equal([new AclWriteGrant(false, 33), new AclWriteGrant(true, 1001)], grants);
    }

    [Fact]
    public void TheMask_TakesWriteAway()
    {
        var grants = LinuxAcl.WriteGrants(Acl(
            (UserObj, 7, uint.MaxValue), (User, 7, 33), (GroupObj, 5, uint.MaxValue), (Mask, 5, uint.MaxValue), (Other, 5, uint.MaxValue)), "/x");

        Assert.Empty(grants);
    }

    [Fact]
    public void ReadOnlyEntries_AndTheModesOwnEntries_AreNoGrant()
    {
        // The owner, owning group and others are the mode's to show, and are checked there.
        var grants = LinuxAcl.WriteGrants(Acl(
            (UserObj, 7, uint.MaxValue), (User, 5, 33), (GroupObj, 7, uint.MaxValue), (Group, 4, 1001),
            (Mask, 7, uint.MaxValue), (Other, 7, uint.MaxValue)), "/x");

        Assert.Empty(grants);
    }

    [Theory]
    [InlineData(new byte[] { 1, 0, 0, 0 })]
    [InlineData(new byte[] { 2, 0, 0 })]
    [InlineData(new byte[] { 2, 0, 0, 0, 1, 0, 7, 0 })]
    public void AnAttributeThatIsntAVersion2Acl_IsRefused(byte[] attribute)
        => Assert.Throws<IOException>(() => LinuxAcl.WriteGrants(attribute, "/x"));
}
