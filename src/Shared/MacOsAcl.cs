using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace HkdfGuard.Internal;

/// <summary>
/// One principal a macOS extended ACL entry lets change a file or directory: a user or a group,
/// by id. <see cref="Unknown"/> when the entry's GUID maps to no local user or group.
/// </summary>
internal readonly record struct AclWriteGrant(bool IsGroup, uint Id)
{
    /// <summary>A grantee that could not be resolved; never trusted.</summary>
    public static AclWriteGrant Unknown { get; } = new(false, uint.MaxValue);

    public override string ToString() => this == Unknown ? "an unresolvable principal" : IsGroup ? $"group {Id}" : $"uid {Id}";
}

/// <summary>
/// Reads who a macOS extended ACL lets change a path. The mode bits that the trust checks read
/// don't show an ACL: chmod +a "user:someone allow write" leaves a 0755 directory 0755. Compiled
/// into each assembly with Unix trust checks (HkdfGuard.SecureFile, HkdfGuard.Native.Interop),
/// from this one file.
/// </summary>
[SupportedOSPlatform("macos")]
[ExcludeFromCodeCoverage(Justification = "Thin P/Invoke bindings to libSystem's ACL calls; the policies they feed are covered on every platform, and these run against real ACLs in the macOS-only tests.")]
internal static unsafe partial class MacOsAcl
{
    private const string LibSystem = "/usr/lib/libSystem.B.dylib";

    private const int AclTypeExtended = 0x100;
    private const int AclFirstEntry = 0;
    private const int AclNextEntry = -1;
    private const int AclExtendedAllow = 1;
    private const int AclEntryOnlyInherit = 1 << 8;
    private const int IdTypeUid = 0;
    private const int IdTypeGid = 1;
    private const int ENOENT = 2;

    /// <summary>
    /// Rights that change a file or directory, what is in it, or who may: write data or add a
    /// file, delete, append or add a subdirectory, delete a child, write attributes or extended
    /// attributes, write the ACL and mode, change the owner.
    /// </summary>
    internal static readonly int[] WriteRights = [1 << 2, 1 << 4, 1 << 5, 1 << 6, 1 << 8, 1 << 10, 1 << 12, 1 << 13];

    /// <summary>
    /// Every principal an allow entry of the path's own extended ACL gives a write right; empty
    /// when it has no ACL. The path itself is read, never what a symbolic link points to. Entries
    /// that only pass to new children (inherit-only) don't apply to the path and are skipped; the
    /// children they would reach are checked on their own.
    /// </summary>
    /// <exception cref="IOException">The ACL could not be read.</exception>
    public static AclWriteGrant[] WriteGrants(string path)
    {
        var acl = acl_get_link_np(path, AclTypeExtended);
        if (acl == 0)
        {
            var errno = Marshal.GetLastPInvokeError();
            // No ACL at all is ENOENT; so is a path that vanished, which the caller's lstat sees.
            return errno == ENOENT ? [] : throw new IOException($"Could not read the access control list of '{path}' (errno {errno}).");
        }

        try
        {
            var grants = new List<AclWriteGrant>();
            IntPtr entry;
            for (var id = AclFirstEntry; acl_get_entry(acl, id, &entry) == 0; id = AclNextEntry)
            {
                int tag;
                IntPtr flags, permissions;
                if (acl_get_tag_type(entry, &tag) != 0 || acl_get_flagset_np(entry, &flags) != 0 || acl_get_permset(entry, &permissions) != 0)
                    throw new IOException($"Could not read an entry of the access control list of '{path}'.");

                if (tag != AclExtendedAllow || acl_get_flag_np(flags, AclEntryOnlyInherit) == 1)
                    continue;
                foreach (var right in WriteRights)
                {
                    if (acl_get_perm_np(permissions, right) == 1)
                    {
                        grants.Add(Grantee(entry));
                        break;
                    }
                }
            }

            return [.. grants];
        }
        finally
        {
            _ = acl_free(acl);
        }
    }

    private static AclWriteGrant Grantee(IntPtr entry)
    {
        var guid = acl_get_qualifier(entry);
        if (guid == 0)
            return AclWriteGrant.Unknown;
        try
        {
            uint id;
            int type;
            if (mbr_uuid_to_id((byte*)guid, &id, &type) != 0)
                return AclWriteGrant.Unknown;
            return type switch
            {
                IdTypeUid => new AclWriteGrant(false, id),
                IdTypeGid => new AclWriteGrant(true, id),
                _ => AclWriteGrant.Unknown,
            };
        }
        finally
        {
            _ = acl_free(guid);
        }
    }

    [LibraryImport(LibSystem, StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    private static partial IntPtr acl_get_link_np(string path, int type);

    [LibraryImport(LibSystem)]
    private static partial int acl_get_entry(IntPtr acl, int entryId, IntPtr* entry);

    [LibraryImport(LibSystem)]
    private static partial int acl_get_tag_type(IntPtr entry, int* tag);

    [LibraryImport(LibSystem)]
    private static partial int acl_get_flagset_np(IntPtr entry, IntPtr* flags);

    [LibraryImport(LibSystem)]
    private static partial int acl_get_flag_np(IntPtr flags, int flag);

    [LibraryImport(LibSystem)]
    private static partial int acl_get_permset(IntPtr entry, IntPtr* permissions);

    [LibraryImport(LibSystem)]
    private static partial int acl_get_perm_np(IntPtr permissions, int permission);

    [LibraryImport(LibSystem)]
    private static partial IntPtr acl_get_qualifier(IntPtr entry);

    [LibraryImport(LibSystem)]
    private static partial int acl_free(IntPtr obj);

    [LibraryImport(LibSystem)]
    private static partial int mbr_uuid_to_id(byte* uuid, uint* id, int* type);
}
