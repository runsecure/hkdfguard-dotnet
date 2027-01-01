using System.Security.AccessControl;

namespace HkdfGuard.SecureFile;

/// <summary>What an Allow entry grants, and to whom: on the folder itself, or, if it is inherit-only, on
/// what is created in it and not the folder.</summary>
internal readonly record struct WindowsGrant(string Sid, int Rights, bool InheritOnly = false);

/// <summary>A folder's owner (null if it has none) and the grants in its access control list.</summary>
internal sealed record WindowsFolderSecurity(string? Owner, IReadOnlyList<WindowsGrant> Grants);

/// <summary>
/// Decides whether a folder on Windows is one only this process's user and the administrators can
/// change: the folder a writer puts its files in.
/// <list type="bullet">
/// <item>The folder, and every folder above it, is owned by SYSTEM, Administrators, TrustedInstaller
/// or the user.</item>
/// <item>The folder grants no one else any right to create, change or delete what is in it, to
/// delete or rename it, or to change its attributes (enough to turn an empty folder into a
/// junction), permissions or owner; nor any of those rights on what is created in it, through an
/// entry only that inherits, since each file written there would take it.</item>
/// <item>A folder above it grants no one else the right to delete or rename it or what is in it,
/// or to change its permissions or owner. Creating new entries there is allowed: it can't affect
/// a folder that already exists. On the drive root, Delete is ignored, since a root can't be
/// deleted or renamed and a data drive's grants it to Authenticated Users.</item>
/// <item>None of them, the drive root aside, is a symbolic link, junction or other reparse point.</item>
/// </list>
/// They are checked from the root down, so once one has passed, no one else can swap what is below it
/// for another, during the check or the writes that follow it, which are by path. The policy holds
/// no system call, so it is tested on every platform; <see cref="SecureFileSystem"/> reads the folders.
/// </summary>
internal static class WindowsFolderChecks
{
    private const string System = "S-1-5-18";
    private const string Administrators = "S-1-5-32-544";
    private const string TrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

    // Whoever owns the folder, which is one of the trusted: Python's mkdir(0o700) grants it, say.
    private const string OwnerRights = "S-1-3-4";

    // In an inherit-only entry, replaced by whoever creates the file: the user writing. (CREATOR GROUP
    // becomes that user's primary group, which can be every user of a domain, so it isn't trusted.)
    private const string CreatorOwner = "S-1-3-0";

    // FileSystemRights' values (winnt.h), as numbers since that type is for Windows only; then the
    // generic bits, which an entry can carry unmapped.
    private const int WriteData = 0x2; // on a folder, create files
    private const int AppendData = 0x4; // on a folder, create folders
    private const int WriteExtendedAttributes = 0x10;
    private const int DeleteSubdirectoriesAndFiles = 0x40;
    private const int WriteAttributes = 0x100;
    private const int Delete = 0x10000;
    private const int ChangePermissions = 0x40000;
    private const int TakeOwnership = 0x80000;
    private const int GenericAll = 0x10000000;
    private const int GenericWrite = 0x40000000;

    private const int GuardedRootRights = DeleteSubdirectoriesAndFiles | ChangePermissions | TakeOwnership | GenericAll;
    private const int GuardedParentRights = GuardedRootRights | Delete;
    private const int GuardedFolderRights = GuardedParentRights | WriteData | AppendData | WriteExtendedAttributes | WriteAttributes | GenericWrite;

    /// <param name="folders">The drive root, then each folder down to the one to write into.</param>
    /// <param name="user">The SID of the user writing.</param>
    /// <param name="getSecurity">A folder's owner and grants.</param>
    /// <param name="isReparsePoint">Whether a folder is itself a link, junction or other reparse point.</param>
    /// <param name="describe">A SID as messages name it.</param>
    /// <param name="isParent">Whether the last is one another is about to be created in, held only to
    /// what a folder above the one written into is.</param>
    /// <exception cref="IOException">Someone else could change the folder, or swap it for another.</exception>
    internal static void VerifyPrivateFolder(IReadOnlyList<string> folders, string user, Func<string, WindowsFolderSecurity> getSecurity,
        Func<string, bool> isReparsePoint, Func<string, string> describe, bool isParent = false)
    {
        var path = folders[^1];
        for (var i = 0; i < folders.Count; i++)
        {
            var folder = folders[i];
            // Permissions first: they are read through a link, so a link put there afterwards is seen.
            var security = getSecurity(folder);
            if (i > 0 && isReparsePoint(folder))
                throw Refused(path, $"'{folder}' is a symbolic link, junction or other reparse point; write to the real folder");

            if (security.Owner is not { } owner || !IsTrusted(owner, user))
                throw Refused(path, $"'{folder}' is owned by {(security.Owner is null ? "an unknown principal" : describe(security.Owner))}, not this user, SYSTEM, Administrators or TrustedInstaller");

            var isLast = !isParent && i == folders.Count - 1;
            var guarded = isLast ? GuardedFolderRights : i == 0 ? GuardedRootRights : GuardedParentRights;
            foreach (var (sid, rights, inheritOnly) in security.Grants)
            {
                // Above the folder written into, what is created takes nothing to the folder that exists.
                if (inheritOnly && (!isLast || sid == CreatorOwner))
                    continue;
                if ((rights & guarded) != 0 && sid != OwnerRights && !IsTrusted(sid, user))
                    throw Refused(path, $"'{folder}' grants {(FileSystemRights)rights} to {describe(sid)}{(inheritOnly ? ", on what is created in it" : "")}");
            }
        }
    }

    private static bool IsTrusted(string sid, string user) => sid is System or Administrators or TrustedInstaller || sid == user;

    private static IOException Refused(string path, string why)
        => new($"'{path}' isn't a folder only this user and administrators can change: {why}. Nothing was written. Remove that access, with inherited permissions if it comes from them, or write to a folder under this user's profile.");
}
