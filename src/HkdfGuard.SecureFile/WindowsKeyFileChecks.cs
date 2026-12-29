using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace HkdfGuard.SecureFile;

/// <summary>
/// Decides whether a file on Windows - a key file, or any file TrustedFile reads - can be trusted,
/// by the native library's (hkdfguard_open_file's) rules:
/// <list type="bullet">
/// <item>The path names a file on a local fixed drive. UNC paths, device paths (\\?\, \\.\) and
/// network drives are refused before anything is opened, so no server named in a path is ever
/// contacted.</item>
/// <item>The opened file's final path - with every symbolic link, junction, mount point and
/// substituted drive resolved - is the path that was asked for, once Path.GetFullPath has
/// expanded any 8.3 short name (it expands each one that exists on disk; a path still spelled
/// with a short name doesn't match the final path and is refused). So nothing on the path
/// redirects it, and the folders checked are the ones the file is in.</item>
/// <item>The file, and every folder above it, is owned by a trusted principal, and grants no one
/// else any right to write, append, delete, rename, change its permissions or take ownership.
/// For a folder that also covers creating files and folders in it. The drive root is held only to
/// what could rename or delete what's beneath it, since a default C:\ lets Authenticated Users
/// create folders.</item>
/// </list>
/// Trusted principals are SYSTEM, Administrators, TrustedInstaller and
/// <see cref="KeyFileTrust.WindowsPrincipals"/>.
/// </summary>
[SupportedOSPlatform("windows")]
internal static class WindowsKeyFileChecks
{
    // NT SERVICE\TrustedInstaller has no WellKnownSidType; this is its fixed service SID.
    private static readonly SecurityIdentifier TrustedInstaller =
        new("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");

    private static readonly SecurityIdentifier[] AlwaysTrusted =
    [
        new(WellKnownSidType.LocalSystemSid, null),
        new(WellKnownSidType.BuiltinAdministratorsSid, null),
        TrustedInstaller,
    ];

    // Groups every account, every signed-in one, or every one of a broad kind is in: trusting one
    // trusts far more than a deployer.
    private static readonly SecurityIdentifier[] NeverTrusted =
    [
        new(WellKnownSidType.WorldSid, null),                       // Everyone
        new(WellKnownSidType.AuthenticatedUserSid, null),           // Authenticated Users
        new(WellKnownSidType.BuiltinUsersSid, null),                // BUILTIN\Users
        new(WellKnownSidType.BuiltinGuestsSid, null),               // BUILTIN\Guests
        new(WellKnownSidType.InteractiveSid, null),                 // every interactive logon
        new(WellKnownSidType.RemoteLogonIdSid, null),               // every remote desktop logon (S-1-5-14)
        new(WellKnownSidType.NetworkSid, null),                     // every network logon
        new(WellKnownSidType.BatchSid, null),                       // every batch logon
        new(WellKnownSidType.ServiceSid, null),                     // every service process
        new(WellKnownSidType.ThisOrganizationSid, null),            // everyone in the organization
        new(WellKnownSidType.AnonymousSid, null),
        new("S-1-5-113"),                                           // Local account: every local account
        new("S-1-5-13"),                                            // Terminal Server Users
        new("S-1-5-64-10"),                                         // NTLM Authentication: every NTLM logon
        new("S-1-18-1"),                                            // Authentication authority asserted identity
        new("S-1-5-80-0"),                                          // All Services
        new("S-1-2-0"),                                             // LOCAL: everyone signed in at the machine
        new("S-1-2-1"),                                             // CONSOLE LOGON
        new("S-1-3-0"),                                             // CREATOR OWNER: whoever creates an item
        new("S-1-3-1"),                                             // CREATOR GROUP
        new("S-1-3-4"),                                             // OWNER RIGHTS: whoever owns the item
        new("S-1-5-1"),                                             // DIALUP
        new("S-1-5-10"),                                            // SELF
        new("S-1-5-12"),                                            // RESTRICTED: every restricted token
        new("S-1-5-17"),                                            // IUSR: every anonymous IIS request
        new("S-1-5-19"),                                            // LOCAL SERVICE: shared by every service run as it
        new("S-1-5-20"),                                            // NETWORK SERVICE: likewise
        new("S-1-5-33"),                                            // WRITE RESTRICTED
        new("S-1-5-64-14"),                                         // SChannel Authentication
        new("S-1-5-64-21"),                                         // Digest Authentication
        new("S-1-5-1000"),                                          // Other Organization
        new("S-1-5-32-547"),                                        // BUILTIN\Power Users
        new("S-1-5-32-554"),                                        // BUILTIN\Pre-Windows 2000 Compatible Access
        new("S-1-5-32-555"),                                        // BUILTIN\Remote Desktop Users
        new("S-1-5-32-568"),                                        // BUILTIN\IIS_IUSRS: every application pool
        new("S-1-15-2-1"),                                          // ALL APPLICATION PACKAGES
        new("S-1-15-2-2"),                                          // ALL RESTRICTED APPLICATION PACKAGES
        new("S-1-18-2"),                                            // Service asserted identity
    ];

    // Groups every account of a domain is in, by their relative ids in that domain (Domain Users,
    // Domain Guests, Domain Computers): matched in any domain, since the domain's own SID varies.
    private static readonly int[] NeverTrustedDomainRids = [513, 514, 515];

    // Whether sid is one of NeverTrusted, or a domain's Domain Users, Domain Guests or Domain Computers.
    internal static bool IsNeverTrusted(SecurityIdentifier sid)
    {
        if (Array.IndexOf(NeverTrusted, sid) >= 0)
            return true;
        if (sid.AccountDomainSid is null || sid == sid.AccountDomainSid)
            return false;

        var value = sid.Value;
        return int.TryParse(value.AsSpan(value.LastIndexOf('-') + 1), System.Globalization.NumberStyles.None,
                   System.Globalization.CultureInfo.InvariantCulture, out var rid)
               && Array.IndexOf(NeverTrustedDomainRids, rid) >= 0;
    }

    // Any right that lets a principal change what this path reads: write or append data (on a
    // folder, create files or folders), delete or rename (Delete on the item,
    // DeleteSubdirectoriesAndFiles on its parent), write extended attributes or attributes (the
    // read-only bit, and with it whether a delete succeeds; on some file systems a reparse point),
    // or take over the ACL. Generic bits are listed too, since an ACE can carry them unmapped.
    private const int GenericAll = 0x10000000;
    private const int GenericWrite = 0x40000000;

    private const FileSystemRights WriteRights = FileSystemRights.WriteData
                                                 | FileSystemRights.AppendData
                                                 | FileSystemRights.WriteExtendedAttributes
                                                 | FileSystemRights.WriteAttributes
                                                 | FileSystemRights.DeleteSubdirectoriesAndFiles
                                                 | FileSystemRights.Delete
                                                 | FileSystemRights.ChangePermissions
                                                 | FileSystemRights.TakeOwnership;

    internal const int GuardedRights = (int)WriteRights | GenericAll | GenericWrite;

    // On the drive root, only what lets a principal rename or delete an entry directly beneath it.
    internal const int GuardedRootRights = (int)(FileSystemRights.DeleteSubdirectoriesAndFiles
                                                 | FileSystemRights.ChangePermissions
                                                 | FileSystemRights.TakeOwnership)
                                           | GenericAll;

    /// <summary>The principals <paramref name="trust"/> trusts, the always-trusted ones included.</summary>
    /// <exception cref="ArgumentException">A listed SID isn't valid, or is one that every account is in.</exception>
    internal static SecurityIdentifier[] TrustedPrincipals(KeyFileTrust trust)
    {
        var trusted = new List<SecurityIdentifier>(AlwaysTrusted);
        foreach (var value in trust.WindowsPrincipals)
        {
            SecurityIdentifier sid;
            try
            {
                sid = new SecurityIdentifier(value);
            }
            catch (ArgumentException e)
            {
                throw new ArgumentException($"KeyFileTrust.WindowsPrincipals holds '{value}', which is not a security identifier (S-1-...).", e);
            }

            if (IsNeverTrusted(sid))
                throw new ArgumentException(
                    $"KeyFileTrust.WindowsPrincipals holds {Describe(sid)}, a group every account, every signed-in one, or every one of a broad kind is in; trusting it would trust far more than a deployer to replace a trusted file. Use a group of the deployers alone.");
            trusted.Add(sid);
        }

        return [.. trusted];
    }

    /// <summary>
    /// Refuses a path that isn't on a local fixed drive, before anything is opened.
    /// </summary>
    /// <param name="fullPath">The absolute path (Path.GetFullPath).</param>
    /// <param name="driveType">The type of the drive the path's root names.</param>
    /// <exception cref="UnauthorizedAccessException">It isn't.</exception>
    internal static void VerifyPathForm(string fullPath, DriveType driveType)
    {
        VerifyNotRemote(fullPath, fullPath);

        if (driveType != DriveType.Fixed)
            throw Untrusted(fullPath, $"it is on a {driveType} drive; trusted files are only read from a local fixed drive");
    }

    /// <summary>
    /// Refuses a UNC or device path - two separators of either kind first - as it was given, before
    /// Path.GetFullPath sees it: expanding an 8.3 short name (GetLongPathNameW) would contact the
    /// server it names. A path that isn't fully qualified is resolved against the current
    /// directory, so that is checked in its place.
    /// </summary>
    /// <exception cref="UnauthorizedAccessException">It is a UNC or device path, or resolves against one.</exception>
    internal static void VerifyNotRemote(string path, string currentDirectory)
    {
        var resolvedAgainst = Path.IsPathFullyQualified(path) ? path : currentDirectory;
        if (resolvedAgainst.Length >= 2 && resolvedAgainst[0] is '\\' or '/' && resolvedAgainst[1] is '\\' or '/')
            throw Untrusted(path, ReferenceEquals(resolvedAgainst, path)
                ? "it is a UNC or device path; trusted files are only read from a local drive"
                : "it is relative to a current directory that is a UNC or device path; trusted files are only read from a local drive");
    }

    /// <summary>
    /// Requires the opened file's final path to be the one that was asked for.
    /// </summary>
    /// <param name="fullPath">The absolute path that was opened.</param>
    /// <param name="finalPath">GetFinalPathNameByHandle's answer for the opened handle (\\?\C:\...).</param>
    /// <exception cref="UnauthorizedAccessException">They differ.</exception>
    internal static void VerifyFinalPath(string fullPath, string finalPath)
    {
        const string LocalPrefix = @"\\?\";
        var opened = finalPath.StartsWith(LocalPrefix, StringComparison.Ordinal) && !finalPath.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)
            ? finalPath[LocalPrefix.Length..]
            : null;

        if (opened is null || !string.Equals(opened, fullPath, StringComparison.OrdinalIgnoreCase))
            throw Untrusted(fullPath,
                $"it opens '{finalPath}' - its path runs through a symbolic link, junction, mount point or substituted drive. Configure it as the full, real path");
    }

    /// <summary>Refuses a folder that is a symbolic link, junction or other reparse point.</summary>
    internal static void VerifyNotReparsePoint(FileAttributes attributes, string fullPath, string folder)
    {
        if (attributes.HasFlag(FileAttributes.ReparsePoint))
            throw Untrusted(fullPath, $"'{folder}' is a symbolic link, junction or other reparse point");
    }

    /// <summary>
    /// Requires a trusted owner, and no Allow entry granting any of
    /// <paramref name="guardedRights"/> (<see cref="GuardedRights"/> for the file and folders,
    /// <see cref="GuardedRootRights"/> for the drive root) to anyone else. Inherit-only entries
    /// don't apply to the item itself, and Deny entries can only remove access, so both are ignored.
    /// </summary>
    /// <exception cref="UnauthorizedAccessException">The owner is untrusted, or an untrusted principal holds a guarded right.</exception>
    internal static void VerifyTrustedOnly(FileSystemSecurity security, string fullPath, string item, int guardedRights, SecurityIdentifier[] trusted)
    {
        var owner = security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        if (owner is null || Array.IndexOf(trusted, owner) < 0)
            throw Untrusted(fullPath, $"'{item}' is owned by {Describe(owner)}, not SYSTEM, Administrators, TrustedInstaller or a trusted deployer");

        foreach (FileSystemAccessRule rule in security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType != AccessControlType.Allow
                || rule.PropagationFlags.HasFlag(PropagationFlags.InheritOnly))
                continue;

            if (((int)rule.FileSystemRights & guardedRights) != 0 && Array.IndexOf(trusted, (SecurityIdentifier)rule.IdentityReference) < 0)
                throw Untrusted(fullPath, $"'{item}' grants {rule.FileSystemRights} to {Describe(rule.IdentityReference)}");
        }
    }

    private static UnauthorizedAccessException Untrusted(string path, string why)
        => new($"'{path}' is not trusted: {why}. Keep it in a folder of its own that only administrators (or a trusted deployer, see KeyFileTrust) can modify, with inherited permissions removed.");

    internal static string Describe(IdentityReference? identity)
    {
        if (identity is null)
            return "an unknown principal";

        try
        {
            return $"{identity.Translate(typeof(NTAccount))} ({identity})";
        }
        catch (IdentityNotMappedException)
        {
            return identity.ToString();
        }
    }
}
