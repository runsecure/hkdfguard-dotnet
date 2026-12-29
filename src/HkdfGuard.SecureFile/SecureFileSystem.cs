using System.Diagnostics.CodeAnalysis;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace HkdfGuard.SecureFile;

/// <summary>
/// File system operations for code that writes protected files, where .NET's own leave a gap: a
/// rename that never replaces, and a check that a folder to write into is one only this process's
/// user can change.
/// </summary>
public static class SecureFileSystem
{
    /// <summary>
    /// Renames <paramref name="source"/> to <paramref name="destination"/>, failing if anything is
    /// already at destination - including something that arrives during the call. File.Move with
    /// overwrite false doesn't promise that on Linux or macOS: it looks for destination and then
    /// renames, replacing whatever arrived in between. Windows' MoveFileEx is atomic, and is used
    /// there; on Linux and macOS, link(2) gives the file its new name, which fails if the name is
    /// taken, and the old name is then removed. Both names exist for a moment, and the old one stays
    /// if its removal fails - so give source a name readers ignore. Source and destination must be
    /// on the same file system, as for a rename.
    /// </summary>
    /// <exception cref="IOException">Something is already at destination, or the rename failed
    /// (on Linux or macOS, a file system without hard links among the reasons).</exception>
    /// <exception cref="UnauthorizedAccessException">This account may not create destination.</exception>
    /// <exception cref="PlatformNotSupportedException">Not Windows, Linux or macOS.</exception>
    [ExcludeFromCodeCoverage(Justification = "Dispatches to each platform's call; exercised by the real-file tests on each.")]
    public static void MoveWithoutReplacing(string source, string destination)
    {
        ArgumentException.ThrowIfNullOrEmpty(source);
        ArgumentException.ThrowIfNullOrEmpty(destination);

        if (OperatingSystem.IsWindows())
        {
            File.Move(source, destination, overwrite: false);
            return;
        }

        if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
        {
            LinkThenUnlink(source, destination);
            return;
        }

        throw new PlatformNotSupportedException("A rename that never replaces is supported on Windows, Linux and macOS only.");
    }

    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("macos")]
    private static void LinkThenUnlink(string source, string destination)
    {
        UnixNative.Link(source, destination);
        try
        {
            File.Delete(source);
        }
        catch (IOException)
        {
            // The file is in place under its new name; the old one is left, as documented.
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    /// <summary>
    /// Fails unless <paramref name="folder"/>, which must exist, is a folder only this process's
    /// user and the administrators can change, so whatever is written into it stays as written. On
    /// Linux and macOS: the folder is owned by the effective user or root, writable by neither its
    /// group nor others, with no ACL entry letting anyone else change it; every folder above it is
    /// owned by root or the user and writable by no one else, but for a root-owned sticky folder such
    /// as /tmp; and a symbolic link on the way is followed only if root or the user owns it. Nobody
    /// else can then swap it, or a folder above it, for another between this check and the writes.
    /// On Windows: the folder and every folder above it are owned by the user, SYSTEM,
    /// Administrators or TrustedInstaller; the folder grants no one else the right to change it or
    /// what is in it, or is created in it; no folder above it grants anyone else the right to delete or rename what is in
    /// it, or to take control of it; and none is a symbolic link, junction or other reparse point.
    /// </summary>
    /// <param name="folder">The folder, absolute or relative to the working directory. On Linux and macOS
    /// it may hold no <c>..</c>: after a symbolic link the system takes that as the parent of the link's
    /// target, so the folder checked need not be the one written to. Pass <see cref="Path.GetFullPath(string)"/>'s
    /// result, and write to that same path.</param>
    /// <exception cref="ArgumentException"><paramref name="folder"/> is null or empty or, on Linux and macOS, holds <c>..</c>.</exception>
    /// <exception cref="DirectoryNotFoundException">The folder, or one above it, doesn't exist.</exception>
    /// <exception cref="IOException">The folder, or a folder above it, could be changed by someone else,
    /// or it is a link or reparse point to somewhere else.</exception>
    /// <exception cref="UnauthorizedAccessException">This account may not read the permissions of the folder,
    /// or of one above it.</exception>
    [ExcludeFromCodeCoverage(Justification = "Wires the covered UnixFolderChecks policy to the real file system; exercised by the real-file tests.")]
    public static void VerifyPrivateFolder(string folder) => Verify(folder, isParent: false);

    /// <summary>
    /// Fails unless <paramref name="folder"/>, which must exist, is one a folder to write into can be
    /// created in: it, and every folder above it, passes what <see cref="VerifyPrivateFolder"/> asks of
    /// the folders above its own. So it may be a root-owned sticky folder such as /tmp or, on Linux and
    /// macOS, a link that root or the user owns. Check it before creating anything: creating a folder
    /// follows whatever links are on the way, wherever they lead. Then check the folder created with
    /// VerifyPrivateFolder, since someone else may have been able to create it first.
    /// </summary>
    /// <param name="folder">The existing folder; see <see cref="VerifyPrivateFolder"/>.</param>
    /// <exception cref="ArgumentException"><paramref name="folder"/> is null or empty or, on Linux and macOS, holds <c>..</c>.</exception>
    /// <exception cref="DirectoryNotFoundException">The folder, or one above it, doesn't exist.</exception>
    /// <exception cref="IOException">Someone else could swap what is created in the folder for another.</exception>
    /// <exception cref="UnauthorizedAccessException">This account may not read the permissions of the folder,
    /// or of one above it.</exception>
    [ExcludeFromCodeCoverage(Justification = "As VerifyPrivateFolder.")]
    public static void VerifyParentFolder(string folder) => Verify(folder, isParent: true);

    [ExcludeFromCodeCoverage(Justification = "As VerifyPrivateFolder.")]
    private static void Verify(string folder, bool isParent)
    {
        ArgumentException.ThrowIfNullOrEmpty(folder);
        // GetFullPath removes ".." as text; the system resolves it after following links. (Windows removes it as text too.)
        if (!OperatingSystem.IsWindows() && folder.Split('/').Contains(".."))
            throw new ArgumentException($"'{folder}' holds '..', which the system resolves only after following symbolic links, so the folder checked might not be the one written to. Pass the full path, and write to that same path.", nameof(folder));
        var fullPath = Path.GetFullPath(folder);

        if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
        {
            fullPath = fullPath.Length > 1 ? fullPath.TrimEnd('/') : fullPath;
            if (isParent)
                UnixFolderChecks.VerifyParentFolder(fullPath, UnixNative.EffectiveUserId, UnixNative.GetStatusOrNull, UnixNative.ReadLink);
            else
                UnixFolderChecks.VerifyPrivateFolder(fullPath, UnixNative.EffectiveUserId, UnixNative.GetStatusOrNull, UnixNative.ReadLink);
            return;
        }

        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("A folder to write into can be checked on Windows, Linux and macOS only.");

        if (!Directory.Exists(fullPath))
            throw new DirectoryNotFoundException($"'{fullPath}' does not exist.");

        var folders = new List<string>();
        for (var item = new DirectoryInfo(Path.TrimEndingDirectorySeparator(fullPath)); item is not null; item = item.Parent)
            folders.Insert(0, item.FullName);
        using var identity = WindowsIdentity.GetCurrent();
        WindowsFolderChecks.VerifyPrivateFolder(folders, identity.User!.Value, WindowsSecurityOf,
            item => File.GetAttributes(item).HasFlag(FileAttributes.ReparsePoint),
            DescribeSid, isParent);
    }

    [SupportedOSPlatform("windows")]
    [ExcludeFromCodeCoverage(Justification = "Asks Windows for the account's name; exercised by the Windows-only real-file tests.")]
    private static string DescribeSid(string sid) => WindowsKeyFileChecks.Describe(new SecurityIdentifier(sid));

    // Deny entries can only remove access.
    [SupportedOSPlatform("windows")]
    [ExcludeFromCodeCoverage(Justification = "Reads a real folder; exercised by the Windows-only real-file tests.")]
    private static WindowsFolderSecurity WindowsSecurityOf(string folder)
    {
        var security = new DirectoryInfo(folder).GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
        var grants = security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .Where(rule => rule.AccessControlType == AccessControlType.Allow)
            .Select(rule => new WindowsGrant(rule.IdentityReference.Value, (int)rule.FileSystemRights,
                rule.PropagationFlags.HasFlag(PropagationFlags.InheritOnly)));
        return new WindowsFolderSecurity(security.GetOwner(typeof(SecurityIdentifier))?.Value, [.. grants]);
    }
}
