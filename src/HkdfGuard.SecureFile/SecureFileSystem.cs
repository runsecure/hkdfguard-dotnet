using System.Diagnostics.CodeAnalysis;
using System.Runtime.Versioning;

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
    /// On Windows: the folder isn't a symbolic link, junction or other reparse point. Its access
    /// control list isn't checked there.
    /// </summary>
    /// <exception cref="DirectoryNotFoundException">The folder, or one above it, doesn't exist.</exception>
    /// <exception cref="IOException">The folder, or a folder above it, could be changed by someone else,
    /// or it is a link or reparse point to somewhere else.</exception>
    [ExcludeFromCodeCoverage(Justification = "Wires the covered UnixFolderChecks policy to the real file system; exercised by the real-file tests.")]
    public static void VerifyPrivateFolder(string folder)
    {
        ArgumentException.ThrowIfNullOrEmpty(folder);
        var fullPath = Path.GetFullPath(folder);

        if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
        {
            UnixFolderChecks.VerifyPrivateFolder(fullPath.Length > 1 ? fullPath.TrimEnd('/') : fullPath, UnixNative.EffectiveUserId,
                UnixNative.GetStatusOrNull, UnixNative.ReadLink);
            return;
        }

        var info = new DirectoryInfo(fullPath);
        if (!info.Exists)
            throw new DirectoryNotFoundException($"'{fullPath}' does not exist.");
        if (info.LinkTarget is not null || info.Attributes.HasFlag(FileAttributes.ReparsePoint))
            throw new IOException($"'{fullPath}' is a symbolic link, junction or other reparse point: nothing was written. Write to the folder itself.");
    }
}
