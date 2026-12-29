using HkdfGuard.Internal;

namespace HkdfGuard.SecureFile;

/// <summary>
/// Decides whether a folder on Linux or macOS is one only this process's user (and root) can
/// change: the folder a writer puts its files in. Resolves the path from <c>/</c> as the kernel
/// would, without following anything it shouldn't:
/// <list type="bullet">
/// <item>The folder itself must be owned by the effective user or root, writable by neither its
/// group nor others, and carry no ACL entry letting anyone else change it.</item>
/// <item>Every folder above it must be owned by root or the effective user and be writable by no
/// one else - unless it is a root-owned sticky folder (/tmp), in which nobody else can rename or
/// remove what the user owns.</item>
/// <item>A symbolic link on the way is followed only if root or the effective user owns it, and
/// its target is then checked in turn (macOS's /var to private/var, say).</item>
/// </list>
/// With every folder on the way changeable only by root and the user, nobody else can swap the
/// folder, or one above it, between this check and the writes that follow it, which are by path.
/// Unlike <see cref="UnixKeyFileChecks"/>, it trusts the effective user: the writer is that user,
/// and what it writes is ciphertext a reader checks again (FilePerSecretCache, through TrustedFile).
/// </summary>
internal static class UnixFolderChecks
{
    /// <summary>Resolves <paramref name="path"/>, checking each component; returns the resolved path.</summary>
    /// <param name="path">An absolute path to a folder that exists.</param>
    /// <param name="effectiveUserId">The writer's user id.</param>
    /// <param name="getStatus">lstat-style status of a path, or null if nothing is there.</param>
    /// <param name="readLink">A symbolic link's stored target.</param>
    /// <exception cref="DirectoryNotFoundException">Nothing is at the path, or a component is missing.</exception>
    /// <exception cref="IOException">A component may be changed by someone else, or the path isn't a folder.</exception>
    internal static string VerifyPrivateFolder(string path, uint effectiveUserId, Func<string, UnixFileStatus?> getStatus,
        Func<string, string?> readLink)
        => Verify(path, effectiveUserId, getStatus, readLink, isParent: false);

    /// <summary>
    /// As <see cref="VerifyPrivateFolder"/>, for a folder another is about to be created in: held to
    /// what a folder above the one written to is, so it may be /tmp, or a link root or the user owns.
    /// </summary>
    internal static string VerifyParentFolder(string path, uint effectiveUserId, Func<string, UnixFileStatus?> getStatus,
        Func<string, string?> readLink)
        => Verify(path, effectiveUserId, getStatus, readLink, isParent: true);

    private static string Verify(string path, uint effectiveUserId, Func<string, UnixFileStatus?> getStatus,
        Func<string, string?> readLink, bool isParent)
    {
        if (!path.StartsWith('/'))
            throw new ArgumentException($"'{path}' is not an absolute path.", nameof(path));

        // The folder named, as opposed to one above it, is never a link: the files would go wherever
        // it points, and whoever could change the link could change where.
        if (!isParent && getStatus(path) is { Type: UnixFileType.SymbolicLink })
            throw Refused(path, "it is a symbolic link; write to the folder itself");

        var pending = new Stack<string>();
        PushComponents(pending, path);
        var resolved = "/";
        var status = getStatus("/") ?? throw new IOException("'/' could not be examined.");
        var linksFollowed = 0;

        while (pending.TryPop(out var name))
        {
            if (name is "" or ".")
                continue;
            if (status.Type != UnixFileType.Directory)
                throw new DirectoryNotFoundException($"'{path}' runs through '{resolved}', which is not a folder.");

            if (name == "..")
            {
                // resolved never contains a symbolic link, so its parent is its lexical parent; the
                // parent was checked on the way down, but is looked at again to know its type.
                resolved = UnixKeyFileChecks.ParentOf(resolved);
                status = getStatus(resolved) ?? throw new DirectoryNotFoundException($"'{resolved}' does not exist.");
                continue;
            }

            // Everything below resolved is in its hands: check it before going in.
            RequireAbove(resolved, status, effectiveUserId, path);

            var candidate = resolved == "/" ? $"/{name}" : $"{resolved}/{name}";
            var next = getStatus(candidate) ?? throw new DirectoryNotFoundException($"'{path}' was not found ('{candidate}' does not exist).");
            if (next.Type == UnixFileType.SymbolicLink)
            {
                if (next.OwnerId != 0 && next.OwnerId != effectiveUserId)
                    throw Refused(path, $"'{candidate}' is a symbolic link owned by uid {next.OwnerId}, and only links owned by root or this user are followed");
                if (++linksFollowed > UnixKeyFileChecks.MaxSymbolicLinks)
                    throw Refused(path, $"it follows more than {UnixKeyFileChecks.MaxSymbolicLinks} symbolic links");

                var target = readLink(candidate) ?? throw Refused(path, $"'{candidate}' could not be read as a symbolic link");
                if (target.StartsWith('/'))
                {
                    resolved = "/";
                    status = getStatus("/") ?? throw new IOException("'/' could not be examined.");
                }
                PushComponents(pending, target);
                continue;
            }

            resolved = candidate;
            status = next;
        }

        if (status.Type != UnixFileType.Directory)
            throw Refused(path, $"it resolves to '{resolved}', which is not a folder");

        if (isParent)
        {
            RequireAbove(resolved, status, effectiveUserId, path);
            return resolved;
        }

        // The folder itself: no sticky-bit allowance, since it is where the files go.
        if (status.OwnerId != 0 && status.OwnerId != effectiveUserId)
            throw Refused(path, $"'{resolved}' is owned by uid {status.OwnerId}, not this user ({effectiveUserId}) or root");
        if ((status.Permissions & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0)
            throw Refused(path, $"'{resolved}' can be written by its group or others, who could replace or remove the files written there (chmod go-w)");
        RequireNoAclGrants(resolved, status, effectiveUserId, path);
        return resolved;
    }

    // A folder above the one written to: changeable only by root and this user, or a root-owned
    // sticky folder, where nobody else can rename or remove the entry this user owns in it.
    private static void RequireAbove(string folder, UnixFileStatus status, uint effectiveUserId, string path)
    {
        if (status.OwnerId != 0 && status.OwnerId != effectiveUserId)
            throw Refused(path, $"'{folder}' is owned by uid {status.OwnerId}, not this user ({effectiveUserId}) or root, so its owner could swap what is below it");

        var sharedSticky = status.OwnerId == 0 && (status.Permissions & UnixFileMode.StickyBit) != 0;
        if (sharedSticky)
            return;
        if ((status.Permissions & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0)
            throw Refused(path, $"'{folder}' can be written by its group or others, who could swap what is below it");
        RequireNoAclGrants(folder, status, effectiveUserId, path);
    }

    private static void RequireNoAclGrants(string folder, UnixFileStatus status, uint effectiveUserId, string path)
    {
        foreach (var grant in status.AclWriteGrants ?? [])
        {
            if (grant.IsGroup || grant == AclWriteGrant.Unknown || (grant.Id != 0 && grant.Id != effectiveUserId))
                throw Refused(path, $"'{folder}' has an access control list entry that lets {grant} change it (remove it with {(OperatingSystem.IsLinux() ? "setfacl -x" : "chmod -a")})");
        }
    }

    private static IOException Refused(string path, string why)
        => new($"'{path}' isn't a folder only this user can change: {why}. Nothing was written.");

    private static void PushComponents(Stack<string> pending, string path)
    {
        var components = path.Split('/');
        for (var i = components.Length - 1; i >= 0; i--)
            pending.Push(components[i]);
    }
}
