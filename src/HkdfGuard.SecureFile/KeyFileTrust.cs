namespace HkdfGuard.SecureFile;

/// <summary>
/// Who, besides the operating system's administrators, <see cref="TrustedFile"/> trusts to have
/// written a file it reads. The file and every folder above it must be owned by a trusted
/// principal, and no one else may write, replace, rename or re-permission any of them: whoever can
/// replace a secret file or certificate chooses what the application reads.
/// <para>
/// Always trusted: SYSTEM, Administrators and TrustedInstaller on Windows; root on Linux and
/// macOS. <see cref="AdministratorsOnly"/> trusts no one else, which is the default. Add the
/// account or group your deployment writes these files as - never the account the application
/// runs as, unless it is a developer machine: an application that can rewrite its own files can be
/// made to roll back to an older one.
/// </para>
/// </summary>
public sealed class KeyFileTrust
{
    /// <summary>Trusts only the operating system's administrators. The default.</summary>
    public static KeyFileTrust AdministratorsOnly { get; } = new();

    /// <summary>
    /// Windows security identifiers (SIDs, such as a deployers group's "S-1-5-21-...-1005") that
    /// may also own, and hold write rights on, a key file and the folders above it. Groups that take
    /// in everyone or every account of a kind are refused when a key file is read: Everyone,
    /// Authenticated Users, Users, Guests, Anonymous, Local account, This Organization, the logon-type
    /// groups (Interactive, Remote Interactive, Network, Batch, Service), and any domain's Domain
    /// Users, Domain Guests and Domain Computers.
    /// </summary>
    public IReadOnlyList<string> WindowsPrincipals { get; init; } = [];

    /// <summary>Linux and macOS user ids that may also own a key file, the directories above it, and the symbolic links on its path.</summary>
    public IReadOnlyList<uint> UnixUserIds { get; init; } = [];

    /// <summary>
    /// Linux and macOS group ids whose members may write a key file or a directory above it: a
    /// group-writable file or directory is refused unless its group is listed. Writable by others
    /// is refused whatever is listed.
    /// </summary>
    public IReadOnlyList<uint> UnixGroupIds { get; init; } = [];
}
