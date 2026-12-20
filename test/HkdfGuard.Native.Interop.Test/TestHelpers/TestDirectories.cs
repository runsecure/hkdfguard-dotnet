using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using HkdfGuard.Native.Interop.Internal;

namespace HkdfGuard.Native.Interop.Test.TestHelpers;

/// <summary>
/// Folders for key files and protected-secret files the native library reads or hkdfguard
/// writes. Each platform's library refuses some locations a plain temporary folder can be in:
/// <list type="bullet">
/// <item>Windows refuses an 8.3 short name anywhere in a path, and can hand out %TEMP% in short form
/// (for example C:\Users\RUNNER~1\... on GitHub-hosted runners), so there the folder's long path is
/// used.</item>
/// <item>Linux reads key files only beneath the policy's key file roots (HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS,
/// -40; by default /etc/hkdfguard/keys and /var/lib/hkdfguard/keys), and refuses
/// (HKDFGUARD_ERR_FILE_UNTRUSTED, -39) one with any group- or other-writable directory above it. There
/// the folders are private (0700) ones inside <see cref="LinuxKeyRoot"/>/&lt;user&gt;-tests, which
/// scripts/provision-linux-test-key.sh creates, owned by the test account. A test that needs one is
/// skipped, with <see cref="KeyFileDirectorySkipReason"/>, when it is missing or untrusted - never
/// passed.</item>
/// <item>macOS reads key files only beneath the policy's KeyFileRoots (-40 otherwise): by default
/// /Library/Application Support/HkdfGuard/keys, which only root may write in, and, in development
/// mode (no policy installed), the account's ~/.hkdfguard. There the folders are private (0700)
/// ones inside ~/.hkdfguard/<see cref="MacOsTestFolderName"/>, created on first use; "~" is the
/// account's home from the user database, as the library reads it. A Mac with a policy installed
/// must list ~/.hkdfguard in KeyFileRoots for these tests, or they fail with FileOutsideRoots.
/// The plain temporary folder is outside every root, so it is what
/// <see cref="CreateDirectoryOutsideKeyRoots"/> uses there.</item>
/// </list>
/// </summary>
internal static partial class TestDirectories
{
    /// <summary>A default key file root of the Linux library, which its packages create.</summary>
    internal const string LinuxKeyRoot = "/var/lib/hkdfguard/keys";

    private const string LinuxOutsideRootName = "hkdfguard-tests";

    /// <summary>The macOS library's development key file root, under the account's home.</summary>
    internal const string MacOsKeyRootUnderHome = ".hkdfguard";

    /// <summary>The folder inside <see cref="MacOsKeyRootUnderHome"/> that holds the tests' key file folders.</summary>
    internal const string MacOsTestFolderName = "dotnet-tests";

    private const UnixFileMode PrivateDirectoryMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;

    [SupportedOSPlatform("linux")]
    private static readonly Lazy<(string? Root, string? SkipReason)> LinuxRoot = new(ResolveLinuxRoot);

    [SupportedOSPlatform("linux")]
    private static readonly Lazy<(string? Root, string? SkipReason)> LinuxOutsideRoot = new(ResolveLinuxOutsideRoot);

    [SupportedOSPlatform("macos")]
    private static readonly Lazy<string> MacOsTestFolder = new(ResolveMacOsTestFolder);

    /// <summary>
    /// Why a test that needs <see cref="CreateKeyFileDirectory"/> can't run here, or null when it
    /// can. Only ever non-null on Linux.
    /// </summary>
    public static string? KeyFileDirectorySkipReason => OperatingSystem.IsLinux() ? LinuxRoot.Value.SkipReason : null;

    /// <summary>
    /// Why <see cref="CreateDirectoryOutsideKeyRoots"/> can't be used here, or null when it can.
    /// Non-null everywhere but Linux and macOS.
    /// </summary>
    public static string? OutsideKeyRootsSkipReason
        => OperatingSystem.IsLinux() ? LinuxOutsideRoot.Value.SkipReason
            : OperatingSystem.IsMacOS() ? null
            : "The key file root tests run on Linux and macOS.";

    /// <summary>
    /// Writes a key file the way hkdfguard wrap does: readable and writable by its owner only
    /// (0600), whatever the process's umask, replacing any existing file's contents and mode. The
    /// Linux library refuses (-39) a key file another account could rewrite, and an Ubuntu desktop
    /// session's umask of 002 would otherwise leave a .NET-written file group-writable.
    /// </summary>
    public static async Task WriteKeyFileAsync(string path, ReadOnlyMemory<byte> contents)
    {
        var options = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = OwnerOnlyFileMode;

        await using (var stream = new FileStream(path, options))
            await stream.WriteAsync(contents);

        // UnixCreateMode applies only when the file is created; an existing one keeps its mode.
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(path, OwnerOnlyFileMode);
    }

    private const UnixFileMode OwnerOnlyFileMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;

    /// <summary>A new, empty folder the native library will read key files from on this platform.</summary>
    public static string CreateKeyFileDirectory(string prefix)
    {
        if (OperatingSystem.IsLinux())
            return CreateLinuxPrivateDirectory(prefix);
        if (OperatingSystem.IsMacOS())
            return CreatePrivateDirectory(MacOsTestFolder.Value, prefix);

        var path = Directory.CreateTempSubdirectory(prefix).FullName;
        if (!OperatingSystem.IsWindows())
            return path;

        var buffer = new char[32_767];
        var length = GetLongPathNameW(path, buffer, buffer.Length);
        return length > 0 && length < buffer.Length ? new string(buffer, 0, (int)length) : path;
    }

    /// <summary>
    /// A new, empty, trusted folder that is not beneath any default key file root: a key file in it
    /// is refused with FILE_OUTSIDE_ROOTS (-40) by a library that enforces roots. Linux and macOS
    /// (there, the account's own temporary folder).
    /// </summary>
    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("macos")]
    public static string CreateDirectoryOutsideKeyRoots(string prefix)
    {
        if (OperatingSystem.IsLinux())
            return CreateLinuxPrivateDirectory(prefix, LinuxOutsideRoot.Value, nameof(OutsideKeyRootsSkipReason));

        return Directory.CreateTempSubdirectory(prefix).FullName;
    }

    /// <summary>
    /// ~/.hkdfguard/<see cref="MacOsTestFolderName"/>, each missing level created 0700 - the
    /// library refuses a key file with a group- or other-writable folder above it.
    /// </summary>
    [SupportedOSPlatform("macos")]
    private static string ResolveMacOsTestFolder()
    {
        var home = MacOsNative.GetAccountHomeDirectory()
                   ?? throw new InvalidOperationException("This account has no home directory in the user database, so it has no ~/.hkdfguard key file root.");

        var folder = home;
        foreach (var part in new[] { MacOsKeyRootUnderHome, MacOsTestFolderName })
        {
            folder = Path.Combine(folder, part);
            if (!Directory.Exists(folder))
                Directory.CreateDirectory(folder, PrivateDirectoryMode);
        }

        return folder;
    }

    /// <summary>A new private (0700) folder, whatever the umask, inside <paramref name="parent"/>.</summary>
    [UnsupportedOSPlatform("windows")]
    private static string CreatePrivateDirectory(string parent, string prefix)
    {
        var path = Path.Combine(parent, prefix + Path.GetRandomFileName().Replace(".", string.Empty, StringComparison.Ordinal));
        Directory.CreateDirectory(path, PrivateDirectoryMode);
        File.SetUnixFileMode(path, PrivateDirectoryMode);
        return path;
    }

    [SupportedOSPlatform("linux")]
    private static string CreateLinuxPrivateDirectory(string prefix)
        => CreateLinuxPrivateDirectory(prefix, LinuxRoot.Value, nameof(KeyFileDirectorySkipReason));

    [SupportedOSPlatform("linux")]
    private static string CreateLinuxPrivateDirectory(string prefix, (string? Root, string? SkipReason) resolved, string gate)
    {
        var (root, skipReason) = resolved;
        if (root is null)
            throw new InvalidOperationException($"No trusted folder for key files: {skipReason} Gate the test on {gate}.");

        var path = Path.Combine(root, prefix + Path.GetRandomFileName().Replace(".", string.Empty, StringComparison.Ordinal));
        Directory.CreateDirectory(path, PrivateDirectoryMode);
        File.SetUnixFileMode(path, PrivateDirectoryMode); // whatever the umask

        if (UntrustedDirectoryInChain(path) is { } problem)
            throw new InvalidOperationException($"'{path}' is not a trusted key file folder: {problem}");
        return path;
    }

    /// <summary>
    /// The Linux library's rule for the folders above a key file: why <paramref name="directory"/>
    /// or any directory up its chain to / isn't trusted, or null when they all are. Each must be a
    /// real directory (not a symbolic link), owned by root or this user, and neither group- nor
    /// other-writable - with no exception for the sticky bit.
    /// </summary>
    [SupportedOSPlatform("linux")]
    internal static string? UntrustedDirectoryInChain(string directory)
    {
        if (!Path.IsPathFullyQualified(directory))
            return $"'{directory}' is not an absolute path.";

        var user = geteuid();
        for (var current = Path.TrimEndingDirectorySeparator(directory); current is not null; current = Path.GetDirectoryName(current))
        {
            UnixFileStatus? status;
            try
            {
                status = LinuxNative.GetStatusOrNull(current);
            }
            catch (IOException ex)
            {
                return ex.Message;
            }

            if (status is not { } s)
                return $"'{current}' does not exist.";
            if (s.Type != UnixFileType.Directory)
                return $"'{current}' is {(s.Type == UnixFileType.SymbolicLink ? "a symbolic link" : "not a directory")}.";
            if (s.OwnerId != 0 && s.OwnerId != user)
                return $"'{current}' is owned by uid {s.OwnerId}, neither root nor this user (uid {user}).";
            if ((s.Permissions & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0)
                return $"'{current}' is group- or other-writable (mode {Convert.ToString((int)s.Permissions & 0xFFF, 8)}).";
        }

        return null;
    }

    /// <summary>
    /// The folder this process's key file folders go in: <see cref="LinuxKeyRoot"/>/&lt;user&gt;-tests,
    /// which must already exist (root creates it: only root may write in a key file root), owned
    /// by this user, and pass the library's rule all the way up.
    /// </summary>
    [SupportedOSPlatform("linux")]
    private static (string? Root, string? SkipReason) ResolveLinuxRoot()
    {
        var root = Path.Combine(LinuxKeyRoot, Environment.UserName + "-tests");
        const string Remedy = "run sudo scripts/provision-linux-test-key.sh from the account that runs the tests";

        if (LinuxNative.GetStatusOrNull(root) is not { } status)
            return (null, $"'{root}' does not exist: the Linux library reads key files only beneath its key file roots; {Remedy}.");
        if (status.OwnerId != geteuid())
            return (null, $"'{root}' is owned by uid {status.OwnerId}, not this user (uid {geteuid()}); {Remedy}.");
        if (UntrustedDirectoryInChain(root) is { } problem)
            return (null, $"{problem.TrimEnd('.')}; {Remedy}.");

        return (root, null);
    }

    /// <summary>
    /// A trusted folder outside every default key file root, for the test that a key file there is
    /// refused: $XDG_RUNTIME_DIR/hkdfguard-tests when $XDG_RUNTIME_DIR is set and trusted,
    /// otherwise ~/.cache/hkdfguard-tests, otherwise ~/.hkdfguard-tests - each missing directory
    /// created 0700, and used only if every directory up its chain passes the library's rule.
    /// </summary>
    [SupportedOSPlatform("linux")]
    private static (string? Root, string? SkipReason) ResolveLinuxOutsideRoot()
    {
        var rejected = new List<string>();

        foreach (var (variable, relative) in new[]
                 {
                     ("XDG_RUNTIME_DIR", LinuxOutsideRootName),
                     ("HOME", Path.Combine(".cache", LinuxOutsideRootName)),
                     ("HOME", "." + LinuxOutsideRootName),
                 })
        {
            if (Environment.GetEnvironmentVariable(variable) is not { Length: > 0 } value)
            {
                rejected.Add($"${variable} is not set");
                continue;
            }

            if (RealPath(value) is not { } resolved)
            {
                rejected.Add($"${variable} ('{value}') does not resolve to a directory");
                continue;
            }

            // Its own chain first, so nothing is created under a location that can't be used.
            if (UntrustedDirectoryInChain(resolved) is { } problem)
            {
                rejected.Add($"${variable}: {problem}");
                continue;
            }

            var root = Path.Combine(resolved, relative);
            try
            {
                // One level at a time: Directory.CreateDirectory gives missing parents the umask's
                // mode, not the one asked for.
                var current = resolved;
                foreach (var part in relative.Split('/'))
                {
                    current = Path.Combine(current, part);
                    if (!Directory.Exists(current))
                        Directory.CreateDirectory(current, PrivateDirectoryMode);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                rejected.Add($"'{root}' could not be created: {ex.Message}");
                continue;
            }

            if (UntrustedDirectoryInChain(root) is { } rootProblem)
            {
                rejected.Add(rootProblem);
                continue;
            }

            return (root, null);
        }

        return (null, "No private folder outside the key file roots was found: "
                      + string.Join("; ", rejected.Select(r => r.TrimEnd('.')).Distinct()) + ".");
    }

    [SupportedOSPlatform("linux")]
    private static string? RealPath(string path)
    {
        var resolved = realpath(path, IntPtr.Zero);
        if (resolved == IntPtr.Zero)
            return null;
        try
        {
            return Marshal.PtrToStringUTF8(resolved);
        }
        finally
        {
            free(resolved);
        }
    }

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial uint GetLongPathNameW(string shortPath, [Out] char[] longPath, int bufferLength);

    [LibraryImport("libc.so.6")]
    private static partial uint geteuid();

    [LibraryImport("libc.so.6", StringMarshalling = StringMarshalling.Utf8)]
    private static partial IntPtr realpath(string path, IntPtr resolvedPath);

    [LibraryImport("libc.so.6")]
    private static partial void free(IntPtr pointer);
}
