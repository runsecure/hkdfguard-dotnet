using System.Diagnostics.CodeAnalysis;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using HkdfGuard.Abstractions;

namespace HkdfGuard.SecureFile;

/// <summary>
/// Reads a file only after its location passes the platform's checks (WindowsKeyFileChecks,
/// UnixKeyFileChecks) - symbolic-link, ownership and permission checks - with no rules about its
/// contents: for secret files, certificates and anything else that must come from where only the
/// operating system's administrators and <see cref="KeyFileTrust"/> principals could have put it. What the
/// contents must look like is the caller's to check.
/// <para>
/// The caller says how large the file may be. At most one byte past that is read, whatever the
/// file reports as its length, so a wrong path (a log, a device) can't make it read without end;
/// the buffer is allocated at that size up front, so keep it close to the largest file expected.
/// </para>
/// <para>
/// Keep trusted files on a local disk. A network file system (NFS, SMB, a virtual machine's shared
/// folder) or a FUSE mount reports owners and modes its server or daemon chooses, so on Linux and
/// macOS a file on one is refused - unless, for FUSE, root or a trusted user mounted it - as is one on a
/// macOS volume that ignores ownership or that an ordinary user mounted. Windows refuses anything but
/// a local fixed drive. A read takes no lock on Unix, so no other reader of the file can stop it
/// being read.
/// </para>
/// <para>
/// On Windows it can: any account that may read a trusted file may also open it with no sharing,
/// and every read then fails with a sharing violation until that account lets go. The checks look
/// at who may write the file, not who may read it, and Windows offers no way to stop this. Give
/// read access to trusted files to the service account and administrators only. A read that meets
/// a sharing violation tries again a few times within about a third of a second, which rides out a
/// backup or a virus scan, not an account holding the file on purpose.
/// </para>
/// </summary>
public static class TrustedFile
{
    /// <summary>
    /// Reads the file at <paramref name="path"/>, refusing it unless only the operating system's
    /// administrators and <paramref name="trust"/> could have written or replaced it, or if it is
    /// longer than <paramref name="maxBytes"/>. For contents that are not themselves secret - a
    /// value encrypted elsewhere, a public certificate; use the overload that takes a parser for
    /// anything that is.
    /// </summary>
    /// <param name="path">The file's path, absolute or relative to the working directory.</param>
    /// <param name="trust">Who besides administrators is trusted; <see cref="KeyFileTrust.AdministratorsOnly"/> for no one.</param>
    /// <param name="maxBytes">The longest file accepted.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    /// <returns>The file's contents, which may be empty.</returns>
    /// <exception cref="FileNotFoundException">The file doesn't exist.</exception>
    /// <exception cref="UnauthorizedAccessException">This account may not read it, or its location isn't trusted.</exception>
    /// <exception cref="InvalidDataException">It is longer than <paramref name="maxBytes"/>.</exception>
    /// <exception cref="IOException">It can't be read, or another process has it open for writing (on Windows, or holds it open with no sharing: see the remarks on <see cref="TrustedFile"/>).</exception>
    /// <exception cref="ArgumentException"><paramref name="path"/> is empty, or <paramref name="trust"/> names a principal that can't be trusted.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="maxBytes"/> isn't positive, or is too large for one array.</exception>
    /// <exception cref="PlatformNotSupportedException">Not Windows, Linux or an Apple silicon Mac.</exception>
    public static async ValueTask<byte[]> ReadAsync(string path, KeyFileTrust trust, int maxBytes, CancellationToken cancellationToken = default)
    {
        ValidateArguments(path, trust, maxBytes);
        await using var stream = OpenTrusted(path, trust);
        return await ReadContentsAsync(stream, path, maxBytes, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Reads the file at <paramref name="path"/> as <see cref="ReadAsync(string, KeyFileTrust, int, CancellationToken)"/>
    /// does, into pinned memory, and hands the contents to <paramref name="parse"/> - for contents
    /// that are themselves secret, such as a PFX or a PEM private key. The buffer is zeroed once
    /// parse returns or throws, so parse must not keep the span, and should zero any copy it makes.
    /// </summary>
    /// <param name="path">The file's path, absolute or relative to the working directory.</param>
    /// <param name="trust">Who besides administrators is trusted; <see cref="KeyFileTrust.AdministratorsOnly"/> for no one.</param>
    /// <param name="maxBytes">The longest file accepted.</param>
    /// <param name="parse">Turns the contents, which may be empty, into the result.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    /// <returns>What <paramref name="parse"/> returned.</returns>
    /// <exception cref="FileNotFoundException">The file doesn't exist.</exception>
    /// <exception cref="UnauthorizedAccessException">This account may not read it, or its location isn't trusted.</exception>
    /// <exception cref="InvalidDataException">It is longer than <paramref name="maxBytes"/>.</exception>
    /// <exception cref="IOException">It can't be read, or another process has it open for writing (on Windows, or holds it open with no sharing: see the remarks on <see cref="TrustedFile"/>).</exception>
    /// <exception cref="ArgumentNullException"><paramref name="parse"/> is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="path"/> is empty, or <paramref name="trust"/> names a principal that can't be trusted.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="maxBytes"/> isn't positive, or is too large for one array.</exception>
    /// <exception cref="PlatformNotSupportedException">Not Windows, Linux or an Apple silicon Mac.</exception>
    public static async ValueTask<T> ReadAsync<T>(string path, KeyFileTrust trust, int maxBytes, Func<ReadOnlySpan<byte>, T> parse,
        CancellationToken cancellationToken = default)
    {
        ValidateArguments(path, trust, maxBytes);
        ArgumentNullException.ThrowIfNull(parse);
        await using var stream = OpenTrusted(path, trust);
        return await ReadContentsAsync(stream, path, maxBytes, parse, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Reads the file as <see cref="ReadAsync(string, KeyFileTrust, int, CancellationToken)"/>
    /// does, synchronously: for a caller that can't await, such as a constructor.
    /// </summary>
    /// <param name="path">The file's path, absolute or relative to the working directory.</param>
    /// <param name="trust">Who besides administrators is trusted; <see cref="KeyFileTrust.AdministratorsOnly"/> for no one.</param>
    /// <param name="maxBytes">The longest file accepted.</param>
    /// <returns>The file's contents, which may be empty.</returns>
    /// <exception cref="FileNotFoundException">The file doesn't exist.</exception>
    /// <exception cref="UnauthorizedAccessException">This account may not read it, or its location isn't trusted.</exception>
    /// <exception cref="InvalidDataException">It is longer than <paramref name="maxBytes"/>.</exception>
    /// <exception cref="IOException">It can't be read, or another process has it open for writing (on Windows, or holds it open with no sharing: see the remarks on <see cref="TrustedFile"/>).</exception>
    /// <exception cref="ArgumentException"><paramref name="path"/> is empty, or <paramref name="trust"/> names a principal that can't be trusted.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="maxBytes"/> isn't positive, or is too large for one array.</exception>
    /// <exception cref="PlatformNotSupportedException">Not Windows, Linux or an Apple silicon Mac.</exception>
    public static byte[] Read(string path, KeyFileTrust trust, int maxBytes)
    {
        ValidateArguments(path, trust, maxBytes);
        using var stream = OpenTrusted(path, trust);
        var buffer = new byte[maxBytes + 1];
        try
        {
            return buffer[..ReadBounded(stream, buffer, path)];
        }
        finally
        {
            ArrayUtility.ZeroMemory(buffer);
        }
    }

    /// <summary>
    /// Reads the file as <see cref="ReadAsync{T}(string, KeyFileTrust, int, Func{ReadOnlySpan{byte}, T}, CancellationToken)"/>
    /// does, synchronously: into pinned memory, zeroed once <paramref name="parse"/> returns or throws.
    /// </summary>
    /// <param name="path">The file's path, absolute or relative to the working directory.</param>
    /// <param name="trust">Who besides administrators is trusted; <see cref="KeyFileTrust.AdministratorsOnly"/> for no one.</param>
    /// <param name="maxBytes">The longest file accepted.</param>
    /// <param name="parse">Turns the contents, which may be empty, into the result.</param>
    /// <returns>What <paramref name="parse"/> returned.</returns>
    /// <exception cref="FileNotFoundException">The file doesn't exist.</exception>
    /// <exception cref="UnauthorizedAccessException">This account may not read it, or its location isn't trusted.</exception>
    /// <exception cref="InvalidDataException">It is longer than <paramref name="maxBytes"/>.</exception>
    /// <exception cref="IOException">It can't be read, or another process has it open for writing (on Windows, or holds it open with no sharing: see the remarks on <see cref="TrustedFile"/>).</exception>
    /// <exception cref="ArgumentNullException"><paramref name="parse"/> is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="path"/> is empty, or <paramref name="trust"/> names a principal that can't be trusted.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="maxBytes"/> isn't positive, or is too large for one array.</exception>
    /// <exception cref="PlatformNotSupportedException">Not Windows, Linux or an Apple silicon Mac.</exception>
    public static T Read<T>(string path, KeyFileTrust trust, int maxBytes, Func<ReadOnlySpan<byte>, T> parse)
    {
        ValidateArguments(path, trust, maxBytes);
        ArgumentNullException.ThrowIfNull(parse);
        using var stream = OpenTrusted(path, trust);
        // Pinned, so the GC never leaves a copy of what may be a private key behind.
        var buffer = ArrayUtility.AllocatePinned<byte>(maxBytes + 1);
        try
        {
            return parse(buffer.AsSpan(0, ReadBounded(stream, buffer, path)));
        }
        finally
        {
            ArrayUtility.ZeroMemory(buffer);
        }
    }

    /// <summary>
    /// Refuses the unix domain socket at <paramref name="path"/> unless only the operating system's
    /// administrators and <paramref name="trust"/> could have put it there: for a client about to send
    /// a secret to whoever listens on it. On Linux and macOS it, and every folder above it, passes the
    /// checks a trusted file does, but that anyone may be allowed to write to - connect to - the
    /// socket itself. On Windows every folder above it does, so nobody else can have created or
    /// replaced it.
    /// </summary>
    /// <param name="path">The socket's absolute path.</param>
    /// <param name="trust">Who besides administrators is trusted; <see cref="KeyFileTrust.AdministratorsOnly"/> for no one.</param>
    /// <returns>The path to connect to, with every symbolic link followed.</returns>
    /// <exception cref="FileNotFoundException">Nothing is there.</exception>
    /// <exception cref="UnauthorizedAccessException">Its location isn't trusted, or it isn't a socket.</exception>
    /// <exception cref="ArgumentException"><paramref name="path"/> is empty or not absolute, or <paramref name="trust"/> names a principal that can't be trusted.</exception>
    /// <exception cref="PlatformNotSupportedException">Not Windows, Linux or an Apple silicon Mac.</exception>
    [ExcludeFromCodeCoverage(Justification = "Dispatches to one platform's covered policy; exercised by the real-file tests.")]
    public static string VerifySocket(string path, KeyFileTrust trust)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        ArgumentNullException.ThrowIfNull(trust);
        if (OperatingSystem.IsWindows())
        {
            WindowsKeyFileChecks.VerifyNotRemote(path, Environment.CurrentDirectory);
            var fullPath = Path.GetFullPath(path);
            WindowsKeyFileChecks.VerifyPathForm(fullPath, new DriveInfo(Path.GetPathRoot(fullPath)!).DriveType);
            var trusted = WindowsKeyFileChecks.TrustedPrincipals(trust);
            try
            {
                VerifyWindowsFolders(fullPath, trusted);
                _ = File.GetAttributes(fullPath); // throws if nothing is there
            }
            catch (DirectoryNotFoundException e)
            {
                // A missing folder is a missing socket, as it is on Linux and macOS.
                throw new FileNotFoundException($"'{fullPath}' was not found.", fullPath, e);
            }

            return fullPath;
        }

        if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
            return UnixKeyFileChecks.ResolveTrusted(path, trust, UnixNative.GetStatusOrNull, UnixNative.ReadLink, UnixFileType.Socket);

        throw new PlatformNotSupportedException("Trusted sockets are checked on Windows, Linux and macOS only.");
    }

    // Every folder above fullPath: changeable only by trusted, and not a link or junction.
    [SupportedOSPlatform("windows")]
    [ExcludeFromCodeCoverage(Justification = "Wires the covered WindowsKeyFileChecks policy to real folders; exercised by the Windows-only real-file tests.")]
    private static void VerifyWindowsFolders(string fullPath, System.Security.Principal.SecurityIdentifier[] trusted)
    {
        for (var folder = new FileInfo(fullPath).Directory; folder is not null; folder = folder.Parent)
        {
            var security = folder.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
            if (folder.Parent is null)
            {
                WindowsKeyFileChecks.VerifyTrustedOnly(security, fullPath, folder.FullName, WindowsKeyFileChecks.GuardedRootRights, trusted);
                break;
            }

            WindowsKeyFileChecks.VerifyNotReparsePoint(folder.Attributes, fullPath, folder.FullName);
            WindowsKeyFileChecks.VerifyTrustedOnly(security, fullPath, folder.FullName, WindowsKeyFileChecks.GuardedRights, trusted);
        }
    }

    /// <summary>
    /// Opens <paramref name="path"/> for reading once the platform's checks have passed, refusing
    /// it if another process has it open for writing; while it's open, no one can open it for writing.
    /// </summary>
    /// <exception cref="FileNotFoundException">The file doesn't exist.</exception>
    /// <exception cref="UnauthorizedAccessException">This account may not read it, or its location isn't trusted.</exception>
    /// <exception cref="IOException">Another process has it open for writing, or on Windows holds it open with no sharing.</exception>
    /// <exception cref="ArgumentException"><paramref name="trust"/> names a principal that can't be trusted.</exception>
    /// <exception cref="PlatformNotSupportedException">Not Windows, Linux or an Apple silicon Mac.</exception>
    [ExcludeFromCodeCoverage(Justification = "Dispatches to one platform's wiring; each is exercised by the real-file tests on its own platform.")]
    internal static FileStream OpenTrusted(string path, KeyFileTrust trust)
    {
        if (OperatingSystem.IsWindows())
            return OpenWindows(path, trust);
        if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
            return OpenUnix(path, trust);

        throw new PlatformNotSupportedException("Trusted files are read on Windows, Linux and macOS only.");
    }

    /// <summary>
    /// Reads at most one byte past <paramref name="maxBytes"/> from <paramref name="stream"/>,
    /// refusing a longer file, and returns what was read. The read buffer is zeroed.
    /// </summary>
    /// <exception cref="InvalidDataException">The contents are longer than maxBytes.</exception>
    internal static async ValueTask<byte[]> ReadContentsAsync(Stream stream, string path, int maxBytes, CancellationToken cancellationToken)
    {
        var buffer = new byte[maxBytes + 1];
        try
        {
            var total = await ReadBoundedAsync(stream, buffer, path, cancellationToken).ConfigureAwait(false);
            return buffer[..total];
        }
        finally
        {
            ArrayUtility.ZeroMemory(buffer);
        }
    }

    /// <summary>
    /// Reads as <see cref="ReadContentsAsync(Stream, string, int, CancellationToken)"/> does, into
    /// a pinned buffer, and returns what <paramref name="parse"/> makes of it; the buffer is zeroed
    /// whether parse returns or throws.
    /// </summary>
    /// <exception cref="InvalidDataException">The contents are longer than maxBytes.</exception>
    internal static async ValueTask<T> ReadContentsAsync<T>(Stream stream, string path, int maxBytes, Func<ReadOnlySpan<byte>, T> parse,
        CancellationToken cancellationToken)
    {
        // Pinned, so the GC never leaves a copy of what may be a private key behind.
        var buffer = ArrayUtility.AllocatePinned<byte>(maxBytes + 1);
        try
        {
            var total = await ReadBoundedAsync(stream, buffer, path, cancellationToken).ConfigureAwait(false);
            return parse(buffer.AsSpan(0, total));
        }
        finally
        {
            ArrayUtility.ZeroMemory(buffer);
        }
    }

    private static void ValidateArguments(string path, KeyFileTrust trust, int maxBytes)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        ArgumentNullException.ThrowIfNull(trust);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxBytes);
        ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual(maxBytes, Array.MaxLength);
    }

    // Fills buffer as far as the stream goes; buffer is one byte longer than the longest file
    // accepted, so filling it means the file is too long.
    private static async ValueTask<int> ReadBoundedAsync(Stream stream, Memory<byte> buffer, string path, CancellationToken cancellationToken)
    {
        var total = 0;
        int read;
        while (total < buffer.Length
               && (read = await stream.ReadAsync(buffer[total..], cancellationToken).ConfigureAwait(false)) > 0)
            total += read;

        if (total == buffer.Length)
            throw new InvalidDataException($"'{path}' is larger than {buffer.Length - 1} bytes, the most it may be.");
        return total;
    }

    // ReadBoundedAsync, synchronously.
    private static int ReadBounded(Stream stream, Span<byte> buffer, string path)
    {
        var total = 0;
        int read;
        while (total < buffer.Length && (read = stream.Read(buffer[total..])) > 0)
            total += read;

        if (total == buffer.Length)
            throw new InvalidDataException($"'{path}' is larger than {buffer.Length - 1} bytes, the most it may be.");
        return total;
    }

    [SupportedOSPlatform("windows")]
    [ExcludeFromCodeCoverage(Justification = "Wires the covered WindowsKeyFileChecks policy to real files; exercised by the Windows-only real-file tests.")]
    private static FileStream OpenWindows(string path, KeyFileTrust trust)
    {
        var trusted = WindowsKeyFileChecks.TrustedPrincipals(trust);
        WindowsKeyFileChecks.VerifyNotRemote(path, Environment.CurrentDirectory);
        var fullPath = Path.GetFullPath(path);
        WindowsKeyFileChecks.VerifyPathForm(fullPath,
            fullPath.StartsWith(@"\\", StringComparison.Ordinal) ? DriveType.Network : new DriveInfo(Path.GetPathRoot(fullPath)!).DriveType);

        var stream = Open(fullPath);
        try
        {
            WindowsKeyFileChecks.VerifyFinalPath(fullPath, WindowsNative.GetFinalPath(stream.SafeFileHandle));

            // The file through its own handle; the folders by path, which the final-path check ties to
            // the folders it was opened through, and which no untrusted principal can then change.
            WindowsKeyFileChecks.VerifyTrustedOnly(stream.GetAccessControl(), fullPath, fullPath, WindowsKeyFileChecks.GuardedRights, trusted);
            VerifyWindowsFolders(fullPath, trusted);
            return stream;
        }
        catch
        {
            stream.Dispose();
            throw;
        }
    }

    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("macos")]
    [ExcludeFromCodeCoverage(Justification = "Wires the covered UnixKeyFileChecks policy to real files; exercised by the Unix-only real-file tests.")]
    private static FileStream OpenUnix(string path, KeyFileTrust trust)
    {
        // The working directory is already a resolved path; ResolveTrusted handles ".." itself.
        var absolute = path.StartsWith('/') ? path : Path.Join(Directory.GetCurrentDirectory(), path);
        var resolved = UnixKeyFileChecks.ResolveTrusted(absolute, trust, UnixNative.GetStatusOrNull, UnixNative.ReadLink);
        // Through open(2), not FileStream's own open, which takes a shared flock that any reader
        // holding an exclusive one would make fail. Sharing is only advisory on Unix in any case:
        // only the principals the path checks trust can write the file.
        var handle = UnixNative.OpenForReading(resolved);
        try
        {
            // Unbuffered: reads go straight into the caller's buffer, which it zeroes, rather than
            // through one of the stream's own, which nothing does.
            return new FileStream(handle, FileAccess.Read, bufferSize: 0);
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    // FileShare.Read: refused if another process has it open for writing, and no one can open it
    // for writing while it's read.
    private static FileStream Open(string path) => OpenRetrying(() => new FileStream(path, new FileStreamOptions
    {
        Mode = FileMode.Open,
        Access = FileAccess.Read,
        Share = FileShare.Read,
        // Unbuffered: see OpenUnix.
        BufferSize = 0,
        Options = FileOptions.Asynchronous | FileOptions.SequentialScan,
    }), Thread.Sleep);

    /// <summary>The waits between tries when the open meets a sharing violation: 360 ms in all.</summary>
    internal static readonly TimeSpan[] SharingRetryDelays =
        [TimeSpan.FromMilliseconds(10), TimeSpan.FromMilliseconds(50), TimeSpan.FromMilliseconds(100), TimeSpan.FromMilliseconds(200)];

    /// <summary>
    /// Runs <paramref name="open"/>, trying again after each of <see cref="SharingRetryDelays"/> while
    /// it fails with a Windows sharing violation (another process has the file open in a way that
    /// excludes this one); the last failure, and any other exception, is thrown as it is.
    /// </summary>
    internal static FileStream OpenRetrying(Func<FileStream> open, Action<TimeSpan> wait)
    {
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                return open();
            }
            catch (IOException e) when (e.HResult == SharingViolation && attempt < SharingRetryDelays.Length)
            {
                wait(SharingRetryDelays[attempt]);
            }
        }
    }

    /// <summary>HRESULT_FROM_WIN32(ERROR_SHARING_VIOLATION), as .NET sets it on the IOException.</summary>
    internal const int SharingViolation = unchecked((int)0x80070020);
}
