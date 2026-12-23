using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace HkdfGuard.Native.Interop.Internal;

/// <summary>
/// Opens a file for reading without the lock .NET takes on Unix. FileStream and File.OpenHandle
/// take a shared flock (LOCK_SH | LOCK_NB) and fail while anyone who can open the file holds an
/// exclusive one - so any account that can read the native library, or the executable, could stop
/// it being verified, and so loaded. On Linux and macOS this is open(2), read-only and
/// close-on-exec; on Windows, where sharing modes are enforced by the system for every open,
/// File.OpenHandle.
/// </summary>
[ExcludeFromCodeCoverage(Justification = "Thin P/Invoke bindings to libc; the readers they feed run against real files in the Unix tests.")]
internal static partial class UnlockedFile
{
    private const string LinuxLibC = "libc.so.6";
    private const string MacOsLibSystem = "/usr/lib/libSystem.B.dylib";

    // O_RDONLY is 0 on both; O_CLOEXEC differs.
    private const int LinuxOpenCloseOnExec = 0x80000;
    private const int MacOsOpenCloseOnExec = 0x1000000;
    private const int EPERM = 1, ENOENT = 2, EINTR = 4, EACCES = 13, ENOTDIR = 20;

    /// <exception cref="FileNotFoundException">Nothing is there.</exception>
    /// <exception cref="UnauthorizedAccessException">This account may not read it.</exception>
    /// <exception cref="IOException">It could not be opened.</exception>
    public static SafeFileHandle OpenForReading(string path)
    {
        if (OperatingSystem.IsWindows())
            return File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.Read);

        var linux = OperatingSystem.IsLinux();
        int fd;
        do
        {
            fd = linux ? LinuxOpen(path, LinuxOpenCloseOnExec) : MacOsOpen(path, MacOsOpenCloseOnExec);
        }
        while (fd < 0 && Marshal.GetLastPInvokeError() == EINTR);

        if (fd >= 0)
            return new SafeFileHandle(fd, ownsHandle: true);

        var errno = Marshal.GetLastPInvokeError();
        throw errno switch
        {
            ENOENT or ENOTDIR => new FileNotFoundException($"Could not find file '{path}'.", path),
            EACCES or EPERM => new UnauthorizedAccessException($"Access to the path '{path}' is denied."),
            _ => new IOException($"Could not open '{path}' (errno {errno})."),
        };
    }

    // open is variadic; without O_CREAT its mode argument is never read, so none is passed.
    [LibraryImport(LinuxLibC, EntryPoint = "open", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.SafeDirectories)]
    private static partial int LinuxOpen(string path, int flags);

    [LibraryImport(MacOsLibSystem, EntryPoint = "open", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    private static partial int MacOsOpen(string path, int flags);
}
