using System.Runtime.InteropServices;

namespace HkdfGuard.Internal;

/// <summary>
/// Where a system library an HkdfGuard assembly imports is loaded from: exactly, with no search.
/// Compiled into each assembly that imports one (HkdfGuard.Native.Interop, HkdfGuard.SecureFile),
/// from this one file, so their rules can't drift apart.
/// <para>
/// Left to the runtime's default resolution, every import is first tried in each of the host's
/// native search directories - for a self-contained or single-file application, the application
/// folder - by absolute path, before DefaultDllImportSearchPaths is looked at. A libc.so.6 or
/// kernel32.dll planted there would then answer the calls that check a file or a library.
/// </para>
/// </summary>
internal static class SystemLibraries
{
    /// <summary>
    /// Where to load <paramref name="libraryName"/> from, or null for a name that isn't a system
    /// library, which gets the runtime's default resolution.
    /// <list type="bullet">
    /// <item>Windows: a bare DLL name, from the system directory by absolute path.</item>
    /// <item>Linux: libc.so.6 by that bare name, which the dynamic linker matches to the copy the
    /// process already has loaded before it searches anywhere.</item>
    /// <item>macOS: the absolute path the import names, as it is.</item>
    /// </list>
    /// </summary>
    /// <param name="libraryName">The import's library name.</param>
    /// <param name="isPlatform">Whether this is the given platform.</param>
    /// <param name="systemDirectory">The Windows system directory (GetSystemDirectory, not an environment variable).</param>
    public static string? PathOf(string libraryName, Func<OSPlatform, bool> isPlatform, string systemDirectory)
    {
        if (isPlatform(OSPlatform.Windows))
            return libraryName.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) && libraryName.AsSpan().IndexOfAny('\\', '/', ':') < 0
                ? $"{systemDirectory.TrimEnd('\\')}\\{libraryName}"
                : null;

        if (isPlatform(OSPlatform.Linux))
            return libraryName == "libc.so.6" ? libraryName : null;

        return isPlatform(OSPlatform.OSX) && libraryName.StartsWith('/') ? libraryName : null;
    }

    /// <summary>
    /// Loads a system library from <see cref="PathOf"/>, or returns zero (the runtime's default
    /// resolution) for anything else. The single-argument load is the platform's own (LoadLibraryEx,
    /// dlopen) with the name as given: no native search directories, no assembly directory, no name
    /// variations.
    /// </summary>
    public static IntPtr Load(string libraryName)
        => PathOf(libraryName, RuntimeInformation.IsOSPlatform, Environment.SystemDirectory) is { } path
            ? NativeLibrary.Load(path)
            : IntPtr.Zero;
}
