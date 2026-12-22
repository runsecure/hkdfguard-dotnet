using System.Reflection;
using System.Runtime.InteropServices;
using HkdfGuard.Internal;

namespace HkdfGuard.SecureFile;

/// <summary>
/// This assembly's DllImport resolver. Its imports - statx from libc.so.6 on Linux, lstat from
/// libSystem on macOS, GetFinalPathNameByHandleW from kernel32.dll on Windows - answer whether a
/// file can be trusted, so each is loaded from where the system keeps it, with no search
/// (<see cref="SystemLibraries.PathOf"/>, the rule HkdfGuard.Native.Interop's resolver follows
/// too). Without it, a self-contained application tries a copy in its own folder first.
/// <para>
/// <see cref="UnixNative"/> and <see cref="WindowsNative"/> call <see cref="EnsureRegistered"/>
/// from their static constructors, which the runtime runs - once, and to completion, even with
/// several threads - before any of their methods, so the resolver is in place before the first
/// import is resolved.
/// </para>
/// </summary>
internal static class SystemLibraryResolver
{
    static SystemLibraryResolver()
        => NativeLibrary.SetDllImportResolver(typeof(SystemLibraryResolver).Assembly, Resolve);

    /// <summary>Whether the resolver is installed; true once this type has been initialized.</summary>
    public static bool IsRegistered { get; } = true;

    /// <summary>Installs the resolver if it isn't already, returning once it is.</summary>
    public static void EnsureRegistered()
    {
        // Reading the property runs the static constructor first, exactly once.
        _ = IsRegistered;
    }

    internal static IntPtr Resolve(string libraryName, Assembly assembly, DllImportSearchPath? searchPath)
        => SystemLibraries.Load(libraryName);
}
