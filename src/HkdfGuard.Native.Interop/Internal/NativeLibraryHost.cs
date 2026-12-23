using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;

namespace HkdfGuard.Native.Interop.Internal;

/// <summary>What a platform's loader loaded: the verified handle, where from, and its version where the platform has one.</summary>
internal sealed record LoadedLibrary(IntPtr Handle, string Path, Version? Version);

/// <summary>
/// Loads the current platform's native library once per process, through that platform's
/// verifying loader, and binds its functions. A failed load isn't cached, so a fixed
/// installation is picked up on the next call, as the loaders themselves behave.
/// </summary>
internal static class NativeLibraryHost
{
    private static readonly Lock Gate = new();
    private static (LoadedLibrary Library, NativeBinding Binding)? _loaded;

    /// <summary>The loaded library and its binding, loading and verifying it on first use.</summary>
    /// <exception cref="PlatformNotSupportedException">No native library exists for this platform or architecture.</exception>
    /// <exception cref="DllNotFoundException">The library is not installed.</exception>
    /// <exception cref="System.Security.SecurityException">The installed library, its location, its dependencies or the environment failed verification.</exception>
    [ExcludeFromCodeCoverage(Justification = "Loads the installed library; exercised by the native integration tests. The platform choice is the covered Load overload's.")]
    public static (LoadedLibrary Library, NativeBinding Binding) Current
    {
        get
        {
            lock (Gate)
            {
                if (_loaded is { } loaded)
                    return loaded;

                // Before anything is loaded: the loaders' own checks call system libraries through
                // this assembly's imports, which the resolver pins to their system locations.
                NativeLibraryResolver.EnsureRegistered();
                var library = Load(RuntimeInformation.IsOSPlatform, RuntimeInformation.OSDescription, LoadWindows, LoadMacOs, LoadLinux);
                var binding = new NativeBinding(FunctionPointerApi.FromHandle(library.Handle));
                _loaded = (library, binding);
                return _loaded.Value;
            }
        }
    }

    /// <summary>
    /// The platform decision, with the platform check and the loaders passed in so every branch can
    /// be tested on any platform.
    /// </summary>
    /// <exception cref="PlatformNotSupportedException">None of the three platforms.</exception>
    internal static LoadedLibrary Load(Func<OSPlatform, bool> isPlatform, string osDescription,
        Func<LoadedLibrary> loadWindows, Func<LoadedLibrary> loadMacOs, Func<LoadedLibrary> loadLinux)
    {
        if (isPlatform(OSPlatform.Windows))
            return loadWindows();
        if (isPlatform(OSPlatform.Linux))
            return loadLinux();
        if (isPlatform(OSPlatform.OSX))
            return loadMacOs();

        throw new PlatformNotSupportedException($"HkdfGuard has no native library for '{osDescription}'.");
    }

    // Each is only ever invoked by Load after the matching platform check.
#pragma warning disable CA1416
    [ExcludeFromCodeCoverage(Justification = "Runs only on Windows.")]
    private static LoadedLibrary LoadWindows()
        => new(WindowsNativeLibraryLoader.Load(), WindowsNativeLibraryLoader.InstalledPath, WindowsNativeLibraryLoader.LoadedVersion);

    [ExcludeFromCodeCoverage(Justification = "Runs only on macOS.")]
    private static LoadedLibrary LoadMacOs()
    {
        var handle = MacOsNativeLibraryLoader.Load();
        var version = MacOsNativeLibraryLoader.LoadedVersion is { } packed
            ? new Version((int)(packed >> 16), (int)((packed >> 8) & 0xFF), (int)(packed & 0xFF))
            : null;
        return new(handle, MacOsNativeLibraryLoader.LoadedPath!, version);
    }

    [ExcludeFromCodeCoverage(Justification = "Runs only on Linux.")]
    private static LoadedLibrary LoadLinux()
        => new(LinuxNativeLibraryLoader.Load(), LinuxNativeLibraryLoader.LoadedPath!, null);
#pragma warning restore CA1416
}
