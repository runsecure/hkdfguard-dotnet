using System.Reflection;
using System.Runtime.InteropServices;
using HkdfGuard.SecureFile;

namespace HkdfGuard.SecureFile.Test;

/// <summary>
/// The system calls the key-file checks make must reach the system's own libraries, never a copy
/// beside this assembly, which the runtime's default probe tries first: a planted kernel32.dll or
/// libc.so.6 there could report any file as trusted. A bare-name import therefore needs
/// DefaultDllImportSearchPaths without AssemblyDirectory; an absolute path needs nothing.
/// <para>
/// The attribute isn't enough on its own: a self-contained application's folder is one of the
/// runtime's native search directories, tried before the attribute is looked at (finding L1,
/// reproduced on Linux with a planted libc.so.6). So the assembly has a resolver,
/// <see cref="SystemLibraryResolver"/>, installed before any import is resolved.
/// </para>
/// </summary>
public class NativeImportSearchPathTests
{
    [Fact]
    public void EveryBareNameSystemImport_SkipsTheAssemblyDirectory()
    {
        const BindingFlags All = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static | BindingFlags.Instance | BindingFlags.DeclaredOnly;
        var offenders = new List<string>();
        var imports = 0;
        foreach (var type in typeof(TrustedFile).Assembly.GetTypes())
        {
            foreach (var method in type.GetMethods(All))
            {
                var import = method.GetCustomAttribute<LibraryImportAttribute>();
                if (import is null)
                    continue;
                imports++;
                if (Path.IsPathRooted(import.LibraryName))
                    continue;
                var searchPaths = method.GetCustomAttribute<DefaultDllImportSearchPathsAttribute>();
                if (searchPaths is null || searchPaths.Paths.HasFlag(DllImportSearchPath.AssemblyDirectory))
                    offenders.Add($"{type.Name}.{method.Name} ({import.LibraryName})");
            }
        }

        Assert.True(imports > 0, "found no [LibraryImport] at all; the test is no longer looking at the right assembly");
        Assert.Empty(offenders);
    }

    [Fact]
    public void EveryClassWithABareNameSystemImport_InstallsTheResolverBeforeItsFirstCall()
    {
        var importers = typeof(TrustedFile).Assembly.GetTypes()
            .Where(t => t.GetMethods(BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.Static | BindingFlags.DeclaredOnly)
                .Any(m => m.GetCustomAttribute<LibraryImportAttribute>() is { } import && !Path.IsPathRooted(import.LibraryName)))
            .ToList();

        Assert.NotEmpty(importers);
        foreach (var type in importers)
        {
            // An explicit static constructor runs before any of the type's methods, the generated
            // import stubs included; one that registers the resolver leaves it in place. (An
            // absolute path, like MacOsAcl's libSystem, is loaded as it is, with no search.)
            Assert.True(type.TypeInitializer is not null, $"{type.Name} has no static constructor to install the resolver");
            System.Runtime.CompilerServices.RuntimeHelpers.RunClassConstructor(type.TypeHandle);
        }

        Assert.True(SystemLibraryResolver.IsRegistered);
        // The runtime allows one resolver per assembly: a second registration fails only because ours is there.
        Assert.Throws<InvalidOperationException>(() =>
            NativeLibrary.SetDllImportResolver(typeof(TrustedFile).Assembly, (_, _, _) => IntPtr.Zero));
    }

    [Theory]
    [InlineData("Linux", "libc.so.6", "libc.so.6")]
    [InlineData("Linux", "libhkdfguard.so.1", null)]
    [InlineData("OSX", "/usr/lib/libSystem.B.dylib", "/usr/lib/libSystem.B.dylib")]
    [InlineData("OSX", "libSystem.B.dylib", null)]
    [InlineData("Windows", "kernel32.dll", @"C:\Windows\system32\kernel32.dll")]
    [InlineData("Windows", @"..\kernel32.dll", null)]
    public void TheResolver_LoadsSystemLibrariesFromTheSystemOnly(string platform, string libraryName, string? expected)
        => Assert.Equal(expected, HkdfGuard.Internal.SystemLibraries.PathOf(libraryName, p => p == OSPlatform.Create(platform), @"C:\Windows\system32"));

    [Fact]
    public void TheResolver_LeavesAnythingElseToTheRuntime()
        => Assert.Equal(IntPtr.Zero, SystemLibraryResolver.Resolve("not-a-system-library", typeof(TrustedFile).Assembly, null));
}
