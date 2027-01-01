using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security;
using HkdfGuard.Native.Interop.Internal;
using HkdfGuard.Native.Interop.Test.TestHelpers;

namespace HkdfGuard.Native.Interop.Test;

/// <summary>
/// The Linux loader's checks against this machine's real filesystem and dynamic linker, and the
/// installed libhkdfguard1 package where there is one. Skipped off Linux.
/// </summary>
[SupportedOSPlatform("linux")]
public partial class LinuxNativeLibraryLoaderSystemTests
{
    private static string? Resolve(string path, UnixFileType type = UnixFileType.RegularFile, bool allowMissing = false)
        => LinuxNativeLibraryLoader.ResolveTrusted(path, type, LinuxNative.GetStatusOrNull, LinuxNative.ReadLink, allowMissing);

    [LinuxFact]
    public void TheRootDirectory_AndThisProcesssLibc_AreTrusted()
    {
        Assert.Equal("/", Resolve("/", UnixFileType.Directory));

        var libc = LinuxNative.GetLoadedPath("libc.so.6");
        Assert.NotNull(libc);
        Assert.StartsWith("/", Resolve(libc));
    }

    // libc's own package stands in for the library's, which isn't installed on every test host.
    [LinuxFact]
    public void ThePackageManagersDatabase_RecordsTheVersionOfAnInstalledFile()
    {
        if (LinuxLibraryVersion.ReadPackageStatus() is { } status)
        {
            var version = LinuxLibraryVersion.InstalledVersion(status, "libc6", LinuxLibraryVersion.PackageArchitecture(RuntimeInformation.ProcessArchitecture));
            Assert.False(string.IsNullOrEmpty(version));
        }

        if (File.Exists(LinuxLibraryVersion.RpmPath) && File.Exists("/usr/lib64/libc.so.6") && !File.Exists(LinuxLibraryVersion.PackageStatusPath))
        {
            Assert.False(string.IsNullOrEmpty(LinuxLibraryVersion.QueryRpm(LinuxLibraryVersion.RpmPath, ["/usr/lib64/libc.so.6"], ["glibc"])));
            Assert.Null(LinuxLibraryVersion.QueryRpm(LinuxLibraryVersion.RpmPath, ["/usr/lib64/libc.so.6"], LinuxLibraryVersion.RpmPackageNames));
            Assert.Null(LinuxLibraryVersion.QueryRpm(LinuxLibraryVersion.RpmPath, ["/usr/lib64/no-such-library.so.1"], ["glibc"]));
        }
    }

    [LinuxFact]
    public void AHostWithNoRpm_HasNoVersionFromIt()
        => Assert.Null(LinuxLibraryVersion.QueryRpm("/usr/bin/no-such-rpm", ["/usr/lib64/libc.so.6"], ["glibc"]));

    [LinuxFact]
    public void TheRootAndSystemLibraryDirectories_AreTrusted()
    {
        foreach (var directory in new[] { "/", "/usr/lib" })
            Assert.Equal(directory, Resolve(directory, UnixFileType.Directory));
    }

    [LinuxFact]
    public void ProbeDistinguishesMissingFromPresent()
    {
        Assert.Equal(0, LinuxNative.Probe("/"));
        Assert.Equal(ENOENT, LinuxNative.Probe("/definitely/not/here"));
    }

    [LinuxFact]
    public void StatusAndReadLink_DescribeThisUsersFiles()
    {
        var directory = Directory.CreateTempSubdirectory("hkdfguard-status-");
        try
        {
            var file = Path.Combine(directory.FullName, "file");
            var link = Path.Combine(directory.FullName, "link");
            File.WriteAllBytes(file, "x"u8.ToArray());
            File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead);
            File.CreateSymbolicLink(link, "file");

            var status = LinuxNative.GetStatusOrNull(file);
            Assert.NotNull(status);
            Assert.Equal(UnixFileType.RegularFile, status.Value.Type);
            Assert.Equal(getuid(), status.Value.OwnerId);
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead, status.Value.Permissions & (UnixFileMode)0x1FF);

            var linkStatus = LinuxNative.GetStatusOrNull(link);
            Assert.NotNull(linkStatus);
            Assert.Equal(UnixFileType.SymbolicLink, linkStatus.Value.Type); // the link itself, not its target
            Assert.Equal(getuid(), linkStatus.Value.OwnerId);
            Assert.Equal("file", LinuxNative.ReadLink(link));

            Assert.Null(LinuxNative.GetStatusOrNull(Path.Combine(directory.FullName, "missing")));

            // Owned by this user (or, as root, in a world-writable temp directory), so the loader
            // refuses it - however it is reached.
            Assert.Throws<SecurityException>(() => Resolve(file));
            Assert.Throws<SecurityException>(() => Resolve(link));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [LinuxFact]
    public void ThisProcesssExecutable_HasASearchPathThatCanBeRead_AndChecked()
    {
        // The test host is dotnet from the SDK, installed where only root writes in the images
        // this runs in; its search path, if it has one, must pass as the loader would check it.
        var searchPaths = LinuxNativeLibraryLoader.ReadExecutableSearchPaths();
        var executable = new FileInfo("/proc/self/exe").LinkTarget!;

        LinuxNativeLibraryLoader.VerifyExecutableSearchPath(executable, searchPaths, (p, type) => Resolve(p, type, allowMissing: true));
    }

    [LinuxFact]
    public void ThisProcesssLibc_PassesTheLoadedImageAndDependencyChecks()
    {
        // The post-load checks (dladdr, DT_NEEDED parsing, dlopen(RTLD_NOLOAD) + dlinfo, the path
        // checks) against a real loaded library, so they run on any Linux host, package or not.
        var loaded = LinuxNative.GetLoadedPath("libc.so.6");
        Assert.NotNull(loaded);
        var libc = Resolve(loaded)!;

        var handle = NativeLibrary.Load(libc);
        try
        {
            // dladdr places a libc export in libc.
            var image = LinuxNative.GetImagePath(NativeLibrary.GetExport(handle, "getpid"));
            Assert.NotNull(image);
            LinuxNativeLibraryLoader.VerifyLoadedImage(libc, Resolve(image));
            Assert.Null(LinuxNative.GetImagePath(IntPtr.Zero));

            Assert.Contains(ElfDependencies.ReadNeeded(libc), name => name.StartsWith("ld-linux", StringComparison.Ordinal));
            LinuxNativeLibraryLoader.VerifyDependencies(libc, ElfDependencies.ReadNeeded, LinuxNative.GetLoadedPath, p => Resolve(p)!);
        }
        finally
        {
            NativeLibrary.Free(handle);
        }
    }

    [UninstalledLinuxLibraryFact]
    public void WithoutThePackage_LoadingReportsItIsNotInstalled()
    {
        // Where the package is absent, the real loader must say so, naming the package, rather
        // than fall back to any search.
        var ex = Assert.Throws<DllNotFoundException>(() => LinuxNativeLibraryLoader.Load());
        Assert.Contains("libhkdfguard1", ex.Message);

        // And so must the public API, which loads through the same verified loader.
        Assert.Throws<DllNotFoundException>(() => HkdfGuardNative.Capabilities);
    }

    [LinuxFact]
    public void ANameNothingIsLoadedUnder_HasNoLoadedPath()
        => Assert.Null(LinuxNative.GetLoadedPath("libhkdfguard-never-loaded.so.0"));

    [LinuxFact]
    public void ADirectoryThisUserCreated_IsNotTrusted_ForTheLibraryPath()
    {
        // The attack this loader exists to stop: a directory the service's own user (or anyone)
        // can write, put on LD_LIBRARY_PATH so a dependency is found there first.
        var directory = Directory.CreateTempSubdirectory("hkdfguard-ldpath-");
        try
        {
            var ex = Assert.Throws<SecurityException>(() => LinuxNativeLibraryLoader.VerifyEnvironment(
                new Dictionary<string, IReadOnlyList<string>> { ["LD_LIBRARY_PATH"] = [directory.FullName] },
                (p, type) => Resolve(p, type, allowMissing: true)));

            Assert.Contains(directory.FullName, ex.Message);
        }
        finally
        {
            directory.Delete();
        }
    }

    [LinuxFact]
    public void TheLinkersVariables_AreReadFromProcEnviron()
    {
        // Whatever this process started with, /proc/self/environ must be readable for the loader
        // to see it - and parse to the same three variables.
        var block = LinuxNative.ReadInitialEnvironment();
        Assert.NotNull(block);

        var values = LinuxNativeLibraryLoader.ReadEnvironment(_ => null, block);
        Assert.Equal(["LD_AUDIT", "LD_LIBRARY_PATH", "LD_PRELOAD"], values.Keys.Order());
    }

    [InstalledLinuxLibraryFact]
    public void TheInstalledLibrary_IsInATrustedLocation()
    {
        var path = InstalledLinuxLibraryFactAttribute.InstalledPath!;

        Assert.Equal(path, Resolve(path));
    }

    [InstalledLinuxLibraryFact]
    public void TheInstalledLibrary_LoadsThroughTheVerifiedLoader_AnswersTheBinding_AndItsDependenciesAreTrusted()
    {
        var handle = LinuxNativeLibraryLoader.Load();
        Assert.NotEqual(IntPtr.Zero, handle);
        Assert.Equal(handle, LinuxNativeLibraryLoader.Load()); // once per process

        // Through the public API (function pointers from that same handle): a new key for a
        // service nobody provisioned. Whatever this host's providers say, the answer is a status
        // code that can be described - never a DllNotFoundException from the default search.
        var status = HkdfGuardNative.GenerateAndWrapDek("hkdfguard.loadertest.unprovisioned", new byte[HkdfGuardNative.WrappedMaxLength], out _);
        Assert.True(status == NativeStatus.Ok || HkdfGuardNative.Describe(status) is not null, $"undescribed status {status}");

        // What the dynamic linker mapped is the verified file, and every dependency it pulled in
        // came from a trusted file.
        Assert.True(NativeLibrary.TryGetExport(handle, LinuxNativeLibraryLoader.ProbeExport, out var export));
        Assert.Equal(InstalledLinuxLibraryFactAttribute.InstalledPath, Resolve(LinuxNative.GetImagePath(export)!));
        LinuxNativeLibraryLoader.VerifyDependencies(InstalledLinuxLibraryFactAttribute.InstalledPath!, ElfDependencies.ReadNeeded, LinuxNative.GetLoadedPath, p => Resolve(p)!);
    }

    // --- What would be loaded: the real dynamic linker in list mode ------------------------------

    private static string Interpreter()
    {
        var interpreter = ElfDependencies.ReadInterpreter("/proc/self/exe");
        Assert.NotNull(interpreter);
        return interpreter;
    }

    private static IReadOnlyList<string> ListingFor(string target, Dictionary<string, string>? environment = null)
        => LinuxNativeLibraryLoader.ParseListing(target, LinuxNativeLibraryLoader.ListDependencies(Interpreter(), target, environment ?? new Dictionary<string, string>()));

    private static string LibcFromTheListingOfSh()
        => Assert.Single(ListingFor("/bin/sh"), p => Path.GetFileName(p).StartsWith("libc.so", StringComparison.Ordinal));

    [LinuxFact]
    public void ThisProcesssDynamicLinker_IsTrusted()
        => Assert.StartsWith("/", Resolve(Interpreter()));

    [LinuxFact]
    public void TheListingOfASystemBinary_NamesLibc_AndPassesThePathChecks()
    {
        var paths = ListingFor("/bin/sh");

        Assert.Contains(paths, p => Path.GetFileName(p).Contains("libc.so", StringComparison.Ordinal));
        LinuxNativeLibraryLoader.VerifyListing("/bin/sh", paths, p => Resolve(p)!);
    }

    [LinuxFact]
    public void ADependencyFoundInAWritableFolder_IsRefusedBeforeAnythingLoads()
    {
        // The real dynamic linker, told by LD_LIBRARY_PATH to look in a folder anyone can write,
        // finds a copy of libc there; the check refuses it whoever owns it, since the folder is 0777.
        var libc = LibcFromTheListingOfSh();
        var folder = Directory.CreateTempSubdirectory("hkdfguard-listing-");
        try
        {
            File.SetUnixFileMode(folder.FullName, (UnixFileMode)0x1FF);
            var planted = Path.Combine(folder.FullName, Path.GetFileName(libc));
            File.Copy(libc, planted);

            var paths = ListingFor("/bin/sh", new() { ["LD_LIBRARY_PATH"] = folder.FullName });
            Assert.Contains(planted, paths);

            var ex = Assert.Throws<SecurityException>(() => LinuxNativeLibraryLoader.VerifyListing("/bin/sh", paths, p => Resolve(p)!));
            Assert.Contains(planted, ex.Message);
            Assert.Contains("nothing was loaded", ex.Message);
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    [LinuxFact]
    public void TheListingOfAFileThatDoesNotExist_Fails()
        => Assert.Throws<SecurityException>(() => LinuxNativeLibraryLoader.ListDependencies(Interpreter(), "/nonexistent/libhkdfguard.so.1", new Dictionary<string, string>()));

    [LinuxFact]
    public void TheListingOfASharedLibrary_NamesTheDynamicLinker()
    {
        // libhkdfguard.so.1 is a shared object, not an executable; list mode works on those too.
        var libc = LibcFromTheListingOfSh();
        var paths = ListingFor(libc);

        Assert.Contains(paths, p => Path.GetFileName(p).StartsWith("ld-linux", StringComparison.Ordinal));
        LinuxNativeLibraryLoader.VerifyListing(libc, paths, p => Resolve(p)!);
    }

    private const int ENOENT = 2;

    [LibraryImport("libc.so.6")]
    private static partial uint getuid();
}
