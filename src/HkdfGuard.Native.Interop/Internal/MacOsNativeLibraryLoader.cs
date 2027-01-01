using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security;
using HkdfGuard.Internal;

namespace HkdfGuard.Native.Interop.Internal;

/// <summary>
/// Loads the macOS native KMS library from one of its two install locations and nowhere else.
/// The library receives every plaintext DEK on unwrap and chooses every "random" DEK on
/// generate-and-wrap, so loading an impostor would hand over every key. The default probe would
/// honour DYLD_LIBRARY_PATH and the application directory; this loader replaces it.
/// <list type="number">
/// <item><b>Location.</b> The system install, <see cref="SystemDirectory"/>, is used whenever it
/// exists; the per-user install, <c>~/.hkdfguard/v1</c>, only when there is no system install and
/// the application opted in (<see cref="HkdfGuardNative.AllowMacUserInstall"/>).
/// "~" is the effective user's home from the account database (getpwuid_r), never the HOME
/// environment variable, which whoever starts the process could point anywhere.
/// That order matters: anything running as the user can write to the user's home, so a per-user
/// file must never be able to override a root-owned system one. If the system install exists but
/// fails a check, loading fails - it never falls back to the user install. Nor does it fall back
/// when the system install merely can't be examined (lstat fails with anything but ENOENT or
/// ENOTDIR, say EACCES): only "nothing is there" counts as "not installed".</item>
/// <item><b>Path integrity.</b> No component of the path, from the file up to /, may be a symbolic
/// link, or writable by anyone other than its owner - except that the system directories above
/// an install (/, /Library, /Library/Application Support, /Users) may also be writable by the
/// wheel or admin group when root owns them and they are sticky. Without the sticky bit a member of
/// admin could, with no password, rename the install's folder aside between these checks and dlopen.
/// The install's own directories and the file get no such exception. Every component of a system install must be owned
/// by root; of a user install, by root or the current user. So only root, or for a user install
/// the user themselves, could have put the file there. An extended ACL entry that lets anyone
/// else change a component refuses it too, and one for a group always does: it can grant deleting
/// what is in a folder, which the sticky bit doesn't stop.</item>
/// <item><b>Code signature.</b> The file's signature must be valid and satisfy
/// <see cref="CodeRequirement"/> - signed through Apple's CA by the HkdfGuard team. A second pass
/// checks revocation with Apple's servers and refuses a certificate or notarization macOS reports
/// revoked; a host that can't reach them still loads the library, as on Windows
/// (<see cref="MacOsRevocationPolicy"/>).</item>
/// <item><b>Version.</b> The library's own version - LC_ID_DYLIB's current version, in the Mach-O
/// header the signature covers - must be at least <see cref="MinimumLibraryVersion"/>, so an older
/// release, though genuinely signed, can't be put in place of a current one. A universal (fat)
/// file is refused: releases are a single arm64 image, and nothing signs the header that decides
/// which slice dyld maps.</item>
/// <item><b>What dyld loaded.</b> dlopen of an absolute path does not load exactly that path: dyld
/// first looks for the path's leaf name in every DYLD_LIBRARY_PATH directory (dlopen(3)), and the
/// dotnet host is entitled to honour DYLD_* variables despite its hardened runtime. So the loader
/// refuses before dlopen if a DYLD_LIBRARY_PATH directory holds a <see cref="FileName"/>, and
/// after dlopen asks dyld (dladdr) which file it mapped; anything but the verified path is unloaded
/// and refused. The second check is the authority; the first only stops an impostor's
/// initializers from running at all in the plain-misconfiguration case. The same refusal covers the
/// libraries this one loads itself: dyld looks for their leaf names on DYLD_LIBRARY_PATH too
/// (<see cref="RefuseShadowedDependencies"/>), and after dlopen none of them may have been mapped
/// from anywhere but the path the library names (<see cref="VerifyLoadedDependencies"/>). The
/// fallback paths (DYLD_FALLBACK_LIBRARY_PATH, DYLD_FALLBACK_FRAMEWORK_PATH) are refused outright,
/// with the other variables that substitute code.</item>
/// <item><b>Unchanged.</b> Each check above, and dlopen, looks the path up afresh, so the file
/// verified need not be the file mapped. A system install can only be changed by root. A per-user
/// install can be changed by anything running as the user, which could put an impostor in place
/// for the instant of the load and the genuine file back. So the file and its install directories
/// are recorded before the first check (device, inode, size, modification and inode change times)
/// and compared just before dlopen and again after it, where the signature is also checked a
/// second time; any difference refuses the load (<see cref="VerifyUnchanged"/>). That detects a
/// replacement; it cannot prevent one that lands in the instant before dlopen, whose initializers
/// run before the comparison does. <b>A per-user install is therefore no defence against other
/// code running as the same user</b> - use the system install wherever that matters.</item>
/// </list>
/// Any failed check throws; there is deliberately no other fallback and no override.
/// </summary>
internal static class MacOsNativeLibraryLoader
{
    internal const string FileName = "libhkdfguard.dylib";

    /// <summary>The system-wide install, used whenever it exists.</summary>
    internal const string SystemDirectory = "/Library/Application Support/HkdfGuard/v1";

    /// <summary>The per-user install, relative to the user's home directory.</summary>
    internal const string UserDirectoryUnderHome = ".hkdfguard/v1";

    /// <summary>
    /// The Apple team ID the library must be signed by: the certificate's subject OU (and
    /// codesign's TeamIdentifier) - not the personal ID in an Apple Development certificate's CN.
    /// </summary>
    internal const string TeamId = "MFW3T8R8J3";

    /// <summary>
    /// The code requirement the library's signature must satisfy, matching the release build's own
    /// designated requirement: this library's identifier, signed with a Developer ID Application
    /// certificate (not Apple Development) issued to the HkdfGuard team. So a development build, or
    /// any other binary the team signs (such as hkdfguard), is refused.
    /// </summary>
    internal const string CodeRequirement =
        "identifier \"libhkdfguard\" and anchor apple generic"
        + " and certificate 1[field.1.2.840.113635.100.6.2.6] exists"    // Developer ID CA
        + " and certificate leaf[field.1.2.840.113635.100.6.1.13] exists" // Developer ID Application leaf
        + $" and certificate leaf[subject.OU] = \"{TeamId}\"";

    // gid 0 (wheel) and 80 (admin), which may write to a root-owned, sticky system directory: in
    // one, only root can rename or remove what root owns.
    private static readonly uint[] AdministrativeGroups = [0, 80];

    // The only directories that exception applies to: the system ones above the two installs,
    // which macOS - not the HkdfGuard installer - owns and permissions. Everything from the
    // install's own directory down must be writable by its owner alone.
    private static readonly HashSet<string> SharedSystemDirectories =
        new(["/", "/Library", "/Library/Application Support", "/Users"], StringComparer.Ordinal);

    /// <summary>
    /// The oldest library release this package loads, as Mach-O packs a version: major &lt;&lt; 16 |
    /// minor &lt;&lt; 8 | patch (0.9.4): the first with native encrypt and decrypt, wrapped-key
    /// sessions and protected secrets, and the current wrapped-payload format, which no earlier
    /// release reads or writes. Raise it when a release fixes a security issue in an older one.
    /// </summary>
    internal const uint MinimumLibraryVersion = 0x0000_0904;

    /// <summary>How much of the file is read to find its version: the header and load commands.</summary>
    internal const int VersionReadLimit = 64 * 1024;

    /// <summary>The library's own minimum (its LC_BUILD_VERSION minos).</summary>
    internal static readonly Version MinimumMacOsVersion = new(13, 0);

    /// <summary>An export every genuine build has; its address tells dladdr which file was loaded.</summary>
    internal const string ProbeExport = "hkdfguard_wrap_dek";

    private const int ENOENT = 2;
    private const int ENOTDIR = 20;

    private static readonly Lock Gate = new();
    private static IntPtr _handle;
    private static bool _userInstallAllowed;

    /// <summary>The verified path the library was loaded from; null until it has been.</summary>
    internal static string? LoadedPath { get; private set; }

    /// <summary>The verified library's version, as Mach-O packs it; null until it has been loaded.</summary>
    internal static uint? LoadedVersion { get; private set; }

    /// <summary>The system install's full path.</summary>
    internal static string SystemPath => $"{SystemDirectory}/{FileName}";

    /// <summary>The per-user install's full path under <paramref name="homeDirectory"/>.</summary>
    internal static string UserPath(string homeDirectory) => $"{homeDirectory.TrimEnd('/')}/{UserDirectoryUnderHome}/{FileName}";

    /// <summary>See <see cref="HkdfGuardNative.AllowMacUserInstall"/>.</summary>
    /// <exception cref="InvalidOperationException">The library is already loaded, and the per-user install wasn't allowed.</exception>
    internal static void AllowUserInstall()
    {
        lock (Gate)
            _userInstallAllowed = AllowUserInstall(_userInstallAllowed, loaded: _handle != IntPtr.Zero);
    }

    /// <summary>
    /// The opt-in's rule: once the library is loaded, which install it came from is settled, so a
    /// call that would have changed nothing does nothing, and one that would have is refused rather
    /// than looking as if it took effect. Returns the new setting, which is always true.
    /// </summary>
    internal static bool AllowUserInstall(bool allowed, bool loaded)
        => allowed || !loaded
            ? true
            : throw new InvalidOperationException(
                "The HkdfGuard native library is already loaded: call HkdfGuardNative.AllowMacUserInstall() before the library is first used (the first key opened, or NativeProcessHardening.Apply).");

    /// <summary>
    /// Verifies and loads the installed library, once per process; later calls return the same
    /// handle. A failure isn't cached, so a fixed installation is picked up on the next call.
    /// </summary>
    /// <exception cref="DllNotFoundException">The library is installed at neither location.</exception>
    /// <exception cref="SecurityException">The installed file or its location failed verification.</exception>
    [SupportedOSPlatform("macos")]
    [ExcludeFromCodeCoverage(Justification = "Wires the covered policy methods to macOS system calls; runs only on macOS.")]
    public static IntPtr Load()
    {
        lock (Gate)
        {
            if (_handle != IntPtr.Zero)
                return _handle;

            RequireSupportedPlatform(RuntimeInformation.ProcessArchitecture, Environment.OSVersion.Version);

            // First, before any check that calls a system library: the signature check loads
            // Security.framework on its first use, and a DYLD_FRAMEWORK_PATH or DYLD_LIBRARY_PATH
            // substitute for it would then be the one answering "signature valid".
            RefuseShadowing(Environment.GetEnvironmentVariable, File.Exists);

            var (path, isSystem) = ChoosePath(MacOsNative.Probe, MacOsNative.GetAccountHomeDirectory(), _userInstallAllowed);

            // Taken before the first check and compared twice: every check below, and dlopen, looks
            // the path up again, and for a per-user install anything running as the user can
            // change what it names in between (see the class summary, "Unchanged").
            var verified = Snapshot(path, MacOsNative.GetIdentity);

            uint[] trustedOwners = isSystem ? [0] : [0, MacOsNative.GetEffectiveUserId()];
            VerifyLocation(path, MacOsNative.GetStatus, trustedOwners);
            VerifySignature(path, MacOsNative.CheckCodeSignature);
            // Refused only for a definite revocation; offline, the load continues (as on Windows).
            VerifyNotRevoked(path, MacOsNative.CheckCodeSignatureRevocation);
            var head = ReadHead(path);
            VerifyVersion(path, head);
            RefuseShadowedDependencies(head, Environment.GetEnvironmentVariable, File.Exists);
            VerifyUnchanged(verified, Snapshot(path, MacOsNative.GetIdentity), loaded: false);

            // dyld may still map a different file than the path asks for (see the class summary),
            // so the loaded image is checked and, if it isn't the verified file, unloaded.
            var handle = NativeLibrary.Load(path);
            try
            {
                var loaded = NativeLibrary.TryGetExport(handle, ProbeExport, out var export) ? MacOsNative.GetImagePath(export) : null;
                VerifyLoadedImage(path, loaded);
                VerifyLoadedDependencies(ReadDependencies(head)!, MacOsNative.GetLoadedImagePaths());
                VerifyUnchanged(verified, Snapshot(path, MacOsNative.GetIdentity), loaded: true);
                VerifySignature(path, MacOsNative.CheckCodeSignature);
            }
            catch
            {
                NativeLibrary.Free(handle);
                throw;
            }

            _handle = handle;
            LoadedPath = path;
            LoadedVersion = ReadLibraryVersion(head);
            return _handle;
        }
    }

    /// <summary>
    /// Requires what the library itself requires: an arm64 process (the library is built for
    /// Apple silicon only, and needs its Secure Enclave) on macOS <see cref="MinimumMacOsVersion"/>
    /// or later. Checked first, so an unsupported Mac gets this explanation rather than dyld's
    /// "incompatible architecture" after every other check has passed.
    /// </summary>
    /// <param name="processArchitecture">The process's architecture - X64 under Rosetta, even on Apple silicon.</param>
    /// <param name="osVersion">The macOS version.</param>
    /// <exception cref="PlatformNotSupportedException">Either requirement is not met.</exception>
    internal static void RequireSupportedPlatform(Architecture processArchitecture, Version osVersion)
    {
        if (processArchitecture != Architecture.Arm64)
            throw new PlatformNotSupportedException(
                $"The HkdfGuard native KMS library requires Apple silicon: an arm64 process on an arm64 Mac. This process is {processArchitecture}"
                + (processArchitecture == Architecture.X64 ? " - an Intel Mac, or an x64 .NET runtime running under Rosetta; on Apple silicon, use the arm64 .NET runtime." : "."));

        if (osVersion < MinimumMacOsVersion)
            throw new PlatformNotSupportedException(
                $"The HkdfGuard native KMS library requires macOS {MinimumMacOsVersion.Major} or later; this is macOS {osVersion}.");
    }

    /// <summary>
    /// The system install if it exists, otherwise the user install if that exists and is allowed. "Exists" is
    /// decided by lstat, so that "can't look" is never mistaken for "not there".
    /// </summary>
    /// <param name="probe">lstat's result for a path: 0 if it exists, else the errno.</param>
    /// <exception cref="DllNotFoundException">Neither exists.</exception>
    /// <exception cref="SecurityException">An install location could not be examined, or there is only
    /// a user install and <paramref name="allowUserInstall"/> is false.</exception>
    /// <param name="homeDirectory">The user's home from the account database; null if there is none,
    /// and then only the system install is considered.</param>
    /// <param name="allowUserInstall">Whether the application opted in to the user install.</param>
    internal static (string Path, bool IsSystem) ChoosePath(Func<string, int> probe, string? homeDirectory, bool allowUserInstall)
    {
        if (IsPresent(SystemPath, probe, "system-wide"))
            return (SystemPath, true);

        // Only an absolute home: a relative one would resolve against the working directory.
        if (homeDirectory is null || !homeDirectory.StartsWith('/'))
            throw new DllNotFoundException(
                $"The HkdfGuard native KMS library is not installed. Install it at '{SystemPath}' (system-wide); it is never loaded from anywhere else.");

        var user = UserPath(homeDirectory);
        if (IsPresent(user, probe, "per-user"))
        {
            return allowUserInstall
                ? (user, false)
                : throw new SecurityException(
                    $"The HkdfGuard native KMS library is installed only for this user, at '{user}', which is loaded only when the application opts in with HkdfGuardNative.AllowMacUserInstall() before it first uses the library: another process of this user could replace that library as it is loaded, so it is for developer machines. Install it system-wide, at '{SystemPath}', for production.");
        }

        throw new DllNotFoundException(
            $"The HkdfGuard native KMS library is not installed. Install it at '{SystemPath}' (system-wide), or - on a developer machine, with HkdfGuardNative.AllowMacUserInstall() - at '{user}' (this user); it is never loaded from anywhere else.");
    }

    /// <summary>
    /// Refuses a library older than <see cref="MinimumLibraryVersion"/>, or one whose version can't
    /// be read. <paramref name="head"/> is the start of the verified file (see <see cref="ReadHead"/>).
    /// </summary>
    /// <exception cref="SecurityException">The version is missing, unreadable or too old.</exception>
    internal static void VerifyVersion(string path, ReadOnlySpan<byte> head)
    {
        if (IsUniversal(head))
            throw new SecurityException(
                $"'{path}' is a universal (fat) file; the HkdfGuard native library is released as a single arm64 image, and which slice of a universal file dyld maps is decided by a header no signature covers. Refusing to load it.");

        var version = ReadLibraryVersion(head)
            ?? throw new SecurityException(
                $"'{path}' is not an arm64 Mach-O library whose version can be read; refusing to load it.");
        if (version < MinimumLibraryVersion)
            throw new SecurityException(
                $"'{path}' is HkdfGuard native library version {FormatVersion(version)}, older than the minimum this package accepts ({FormatVersion(MinimumLibraryVersion)}); install a current release.");
    }

    /// <summary>Major.minor.patch of a Mach-O packed version.</summary>
    internal static string FormatVersion(uint packed) => $"{packed >> 16}.{(packed >> 8) & 0xFF}.{packed & 0xFF}";

    /// <summary>The first <see cref="VersionReadLimit"/> bytes of the file (fewer if it's shorter).</summary>
    [ExcludeFromCodeCoverage(Justification = "File I/O feeding VerifyVersion, which is covered.")]
    internal static byte[] ReadHead(string path)
    {
        using var handle = UnlockedFile.OpenForReading(path);
        using var stream = new FileStream(handle, FileAccess.Read);
        var buffer = new byte[VersionReadLimit];
        var total = 0;
        int read;
        while (total < buffer.Length && (read = stream.Read(buffer, total, buffer.Length - total)) > 0)
            total += read;
        return buffer[..total];
    }

    private const uint MachMagic64 = 0xFEEDFACF;     // MH_MAGIC_64, little-endian on arm64
    private const uint FatMagic = 0xCAFEBABE;        // FAT_MAGIC, big-endian
    private const uint FatMagic64 = 0xCAFEBABF;      // FAT_MAGIC_64, big-endian
    private const uint CpuTypeArm64 = 0x0100000C;    // CPU_TYPE_ARM64
    private const uint LoadCommandIdDylib = 0xD;     // LC_ID_DYLIB
    private const int MachHeader64Size = 32;
    private const int DylibCommandSize = 24;         // current_version is at offset 16

    /// <summary>
    /// Whether <paramref name="data"/>, the start of a file, begins a universal (fat) file. Those
    /// are refused: the fat header is covered by no signature, so a file put together from two
    /// genuine releases could show this loader one slice's version and dyld another slice to map.
    /// </summary>
    internal static bool IsUniversal(ReadOnlySpan<byte> data)
        => data.Length >= 4 && System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(data) is FatMagic or FatMagic64;

    /// <summary>
    /// The current version in a thin arm64 Mach-O library's LC_ID_DYLIB, from <paramref name="data"/>,
    /// the start of the file; null if it is universal, malformed, not arm64, has no LC_ID_DYLIB, or
    /// its header and load commands don't fit in <paramref name="data"/>.
    /// </summary>
    internal static uint? ReadLibraryVersion(ReadOnlySpan<byte> data) => ReadLibrary(data)?.Version;

    /// <summary>
    /// The install names of the libraries a thin arm64 Mach-O library loads - every LC_LOAD_DYLIB
    /// and its weak, re-export, lazy and upward forms - from <paramref name="data"/>, the start of the
    /// file; null wherever <see cref="ReadLibraryVersion"/> is.
    /// </summary>
    internal static IReadOnlyList<string>? ReadDependencies(ReadOnlySpan<byte> data) => ReadLibrary(data)?.Dependencies;

    // Every load command is walked and every length checked before it is used.
    private static (uint Version, IReadOnlyList<string> Dependencies)? ReadLibrary(ReadOnlySpan<byte> data)
    {
        if (data.Length < MachHeader64Size)
            return null;
        var le = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian;
        if (le(data) != MachMagic64 || le(data[4..]) != CpuTypeArm64)
            return null;

        var commandCount = le(data[16..]);
        var commandsSize = le(data[20..]);
        if (commandsSize > (uint)(data.Length - MachHeader64Size) || commandCount > commandsSize / 8)
            return null;

        var commands = data.Slice(MachHeader64Size, (int)commandsSize);
        uint? version = null;
        var dependencies = new List<string>();
        var at = 0;
        for (var i = 0u; i < commandCount; i++)
        {
            if (commands.Length - at < 8)
                return null;
            var id = le(commands[at..]);
            var size = le(commands[(at + 4)..]);
            if (size < 8 || size % 8 != 0 || size > (uint)(commands.Length - at))
                return null;
            var command = commands.Slice(at, (int)size);

            if (id == LoadCommandIdDylib)
            {
                if (size < DylibCommandSize)
                    return null;
                version ??= le(command[16..]);
            }
            else if (Array.IndexOf(LoadCommandsNamingADylib, id) >= 0)
            {
                // dylib_command: the name is a NUL-terminated string at an offset from the command's start.
                if (size < DylibCommandSize)
                    return null;
                var nameAt = le(command[8..]);
                if (nameAt < DylibCommandSize || nameAt >= size)
                    return null;
                var name = command[(int)nameAt..];
                var end = name.IndexOf((byte)0);
                dependencies.Add(System.Text.Encoding.UTF8.GetString(end < 0 ? name : name[..end]));
            }

            at += (int)size;
        }

        return version is { } found ? (found, dependencies) : null;
    }

    // LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB
    private static readonly uint[] LoadCommandsNamingADylib = [0xC, 0x8000_0018, 0x8000_001F, 0x20, 0x8000_0023];

    // ENOENT and ENOTDIR: nothing is installed there. Anything else (EACCES, ELOOP, EIO, ...) means
    // something may well be there that this process isn't allowed to see; a system install hidden
    // that way must not let the per-user one take its place.
    private static bool IsPresent(string path, Func<string, int> probe, string kind)
    {
        var errno = probe(path);
        if (errno == 0)
            return true;
        if (errno is ENOENT or ENOTDIR)
            return false;

        throw new SecurityException(
            $"Could not tell whether the {kind} HkdfGuard native library '{path}' exists (lstat failed with errno {errno}); refusing to guess or to fall back to another location.");
    }

    /// <summary>
    /// The dyld variables whose presence alone refuses the load: each makes dyld inject code into
    /// this process, or load another file in place of a library it names - including the frameworks
    /// the HkdfGuard native library calls with every DEK. None is set on a production host.
    /// </summary>
    internal static readonly string[] RefusedDyldVariables =
        ["DYLD_INSERT_LIBRARIES", "DYLD_FRAMEWORK_PATH", "DYLD_VERSIONED_LIBRARY_PATH", "DYLD_VERSIONED_FRAMEWORK_PATH", "DYLD_IMAGE_SUFFIX",
         "DYLD_FALLBACK_LIBRARY_PATH", "DYLD_FALLBACK_FRAMEWORK_PATH"];

    /// <summary>
    /// Refuses, before anything is loaded, if one of <see cref="RefusedDyldVariables"/> is set, or a
    /// DYLD_LIBRARY_PATH directory contains a file named <see cref="FileName"/>: dyld would load that
    /// in place of the verified path.
    /// <para>
    /// A guard against a misconfigured environment, not against whoever controls it: dyld acts on
    /// these variables when the process starts, so code they injected has already run - and can hide
    /// - by the time this looks. Running the host with the Hardened Runtime, which makes dyld ignore
    /// them, is what keeps that code out.
    /// </para>
    /// </summary>
    /// <param name="getEnvironmentVariable">Reads an environment variable; null if unset.</param>
    /// <param name="exists">Whether a path exists.</param>
    /// <exception cref="SecurityException">A refused variable is set, or a shadowing library was found.</exception>
    internal static void RefuseShadowing(Func<string, string?> getEnvironmentVariable, Func<string, bool> exists)
    {
        foreach (var name in RefusedDyldVariables)
        {
            if (!string.IsNullOrEmpty(getEnvironmentVariable(name)))
                throw new SecurityException(
                    $"{name} is set, so dyld may inject code into this process or substitute a library the HkdfGuard native library uses; refusing to load it. Unset {name}.");
        }

        RefuseOnLibraryPath(getEnvironmentVariable, exists, ShadowableLeafNames, leafName => leafName == FileName
            ? "the verified HkdfGuard native library"
            : "the system library the loader verifies the HkdfGuard native library with");
    }

    /// <summary>
    /// Refuses if a DYLD_LIBRARY_PATH directory holds a file with the leaf name of a library the
    /// HkdfGuard native library itself loads: dyld looks there first for those too, absolute install
    /// names or not, and the library calls them with every DEK. <paramref name="head"/> is the start
    /// of the verified file (see <see cref="ReadHead"/>); its load commands are under the signature.
    /// <para>
    /// Only the library's direct dependencies: what those load in turn is not looked for, and with
    /// DYLD_LIBRARY_PATH set at all, the libraries the host loaded at startup were already subject
    /// to it. As with <see cref="RefuseShadowing"/>, this guards against a misconfigured environment.
    /// </para>
    /// </summary>
    /// <exception cref="SecurityException">A shadowing library was found, or the dependencies can't be read.</exception>
    internal static void RefuseShadowedDependencies(ReadOnlySpan<byte> head, Func<string, string?> getEnvironmentVariable, Func<string, bool> exists)
    {
        var dependencies = ReadDependencies(head)
            ?? throw new SecurityException("The HkdfGuard native library's load commands can't be read; refusing to load it.");
        var leafNames = dependencies.Select(name => name[(name.LastIndexOf('/') + 1)..]).Where(leaf => leaf.Length > 0).Distinct(StringComparer.Ordinal).ToArray();
        RefuseOnLibraryPath(getEnvironmentVariable, exists, leafNames, _ => "a library the HkdfGuard native library loads");
    }

    private static void RefuseOnLibraryPath(Func<string, string?> getEnvironmentVariable, Func<string, bool> exists, IReadOnlyCollection<string> leafNames, Func<string, string> describe)
    {
        var searchPath = getEnvironmentVariable("DYLD_LIBRARY_PATH");
        if (string.IsNullOrEmpty(searchPath))
            return;

        foreach (var directory in searchPath.Split(':', StringSplitOptions.RemoveEmptyEntries))
        {
            foreach (var leafName in leafNames)
            {
                var candidate = $"{directory.TrimEnd('/')}/{leafName}";
                if (exists(candidate))
                    throw new SecurityException(
                        $"'{candidate}' is on DYLD_LIBRARY_PATH and would be loaded in place of {describe(leafName)}; refusing to load. Remove it from DYLD_LIBRARY_PATH.");
            }
        }
    }

    /// <summary>
    /// What is compared to tell whether the library was replaced while it was being verified: the
    /// file and the two directories of its install (<c>v1</c> and the one above), which are what a
    /// per-user install's owner can rename or rewrite. Not the directories above those - the home
    /// directory changes whenever anything in it does, and sits in one only root can write.
    /// </summary>
    internal static string[] IdentityPaths(string path) => [path, ParentOf(path)!, ParentOf(ParentOf(path)!)!];

    /// <summary>The identity of each of <see cref="IdentityPaths"/>, in that order.</summary>
    /// <exception cref="SecurityException">One of them can't be examined - it was removed, say.</exception>
    internal static (string Path, MacOsFileIdentity Identity)[] Snapshot(string path, Func<string, MacOsFileIdentity> getIdentity)
    {
        try
        {
            return [.. IdentityPaths(path).Select(p => (p, getIdentity(p)))];
        }
        catch (IOException e)
        {
            throw new SecurityException($"'{path}' or its directory could not be examined ({e.Message}); refusing to load it.", e);
        }
    }

    /// <summary>
    /// Requires that nothing in <paramref name="after"/> differs from <paramref name="verified"/>:
    /// the same file and directories, none written, renamed into or out of, or re-created since.
    /// A change always moves the changed item's inode change time, which only root (by setting
    /// the clock) can move back, so swapping an impostor in and the genuine file back is seen too.
    /// </summary>
    /// <param name="verified">The snapshot taken before the first check.</param>
    /// <param name="after">One taken later.</param>
    /// <param name="loaded">Whether the library has been loaded in between: if so, what was mapped may not be what was verified.</param>
    /// <exception cref="SecurityException">Something changed.</exception>
    internal static void VerifyUnchanged(ReadOnlySpan<(string Path, MacOsFileIdentity Identity)> verified, ReadOnlySpan<(string Path, MacOsFileIdentity Identity)> after, bool loaded)
    {
        for (var i = 0; i < verified.Length; i++)
        {
            if (verified[i].Identity != after[i].Identity)
                throw new SecurityException(loaded
                    ? $"'{verified[i].Path}' changed between being verified and being loaded, so the library that was loaded may not be the one that was verified; it has been unloaded. If nothing was installing the HkdfGuard native library at the time, something running as this user is replacing it: code from the replacement may already have run in this process."
                    : $"'{verified[i].Path}' changed while the HkdfGuard native library was being verified; refusing to load it. Try again once nothing is installing it.");
        }
    }

    /// <summary>
    /// The leaf names dyld looks for in DYLD_LIBRARY_PATH in place of a library loaded by absolute
    /// path (dlopen(3)): the HkdfGuard native library's, and those of the system libraries
    /// MacOsNative binds by absolute path - among them Security.framework, which the signature check
    /// itself runs in. Keep in step with MacOsNative's library paths.
    /// </summary>
    internal static readonly string[] ShadowableLeafNames = [FileName, "libSystem.B.dylib", "CoreFoundation", "Security"];

    /// <summary>
    /// Requires that no library the HkdfGuard native library names by absolute path was mapped from
    /// anywhere else: no loaded image has one's leaf name at another path. dyld can satisfy a
    /// dependency from elsewhere - DYLD_LIBRARY_PATH, the fallback paths - without a word, and
    /// <see cref="RefuseShadowedDependencies"/> only looks before the load, and on one variable. The
    /// names come from the library's own load commands, under its signature. A name dyld resolves
    /// itself (@rpath/, @loader_path/) has no one path to compare, so isn't checked here.
    /// </summary>
    /// <param name="dependencies">The library's dependencies, as its load commands name them.</param>
    /// <param name="loadedImages">Every image dyld has mapped (<see cref="MacOsNative.GetLoadedImagePaths"/>).</param>
    /// <exception cref="SecurityException">A dependency's leaf name was mapped from another path.</exception>
    internal static void VerifyLoadedDependencies(IReadOnlyList<string> dependencies, IReadOnlyList<string> loadedImages)
    {
        foreach (var dependency in dependencies)
        {
            if (!dependency.StartsWith('/'))
                continue;
            var leaf = dependency[(dependency.LastIndexOf('/') + 1)..];
            foreach (var image in loadedImages)
            {
                if (image.EndsWith("/" + leaf, StringComparison.Ordinal) && image != dependency)
                    throw new SecurityException(
                        $"dyld mapped '{image}' in this process, where the HkdfGuard native library loads '{dependency}'; it may be answering in that library's place, so the HkdfGuard native library has been unloaded. Look for DYLD_* variables in the process's environment.");
            }
        }
    }

    /// <summary>
    /// Requires that the file dyld reports having loaded is the one that was verified.
    /// </summary>
    /// <param name="expectedPath">The verified path that was passed to dlopen.</param>
    /// <param name="loadedPath">The path dladdr reports for the loaded library's export, or null if it has no such export or dyld can't say.</param>
    /// <exception cref="SecurityException">They differ.</exception>
    internal static void VerifyLoadedImage(string expectedPath, string? loadedPath)
    {
        if (loadedPath is null)
            throw new SecurityException(
                $"The library loaded for '{expectedPath}' has no '{ProbeExport}' export, or dyld cannot say where it came from; it is not the HkdfGuard native library and has been unloaded.");

        if (loadedPath != expectedPath)
            throw new SecurityException(
                $"dyld loaded '{loadedPath}' in place of the verified '{expectedPath}' (DYLD_LIBRARY_PATH, most likely); it has been unloaded and the HkdfGuard native library was not loaded.");
    }

    /// <summary>
    /// Checks the file and every parent directory up to /: not a symbolic link, owned by one of
    /// <paramref name="trustedOwners"/>, and not writable by anyone else.
    /// </summary>
    /// <exception cref="SecurityException">A path component failed a check.</exception>
    internal static void VerifyLocation(string path, Func<string, UnixFileStatus> getStatus, IReadOnlyCollection<uint> trustedOwners)
    {
        var file = getStatus(path);
        if (file.Type != UnixFileType.RegularFile)
            throw new SecurityException($"'{path}' is not a regular file (it is a {Describe(file.Type)}).");
        VerifyComponent(path, file, trustedOwners);

        for (var directory = ParentOf(path); directory is not null; directory = ParentOf(directory))
        {
            var status = getStatus(directory);
            if (status.Type != UnixFileType.Directory)
                throw new SecurityException($"'{directory}' is not a directory (it is a {Describe(status.Type)}); the library is only loaded through a real path.");
            VerifyComponent(directory, status, trustedOwners);
        }
    }

    internal static void VerifyComponent(string path, UnixFileStatus status, IReadOnlyCollection<uint> trustedOwners)
    {
        // Root owns the system directories above every install (/, /Library, /Users).
        if (status.OwnerId != 0 && !trustedOwners.Contains(status.OwnerId))
            throw new SecurityException(
                $"'{path}' is owned by uid {status.OwnerId}; the HkdfGuard native library is only loaded from a location owned by {DescribeOwners(trustedOwners)}.");

        if (status.Permissions.HasFlag(UnixFileMode.OtherWrite))
            throw new SecurityException($"'{path}' is writable by every user; the HkdfGuard native library is only loaded from a location only its owner can modify.");

        if (status.Permissions.HasFlag(UnixFileMode.GroupWrite)
            && !(status.OwnerId == 0 && status.Permissions.HasFlag(UnixFileMode.StickyBit) && AdministrativeGroups.Contains(status.GroupId) && SharedSystemDirectories.Contains(path)))
            throw new SecurityException(
                $"'{path}' is writable by group {status.GroupId}; the HkdfGuard native library is only loaded from a location only its owner can modify (administrators may also write to the system directories above an install, but only if sticky: {string.Join(", ", SharedSystemDirectories.Order(StringComparer.Ordinal))}). Remove group write (chmod g-w).");

        // An extended ACL entry grants what the mode bits don't show, so only a trusted owner may
        // hold one. A group never may, not even an administrative one on a shared system directory:
        // the entry can grant deleting what is in it, whatever the sticky bit says.
        foreach (var grant in status.AclWriteGrants ?? [])
        {
            if (grant.IsGroup || grant == AclWriteGrant.Unknown || !trustedOwners.Contains(grant.Id))
                throw new SecurityException(
                    $"'{path}' has an access control list entry that lets {grant} change it; the HkdfGuard native library is only loaded from a location only its owner can modify. Remove the entry (chmod -a).");
        }
    }

    /// <summary>Requires a valid code signature that satisfies <see cref="CodeRequirement"/>.</summary>
    /// <param name="path">The library.</param>
    /// <param name="checkSignature">Returns 0 (errSecSuccess) when the signature is valid and satisfies the requirement, else the OSStatus.</param>
    /// <exception cref="SecurityException">The signature is missing, invalid, or from another team.</exception>
    internal static void VerifySignature(string path, Func<string, string, int> checkSignature)
    {
        var status = checkSignature(path, CodeRequirement);
        if (status != 0)
            throw new SecurityException(
                $"'{path}' is not validly signed by the HkdfGuard team ({TeamId}); code signature check failed with OSStatus {status}.");
    }

    /// <summary>
    /// Refuses the library if macOS definitively reports its signing certificate, or its
    /// notarization, revoked (<see cref="MacOsRevocationPolicy"/>). Run after
    /// <see cref="VerifySignature"/>, so any other failure here - the revocation servers
    /// unreachable, most often - only means revocation couldn't be checked.
    /// </summary>
    /// <param name="path">The library.</param>
    /// <param name="checkWithRevocation">The signature check with revocation enforced; returns its OSStatus.</param>
    /// <exception cref="SecurityException">The certificate or notarization has been revoked.</exception>
    internal static void VerifyNotRevoked(string path, Func<string, string, int> checkWithRevocation)
        => MacOsRevocationPolicy.Verify(path, checkWithRevocation(path, CodeRequirement));

    // macOS paths are always '/'-separated, whatever platform runs the tests. Null above /.
    internal static string? ParentOf(string path)
    {
        if (path == "/")
            return null;

        var slash = path.TrimEnd('/').LastIndexOf('/');
        return slash <= 0 ? "/" : path[..slash];
    }

    private static string Describe(UnixFileType type) => type switch
    {
        UnixFileType.SymbolicLink => "symbolic link",
        UnixFileType.Directory => "directory",
        UnixFileType.RegularFile => "regular file",
        _ => "special file",
    };

    private static string DescribeOwners(IReadOnlyCollection<uint> trustedOwners)
        => trustedOwners.Count == 1 ? "root" : "root or the current user";
}
