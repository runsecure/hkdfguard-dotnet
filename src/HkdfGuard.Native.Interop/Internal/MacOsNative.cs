using System.Diagnostics.CodeAnalysis;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using HkdfGuard.Internal;

namespace HkdfGuard.Native.Interop.Internal;

/// <summary>
/// The macOS system calls MacOsNativeLibraryLoader's checks rely on: lstat for ownership,
/// permissions and type; geteuid and getpwuid_r for the user's home; dladdr for which file dyld really loaded; and the Security
/// framework's static code signature check. Every import names a system library by absolute
/// path. The runtime dlopens that path as given, and dyld still looks for its leaf name in every
/// DYLD_LIBRARY_PATH directory first (dlopen(3)) - or, for a framework, in DYLD_FRAMEWORK_PATH - so
/// the loader refuses both before any of these is first called (see
/// MacOsNativeLibraryLoader.RefuseShadowing and ShadowableLeafNames).
/// </summary>
[SupportedOSPlatform("macos")]
[ExcludeFromCodeCoverage(Justification = "Thin P/Invoke bindings to macOS system libraries; the policy they feed is covered by MacOsNativeLibraryLoaderTests on every platform.")]
internal static unsafe partial class MacOsNative
{
    private const string LibSystem = "/usr/lib/libSystem.B.dylib";
    private const string CoreFoundation = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation";
    // Their leaf names are listed again in MacOsNativeLibraryLoader.ShadowableLeafNames: keep both in step.
    private const string Security = "/System/Library/Frameworks/Security.framework/Security";

    // struct stat on arm64, the only architecture the loader runs on (it refuses x64 first, so the
    // x86_64-only "$INODE64" symbol variants are never needed): st_dev int32 @0, st_mode uint16 @4,
    // st_nlink uint16 @6, st_ino uint64 @8, st_uid uint32 @16, st_gid uint32 @20. sizeof(struct stat) is 144; the buffer is larger to be safe.
    private const int StatBufferSize = 256;
    private const int ModeOffset = 4;
    private const int UidOffset = 16;
    private const int GidOffset = 20;

    private const ushort FileTypeMask = 0xF000;    // S_IFMT
    private const ushort RegularFile = 0x8000;     // S_IFREG
    private const ushort DirectoryType = 0x4000;   // S_IFDIR
    private const ushort SymbolicLink = 0xA000;    // S_IFLNK
    private const ushort PermissionMask = 0x0FFF;

    private const uint KCFStringEncodingUtf8 = 0x08000100;
    private const uint KSecCSCheckAllArchitectures = 1 << 0;
    private const uint KSecCSStrictValidate = 1 << 4;
    private const uint KSecCSEnforceRevocationChecks = 1u << 30;

    /// <summary>
    /// lstat: describes the path itself, never what a symbolic link points to; with, for anything
    /// but a symbolic link, who its extended ACL lets change it.
    /// </summary>
    /// <exception cref="IOException">lstat, or reading the ACL, failed</exception>
    public static UnixFileStatus GetStatus(string path)
    {
        var errno = TryGetStatus(path, out var status);
        if (errno != 0)
            throw new IOException($"lstat('{path}') failed with errno {errno}.");
        return status.Type == UnixFileType.SymbolicLink ? status : status with { AclWriteGrants = MacOsAcl.WriteGrants(path) };
    }

    /// <summary>
    /// lstat without throwing: 0 and the status on success, otherwise the errno - so a caller can
    /// tell "nothing there" (ENOENT) from "not allowed to look" (EACCES).
    /// </summary>
    public static int TryGetStatus(string path, out UnixFileStatus status)
    {
        var buffer = stackalloc byte[StatBufferSize];
        if (lstat(path, buffer) != 0)
        {
            status = default;
            return Marshal.GetLastPInvokeError();
        }

        var mode = *(ushort*)(buffer + ModeOffset);
        var type = (mode & FileTypeMask) switch
        {
            RegularFile => UnixFileType.RegularFile,
            DirectoryType => UnixFileType.Directory,
            SymbolicLink => UnixFileType.SymbolicLink,
            _ => UnixFileType.Other,
        };

        status = new UnixFileStatus(*(uint*)(buffer + UidOffset), *(uint*)(buffer + GidOffset), (UnixFileMode)(mode & PermissionMask), type);
        return 0;
    }

    // The rest of struct stat on arm64: st_mtimespec (seconds, nanoseconds; 8 bytes each) @48,
    // st_ctimespec @64, st_size int64 @96.
    private const int DeviceOffset = 0;
    private const int InodeOffset = 8;
    private const int ModifiedOffset = 48;
    private const int ChangedOffset = 64;
    private const int SizeOffset = 96;

    /// <summary>
    /// lstat: which file or directory the path names now, and when it last changed - what the
    /// loader compares before and after loading.
    /// </summary>
    /// <exception cref="IOException">lstat failed</exception>
    public static MacOsFileIdentity GetIdentity(string path)
    {
        var buffer = stackalloc byte[StatBufferSize];
        if (lstat(path, buffer) != 0)
            throw new IOException($"lstat('{path}') failed with errno {Marshal.GetLastPInvokeError()}.");

        return new MacOsFileIdentity(
            *(int*)(buffer + DeviceOffset), *(ulong*)(buffer + InodeOffset), *(long*)(buffer + SizeOffset),
            *(long*)(buffer + ModifiedOffset), *(long*)(buffer + ModifiedOffset + 8),
            *(long*)(buffer + ChangedOffset), *(long*)(buffer + ChangedOffset + 8));
    }

    /// <summary>The errno of a failed lstat on a path whose existence is only being probed.</summary>
    public static int Probe(string path) => TryGetStatus(path, out _);

    public static uint GetEffectiveUserId() => geteuid();

    // struct passwd on arm64 (pwd.h): pw_name @0, pw_passwd @8, pw_uid @16, pw_gid @20, pw_change @24,
    // pw_class @32, pw_gecos @40, pw_dir @48, pw_shell @56, pw_expire @64; 72 bytes.
    private const int PasswdSize = 72;
    private const int PasswdDirOffset = 48;
    private const int ERANGE = 34;

    /// <summary>
    /// This process's effective user's home directory from the account database (getpwuid_r), or
    /// null if there's no entry or it can't be read. Unlike the HOME environment variable, which
    /// the runtime's UserProfile honours, whoever launches the process can't redirect it.
    /// </summary>
    public static string? GetAccountHomeDirectory()
    {
        var passwd = stackalloc byte[PasswdSize];
        for (var size = 4096; size <= 1 << 20; size *= 2)
        {
            var buffer = new byte[size];
            fixed (byte* b = buffer)
            {
                IntPtr result = 0;
                var rc = getpwuid_r(geteuid(), passwd, b, (nuint)size, &result);
                if (rc == ERANGE)
                    continue;
                if (rc != 0 || result == 0)
                    return null;
                return Marshal.PtrToStringUTF8(*(IntPtr*)(passwd + PasswdDirOffset));
            }
        }
        return null;
    }

    /// <summary>
    /// dladdr: the file dyld actually mapped the code at <paramref name="address"/> from, or null
    /// if dyld doesn't know the address. This is what was loaded, as opposed to what was asked for.
    /// </summary>
    public static string? GetImagePath(IntPtr address)
    {
        // Dl_info: dli_fname, dli_fbase, dli_sname, dli_saddr - four pointers.
        var info = stackalloc IntPtr[4];
        return dladdr(address, info) != 0 ? Marshal.PtrToStringUTF8(info[0]) : null;
    }

    /// <summary>
    /// The path of every image dyld has mapped into this process, as dyld names it
    /// (_dyld_get_image_name): an image from the shared cache by its install name.
    /// </summary>
    public static IReadOnlyList<string> GetLoadedImagePaths()
    {
        var count = _dyld_image_count();
        var paths = new List<string>((int)count);
        for (var i = 0u; i < count; i++)
        {
            // Null if another thread unloaded the image in the meantime.
            if (Marshal.PtrToStringUTF8(_dyld_get_image_name(i)) is { } path)
                paths.Add(path);
        }
        return paths;
    }

    /// <summary>
    /// SecStaticCodeCheckValidity against <paramref name="requirementText"/>, for every architecture
    /// in the file, with strict validation.
    /// </summary>
    /// <returns>0 (errSecSuccess) if valid and satisfied, otherwise the failing OSStatus.</returns>
    public static int CheckCodeSignature(string path, string requirementText)
        => CheckCodeSignature(path, requirementText, KSecCSCheckAllArchitectures | KSecCSStrictValidate);

    /// <summary>
    /// <see cref="CheckCodeSignature(string, string)"/> with kSecCSEnforceRevocationChecks: the
    /// signer's certificates are checked for revocation with Apple's servers, whatever the user's
    /// preference. Which results refuse the load is <see cref="MacOsRevocationPolicy"/>'s to say.
    /// </summary>
    /// <returns>0 (errSecSuccess) if valid, satisfied and not revoked, otherwise the failing OSStatus.</returns>
    public static int CheckCodeSignatureRevocation(string path, string requirementText)
        => CheckCodeSignature(path, requirementText, KSecCSCheckAllArchitectures | KSecCSStrictValidate | KSecCSEnforceRevocationChecks);

    private static int CheckCodeSignature(string path, string requirementText, uint flags)
    {
        IntPtr url = 0, code = 0, requirementString = 0, requirement = 0;
        try
        {
            var pathBytes = Encoding.UTF8.GetBytes(path);
            fixed (byte* p = pathBytes)
                url = CFURLCreateFromFileSystemRepresentation(0, p, pathBytes.Length, 0);
            if (url == 0)
                return -1;

            var status = SecStaticCodeCreateWithPath(url, 0, out code);
            if (status != 0)
                return status;

            requirementString = CFStringCreateWithCString(0, requirementText, KCFStringEncodingUtf8);
            if (requirementString == 0)
                return -1;

            status = SecRequirementCreateWithString(requirementString, 0, out requirement);
            if (status != 0)
                return status;

            return SecStaticCodeCheckValidity(code, flags, requirement);
        }
        finally
        {
            foreach (var reference in (ReadOnlySpan<IntPtr>)[requirement, requirementString, code, url])
            {
                if (reference != 0)
                    CFRelease(reference);
            }
        }
    }

    [LibraryImport(LibSystem, EntryPoint = "lstat", StringMarshalling = StringMarshalling.Utf8, SetLastError = true)]
    private static partial int lstat(string path, byte* buffer);

    [LibraryImport(LibSystem)]
    private static partial uint geteuid();

    [LibraryImport(LibSystem)]
    private static partial int dladdr(IntPtr address, IntPtr* info);

    [LibraryImport(LibSystem)]
    private static partial uint _dyld_image_count();

    [LibraryImport(LibSystem)]
    private static partial IntPtr _dyld_get_image_name(uint index);

    [LibraryImport(LibSystem)]
    private static partial int getpwuid_r(uint uid, byte* passwd, byte* buffer, nuint bufferSize, IntPtr* result);

    [LibraryImport(CoreFoundation)]
    private static partial IntPtr CFURLCreateFromFileSystemRepresentation(IntPtr allocator, byte* buffer, nint length, byte isDirectory);

    [LibraryImport(CoreFoundation, StringMarshalling = StringMarshalling.Utf8)]
    private static partial IntPtr CFStringCreateWithCString(IntPtr allocator, string text, uint encoding);

    [LibraryImport(CoreFoundation)]
    private static partial void CFRelease(IntPtr reference);

    [LibraryImport(Security)]
    private static partial int SecStaticCodeCreateWithPath(IntPtr path, uint flags, out IntPtr staticCode);

    [LibraryImport(Security)]
    private static partial int SecRequirementCreateWithString(IntPtr text, uint flags, out IntPtr requirement);

    [LibraryImport(Security)]
    private static partial int SecStaticCodeCheckValidity(IntPtr staticCode, uint flags, IntPtr requirement);
}

/// <summary>
/// Which file or directory a path names and when it last changed: device and inode, size, and the
/// modification and inode change times in seconds and nanoseconds. The change time moves on every
/// write, rename, link or attribute change, and can't be set back without setting the clock.
/// </summary>
internal readonly record struct MacOsFileIdentity(int Device, ulong Inode, long Size, long ModifiedSeconds, long ModifiedNanoseconds, long ChangedSeconds, long ChangedNanoseconds);
