namespace HkdfGuard.Native.Interop.Internal;

/// <summary>
/// The names the native library would have as a DllImport target. Nothing in this assembly imports
/// it by name: every function is called through a pointer from the verified handle
/// (<see cref="FunctionPointerApi"/>). <see cref="NativeLibraryResolver"/> still recognizes the
/// names, so that if one is ever imported it goes to the verifying loader, and another platform's
/// is refused rather than searched for.
/// </summary>
internal static class NativeLibraryNames
{
    public const string Windows = "HkdfGuard.Kms.Windows.v1";
    public const string MacOs = "hkdfguard_v1";
    public const string Linux = "HkdfGuard.Kms.Linux.v1";
}
