using System.Diagnostics;
using System.Runtime.CompilerServices;

namespace HkdfGuard.Native.Interop.Test.TestHelpers;

/// <summary>
/// Raises this test process's working set on Windows, as the native library's admin guide
/// ("Locked memory and the working set") asks of every host. The Windows library locks each
/// session's keys into RAM with VirtualLock - 28 KiB a session, 4 KiB more once per process -
/// and VirtualLock is limited by the process's minimum working set, which by default (200 KiB)
/// fits about six sessions. The library never raises it itself. Tests running in parallel open
/// more than that, and the open past the limit fails with MemoryProtectionFailed (-118).
/// </summary>
internal static class WindowsLockedMemory
{
    /// <summary>
    /// Room for 64 key file sessions and 64 wrapped-key sessions: more than the tests hold at once.
    /// Not the policy's ceilings - SessionMaxWrappedSessions goes up to 256 - which a process holding
    /// that many would size for itself (NativeLockedMemory.Reserve).
    /// </summary>
    internal const long ExtraBytes = 4096 + (28 * 1024 * (64 + 64));

#pragma warning disable CA2255 // A module initializer is the point: before any test opens a session.
    [ModuleInitializer]
#pragma warning restore CA2255
    internal static void Raise()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            using var self = Process.GetCurrentProcess();
            // The maximum first: the minimum can't exceed it.
            self.MaxWorkingSet = (nint)((long)self.MaxWorkingSet + ExtraBytes);
            self.MinWorkingSet = (nint)((long)self.MinWorkingSet + ExtraBytes);
        }
        catch (System.ComponentModel.Win32Exception)
        {
            // A throwing module initializer would fail every test in the assembly, including on
            // machines without the native library. Without the room, a test that runs out fails
            // with MemoryProtectionFailed, whose message says to raise the working set.
        }
    }
}
