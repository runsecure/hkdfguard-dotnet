using System.Diagnostics;

namespace HkdfGuard.Native;

/// <summary>
/// Makes room, on Windows, for the memory the native library locks into RAM: 28 KiB for each open
/// key file or wrapped key (a session), and 4 KiB once per process. Windows lets a process lock no
/// more than its minimum working set - by default about six sessions' worth - and the library never
/// raises it itself, so an open past it fails with MemoryProtectionFailed. Call
/// <see cref="Reserve"/> once at startup, before the first key is opened, with the most sessions
/// the process holds at once: at most the policy's SessionMaxSessions key files (8 by default) and
/// SessionMaxWrappedSessions wrapped keys (16 by default). Elsewhere it does nothing: Linux and
/// macOS limit locked memory per user, by ulimit or not at all.
/// </summary>
public static class NativeLockedMemory
{
    /// <summary>What the library locks for each session.</summary>
    public const int BytesPerSession = 28 * 1024;

    /// <summary>What it locks once per process.</summary>
    public const int BytesPerProcess = 4 * 1024;

    private static readonly Lock Gate = new();
    private static long _reserved;

    /// <summary>The bytes <see cref="Reserve"/> has added to the working set so far.</summary>
    public static long Reserved
    {
        get
        {
            lock (Gate)
                return _reserved;
        }
    }

    /// <summary>
    /// The room <paramref name="keyFileSessions"/> key-file sessions and
    /// <paramref name="wrappedKeySessions"/> wrapped-key sessions need: 4 KiB plus 28 KiB each.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">Either is negative.</exception>
    public static long BytesFor(int keyFileSessions, int wrappedKeySessions)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(keyFileSessions);
        ArgumentOutOfRangeException.ThrowIfNegative(wrappedKeySessions);
        return BytesPerProcess + (long)BytesPerSession * ((long)keyFileSessions + wrappedKeySessions);
    }

    /// <summary>
    /// On Windows, raises this process's maximum and then minimum working set (the minimum can't
    /// exceed the maximum) so that the sessions fit, adding only what earlier calls haven't: calling
    /// it again with the same numbers changes nothing, and with larger ones adds the difference.
    /// It never lowers them. Through Process.MaxWorkingSet and MinWorkingSet, so the limits stay
    /// soft: Windows can still trim the process, but not below what it has locked.
    /// </summary>
    /// <param name="keyFileSessions">The most key files the process holds open at once.</param>
    /// <param name="wrappedKeySessions">The most wrapped keys it holds at once.</param>
    /// <returns>The bytes added by this call; 0 off Windows or when there was room already.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Either is negative.</exception>
    /// <exception cref="System.ComponentModel.Win32Exception">Windows refused the new working set
    /// (it would exceed what the system allows, or the account lacks the right to raise it).</exception>
    public static long Reserve(int keyFileSessions, int wrappedKeySessions)
    {
        var wanted = BytesFor(keyFileSessions, wrappedKeySessions);
        if (!OperatingSystem.IsWindows())
            return 0;

        lock (Gate)
        {
            var more = wanted - _reserved;
            if (more <= 0)
                return 0;

            using var self = Process.GetCurrentProcess();
            self.MaxWorkingSet = (nint)((long)self.MaxWorkingSet + more);
            self.MinWorkingSet = (nint)((long)self.MinWorkingSet + more);
            _reserved = wanted;
            return more;
        }
    }
}
