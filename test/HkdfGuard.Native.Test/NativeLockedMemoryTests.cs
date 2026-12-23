using System.Diagnostics;
using HkdfGuard.Native;

namespace HkdfGuard.Native.Test;

public class NativeLockedMemoryTests
{
    [Theory]
    [InlineData(0, 0, 4096)]
    [InlineData(8, 0, 4096 + (8 * 28 * 1024))]          // the default key file sessions
    [InlineData(8, 16, 4096 + (24 * 28 * 1024))]        // and the default wrapped-key sessions
    [InlineData(int.MaxValue, int.MaxValue, 4096 + (2L * int.MaxValue * 28 * 1024))]
    public void BytesFor_Is4KiB_Plus28KiBASession(int keyFiles, int wrapped, long expected)
        => Assert.Equal(expected, NativeLockedMemory.BytesFor(keyFiles, wrapped));

    [Fact]
    public void ANegativeCount_IsRefused()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => NativeLockedMemory.BytesFor(-1, 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => NativeLockedMemory.Reserve(0, -1));
    }

    [Fact]
    public void Reserve_AddsOnlyWhatItHasntAlready_AndNothingOffWindows()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(0, NativeLockedMemory.Reserve(8, 16));
            Assert.Equal(0, NativeLockedMemory.Reserved);
            return;
        }

        // The test host may have raised it already (WindowsLockedMemory-style); measure from here.
        var before = NativeLockedMemory.Reserved;
        using var self = Process.GetCurrentProcess();
        var minimum = (long)self.MinWorkingSet;

        var target = Math.Max(before, NativeLockedMemory.BytesFor(8, 16)) + NativeLockedMemory.BytesPerSession;
        var sessions = (int)((target - NativeLockedMemory.BytesPerProcess) / NativeLockedMemory.BytesPerSession);
        var added = NativeLockedMemory.Reserve(sessions, 0);
        self.Refresh();

        Assert.Equal(NativeLockedMemory.BytesFor(sessions, 0) - before, added);
        Assert.Equal(minimum + added, (long)self.MinWorkingSet);
        Assert.Equal(0, NativeLockedMemory.Reserve(sessions, 0));
        Assert.Equal(0, NativeLockedMemory.Reserve(sessions - 1, 0));
    }
}
