using System.Buffers.Binary;
using System.Security;
using System.Text;
using HkdfGuard.Native.Interop.Internal;
using HkdfGuard.Native.Interop.Test.TestHelpers;

namespace HkdfGuard.Native.Interop.Test;

/// <summary>The version the native library states in its own note, against synthetic ELF images.</summary>
public class ElfVersionNoteTests
{
    // One note, its name and contents padded to alignment.
    private static byte[] Note(string name, uint type, byte[] contents, int alignment = 4)
    {
        var contentsAt = Padded(12 + name.Length);
        var note = new byte[contentsAt + Padded(contents.Length)];
        BinaryPrimitives.WriteUInt32LittleEndian(note, (uint)name.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(note.AsSpan(4), (uint)contents.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(note.AsSpan(8), type);
        Encoding.ASCII.GetBytes(name).CopyTo(note, 12);
        contents.CopyTo(note, contentsAt);
        return note;

        int Padded(int size) => (size + alignment - 1) / alignment * alignment;
    }

    private static byte[] VersionNote(string version, int alignment = 4) => Note("HKDFGuard\0", 1, Encoding.ASCII.GetBytes(version), alignment);

    private static byte[] BuildId => Note("GNU\0", 3, new byte[20]);

    // A minimal ELF image with one PT_NOTE segment, of the alignment given, per element of segments.
    private static byte[] Image(int alignment, params byte[][] segments)
    {
        var headers = new byte[64 + 56 * segments.Length];
        new byte[] { 0x7F, (byte)'E', (byte)'L', (byte)'F', 2, 1, 1 }.CopyTo(headers, 0);
        BinaryPrimitives.WriteUInt64LittleEndian(headers.AsSpan(32), 64);
        BinaryPrimitives.WriteUInt16LittleEndian(headers.AsSpan(54), 56);
        BinaryPrimitives.WriteUInt16LittleEndian(headers.AsSpan(56), (ushort)segments.Length);
        var offset = headers.Length;
        for (var i = 0; i < segments.Length; i++)
        {
            var entry = headers.AsSpan(64 + i * 56);
            BinaryPrimitives.WriteUInt32LittleEndian(entry, 4);
            BinaryPrimitives.WriteUInt64LittleEndian(entry[8..], (ulong)offset);
            BinaryPrimitives.WriteUInt64LittleEndian(entry[32..], (ulong)segments[i].Length);
            BinaryPrimitives.WriteUInt64LittleEndian(entry[48..], (ulong)alignment);
            offset += segments[i].Length;
        }

        return [.. headers, .. segments.SelectMany(s => s)];
    }

    private static string? Parse(byte[] image)
        => ElfDependencies.ReadVersionNote("test.so", (offset, count) => offset + count <= image.Length ? image.AsSpan((int)offset, count).ToArray() : null);

    private static byte[] WithSize(int at)
    {
        var note = VersionNote("0.9.5");
        BinaryPrimitives.WriteUInt32LittleEndian(note.AsSpan(at), uint.MaxValue);
        return Image(4, note);
    }

    public static TheoryData<string, byte[]> WithVersion => new()
    {
        { "alone", Image(4, VersionNote("0.9.5")) },
        { "after the build id", Image(4, [.. BuildId, .. VersionNote("0.9.5")]) },
        { "in a later segment", Image(4, BuildId, VersionNote("0.9.5")) },
        { "in an 8-byte aligned one", Image(8, [.. Note("GNU\0", 5, new byte[12], 8), .. VersionNote("0.9.5", 8)]) },
        { "without trailing padding", Image(4, VersionNote("0.9.5")[..(24 + 5)]) },
        { "beside another type of it", Image(4, [.. Note("HKDFGuard\0", 2, [(byte)'x']), .. VersionNote("0.9.5")]) },
    };

    [Theory]
    [MemberData(nameof(WithVersion))]
    public void TheVersionNote_IsFoundAmongOthers(string where, byte[] image) => Assert.True(Parse(image) == "0.9.5", where);

    public static TheoryData<string, byte[]> WithoutVersion => new()
    {
        { "only a build id", Image(4, BuildId) },
        { "a similar name", Image(4, Note("HKDFGuard", 1, Encoding.ASCII.GetBytes("0.9.5"))) },
        { "an empty segment", Image(4, [[]]) },
    };

    [Theory]
    [MemberData(nameof(WithoutVersion))]
    public void AFileWithoutOne_HasNone(string what, byte[] image) => Assert.True(Parse(image) is null, what);

    public static TheoryData<string, byte[]> Malformed => new()
    {
        { "states its version twice", Image(4, [.. VersionNote("0.9.5"), .. VersionNote("9.9.9")]) },
        { "states its version twice", Image(4, VersionNote("0.9.5"), VersionNote("0.9.5")) },
        { "a note runs past its segment", WithSize(4) },
        { "a note runs past its segment", WithSize(0) },
        { "a note is cut short", Image(4, [.. VersionNote("0.9.5"), 1, 0, 0, 0]) },
        { "its note segment runs past the end of the file", Image(4, VersionNote("0.9.5"))[..^8] },
    };

    [Theory]
    [MemberData(nameof(Malformed))]
    public void MalformedNotes_AreRefused(string reason, byte[] image)
    {
        var ex = Assert.Throws<SecurityException>(() => Parse(image));

        Assert.Contains("test.so", ex.Message);
        Assert.Contains(reason, ex.Message);
    }

    [Fact]
    public void AFile_IsRead_AndOneThatCannotBeRead_IsRefused()
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(path, Image(4, VersionNote("0.9.5")));
            Assert.Equal("0.9.5", ElfDependencies.ReadVersionNote(path));
        }
        finally
        {
            File.Delete(path);
        }

        Assert.Throws<SecurityException>(() => ElfDependencies.ReadVersionNote(path));
    }

    [LinuxFact]
    public void TheVersionAFileStates_Decides_BeforeAnyPackageRecord()
    {
        // Nothing owns this file, so its package's version would refuse it either way.
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(path, Image(4, VersionNote("0.9.5")));
            LinuxLibraryVersion.Verify(path, path);

            File.WriteAllBytes(path, Image(4, VersionNote("0.9.3")));
            var ex = Assert.Throws<SecurityException>(() => LinuxLibraryVersion.Verify(path, path));
            Assert.Contains("older than the minimum", ex.Message);
        }
        finally
        {
            File.Delete(path);
        }
    }
}
