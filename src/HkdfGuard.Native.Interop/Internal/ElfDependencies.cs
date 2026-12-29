using System.Buffers.Binary;
using System.Security;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace HkdfGuard.Native.Interop.Internal;

/// <summary>
/// Reads the DT_NEEDED entries - the shared libraries an ELF object asks the dynamic linker to load
/// - its DT_RPATH and DT_RUNPATH search paths, the PT_INTERP path - the dynamic linker an executable
/// names - and the version the native library states in a note, from a 64-bit little-endian
/// ELF file (x86-64 and arm64 Linux). Only the ELF header, the program headers, the interpreter
/// path, the notes, the dynamic segment and its string table are read, each bounded. Anything malformed is
/// refused: the caller is deciding whether to trust what the file pulled into the process.
/// </summary>
internal static class ElfDependencies
{
    private const int HeaderSize = 64;
    private const int ProgramHeaderSize = 56;
    private const int DynamicEntrySize = 16;
    private const int MaxProgramHeaders = 4096;
    private const int MaxSegmentBytes = 1 << 20;

    // PT_INTERP is a path: PATH_MAX.
    private const int MaxInterpreterBytes = 4096;

    private const uint PtLoad = 1;
    private const uint PtDynamic = 2;
    private const uint PtInterp = 3;
    private const uint PtNote = 4;

    // The type of the note holding the native library's version; VersionNoteName is its owner.
    private const uint VersionNoteType = 1;
    private const int NoteHeaderSize = 12;

    private const long DtNull = 0;
    private const long DtNeeded = 1;
    private const long DtStrTab = 5;
    private const long DtStrSz = 10;
    private const long DtRPath = 15;
    private const long DtRunPath = 29;

    private static ReadOnlySpan<byte> VersionNoteName => "HKDFGuard\0"u8;

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>The DT_NEEDED names of the ELF file at <paramref name="path"/>, in file order.</summary>
    /// <exception cref="SecurityException">The file can't be read, or is not a well-formed 64-bit little-endian ELF object.</exception>
    public static IReadOnlyList<string> ReadNeeded(string path) => ReadFile(path, ReadNeeded);

    /// <summary>
    /// The DT_RPATH and DT_RUNPATH of the ELF file at <paramref name="path"/>, each null if it has none.
    /// </summary>
    /// <exception cref="SecurityException">The file can't be read, or is not a well-formed 64-bit little-endian ELF object.</exception>
    public static (string? RPath, string? RunPath) ReadSearchPaths(string path) => ReadFile(path, ReadSearchPaths);

    /// <summary>
    /// The PT_INTERP path of the ELF file at <paramref name="path"/> - for an executable, the
    /// dynamic linker the kernel started it with - or null if it has none.
    /// </summary>
    /// <exception cref="SecurityException">The file can't be read, or is not a well-formed 64-bit little-endian ELF object.</exception>
    public static string? ReadInterpreter(string path) => ReadFile(path, ReadInterpreter);

    /// <summary>
    /// The version the native library at <paramref name="path"/> states in its own note, or null for a
    /// file without one, as every release before 0.9.5 is.
    /// </summary>
    /// <exception cref="SecurityException">The file can't be read, is not a well-formed 64-bit little-endian ELF object, or states two versions.</exception>
    public static string? ReadVersionNote(string path) => ReadFile(path, ReadVersionNote);

    // Opens path and parses it with parse, reporting a file that can't be opened or read as the
    // SecurityException every caller handles: the check fails closed, with the exception it documents.
    internal static T ReadFile<T>(string path, Func<string, Func<long, int, byte[]?>, T> parse)
    {
        try
        {
            using var file = UnlockedFile.OpenForReading(path);
            return parse(path, Reader(file));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new SecurityException($"'{path}' could not be read to check it: {e.Message}", e);
        }
    }

    // Reads exactly count bytes at offset, or returns null if the file is shorter.
    private static Func<long, int, byte[]?> Reader(SafeFileHandle file) => (offset, count) =>
    {
        var buffer = new byte[count];
        var total = 0;
        while (total < count)
        {
            var read = RandomAccess.Read(file, buffer.AsSpan(total), offset + total);
            if (read == 0)
                break;
            total += read;
        }

        return total == count ? buffer : null;
    };

    /// <param name="path">The file's name, for messages.</param>
    /// <param name="read">Reads exactly count bytes at offset, or returns null if the file is shorter.</param>
    internal static string? ReadInterpreter(string path, Func<long, int, byte[]?> read)
    {
        var (programHeaders, programHeaderSize, programHeaderCount) = ReadProgramHeaders(path, read);
        for (var i = 0; i < programHeaderCount; i++)
        {
            var entry = programHeaders.AsSpan(i * programHeaderSize, programHeaderSize);
            if (BinaryPrimitives.ReadUInt32LittleEndian(entry) != PtInterp)
                continue;

            var offset = ToOffset(path, BinaryPrimitives.ReadUInt64LittleEndian(entry[8..]));
            var fileSize = BinaryPrimitives.ReadUInt64LittleEndian(entry[32..]);
            if (fileSize is 0 or > MaxInterpreterBytes)
                throw Malformed(path, "its interpreter path is empty or implausibly long");

            var raw = Read(path, read, offset, (int)fileSize, "interpreter path");
            var end = Array.IndexOf(raw, (byte)0);
            if (end <= 0)
                throw Malformed(path, "its interpreter path is not a NUL-terminated string");

            return Encoding.UTF8.GetString(raw, 0, end);
        }

        return null;
    }

    /// <summary>
    /// The version note among the PT_NOTE segments: owner "HKDFGuard", type 1, the version as text
    /// (hkdfguard-native-linux, src/version_note.rs). Null if there is none.
    /// </summary>
    /// <param name="path">The file's name, for messages.</param>
    /// <param name="read">Reads exactly count bytes at offset, or returns null if the file is shorter.</param>
    /// <exception cref="SecurityException">The notes are malformed, or there are two version notes.</exception>
    internal static string? ReadVersionNote(string path, Func<long, int, byte[]?> read)
    {
        var (programHeaders, programHeaderSize, programHeaderCount) = ReadProgramHeaders(path, read);
        string? version = null;
        for (var i = 0; i < programHeaderCount; i++)
        {
            var entry = programHeaders.AsSpan(i * programHeaderSize, programHeaderSize);
            if (BinaryPrimitives.ReadUInt32LittleEndian(entry) != PtNote)
                continue;

            var offset = ToOffset(path, BinaryPrimitives.ReadUInt64LittleEndian(entry[8..]));
            var size = ToSize(path, BinaryPrimitives.ReadUInt64LittleEndian(entry[32..]), "note segment");
            // A note's name and contents are each padded to the segment's alignment, 4 or 8.
            var alignment = BinaryPrimitives.ReadUInt64LittleEndian(entry[48..]) == 8 ? 8L : 4L;
            var notes = Read(path, read, offset, size, "note segment");
            for (var at = 0L; at < notes.Length;)
            {
                var remaining = notes.AsSpan((int)at);
                if (remaining.Length < NoteHeaderSize)
                    throw Malformed(path, "a note is cut short");

                // Sums of 32-bit sizes: they can't overflow 64 bits.
                long nameSize = BinaryPrimitives.ReadUInt32LittleEndian(remaining);
                var contentsAt = Align(NoteHeaderSize + nameSize, alignment);
                var end = contentsAt + BinaryPrimitives.ReadUInt32LittleEndian(remaining[4..]);
                if (end > remaining.Length)
                    throw Malformed(path, "a note runs past its segment");

                if (BinaryPrimitives.ReadUInt32LittleEndian(remaining[8..]) == VersionNoteType
                    && remaining.Slice(NoteHeaderSize, (int)nameSize).SequenceEqual(VersionNoteName))
                {
                    if (version is not null)
                        throw Malformed(path, "it states its version twice");
                    version = Encoding.Latin1.GetString(remaining[(int)contentsAt..(int)end]);
                }

                at += Align(end, alignment);
            }
        }

        return version;

        static long Align(long value, long alignment) => (value + alignment - 1) & -alignment;
    }

    /// <param name="path">The file's name, for messages.</param>
    /// <param name="read">Reads exactly count bytes at offset, or returns null if the file is shorter.</param>
    internal static IReadOnlyList<string> ReadNeeded(string path, Func<long, int, byte[]?> read)
        => ReadDynamic(path, read).Needed;

    /// <param name="path">The file's name, for messages.</param>
    /// <param name="read">Reads exactly count bytes at offset, or returns null if the file is shorter.</param>
    internal static (string? RPath, string? RunPath) ReadSearchPaths(string path, Func<long, int, byte[]?> read)
    {
        var dynamic = ReadDynamic(path, read);
        return (dynamic.RPath, dynamic.RunPath);
    }

    // The dynamic segment's DT_NEEDED names, in file order, and its DT_RPATH and DT_RUNPATH.
    private static (IReadOnlyList<string> Needed, string? RPath, string? RunPath) ReadDynamic(string path, Func<long, int, byte[]?> read)
    {
        var (programHeaders, programHeaderSize, programHeaderCount) = ReadProgramHeaders(path, read);
        var loads = new List<(ulong VirtualAddress, ulong FileSize, long Offset)>();
        (long Offset, int Size)? dynamic = null;
        for (var i = 0; i < programHeaderCount; i++)
        {
            var entry = programHeaders.AsSpan(i * programHeaderSize, programHeaderSize);
            var type = BinaryPrimitives.ReadUInt32LittleEndian(entry);
            var offset = ToOffset(path, BinaryPrimitives.ReadUInt64LittleEndian(entry[8..]));
            var virtualAddress = BinaryPrimitives.ReadUInt64LittleEndian(entry[16..]);
            var fileSize = BinaryPrimitives.ReadUInt64LittleEndian(entry[32..]);

            if (type == PtLoad)
                loads.Add((virtualAddress, fileSize, offset));
            else if (type == PtDynamic)
                dynamic = (offset, ToSize(path, fileSize, "dynamic segment"));
        }

        if (dynamic is not { } segment)
            return ([], null, null);

        var neededOffsets = new List<ulong>();
        ulong? rpathOffset = null;
        ulong? runpathOffset = null;
        ulong? stringTableAddress = null;
        ulong? stringTableSize = null;
        var entries = Read(path, read, segment.Offset, segment.Size - segment.Size % DynamicEntrySize, "dynamic segment");
        for (var at = 0; at + DynamicEntrySize <= entries.Length; at += DynamicEntrySize)
        {
            var tag = BinaryPrimitives.ReadInt64LittleEndian(entries.AsSpan(at));
            var value = BinaryPrimitives.ReadUInt64LittleEndian(entries.AsSpan(at + 8));
            if (tag == DtNull)
                break;
            if (tag == DtNeeded)
                neededOffsets.Add(value);
            else if (tag == DtRPath)
                rpathOffset = value;
            else if (tag == DtRunPath)
                runpathOffset = value;
            else if (tag == DtStrTab)
                stringTableAddress = value;
            else if (tag == DtStrSz)
                stringTableSize = value;
        }

        if (neededOffsets.Count == 0 && rpathOffset is null && runpathOffset is null)
            return ([], null, null);
        if (stringTableAddress is not { } address || stringTableSize is not { } size)
            throw Malformed(path, "it names dependencies or search paths but has no string table");

        // DT_STRTAB is a virtual address; the PT_LOAD segment containing it maps it to the file.
        var containing = loads.FirstOrDefault(l => address >= l.VirtualAddress && address - l.VirtualAddress < l.FileSize);
        if (containing == default)
            throw Malformed(path, "its string table lies outside every loaded segment");

        // Both terms come from the file: a sum past a file offset's range is malformed, not an overflow.
        var stringsOffset = address - containing.VirtualAddress <= (ulong)(long.MaxValue - containing.Offset)
            ? containing.Offset + (long)(address - containing.VirtualAddress)
            : throw Malformed(path, "its string table's file offset is out of range");
        var strings = Read(path, read, stringsOffset, ToSize(path, size, "string table"), "string table");
        string String(ulong offset, string what)
        {
            var end = offset < (ulong)strings.Length ? Array.IndexOf(strings, (byte)0, (int)offset) : -1;
            if (end < 0)
                throw Malformed(path, $"{what} runs past its string table");
            // Strictly: a lossy decoding would name some other file or folder than the linker reads.
            try
            {
                return StrictUtf8.GetString(strings, (int)offset, end - (int)offset);
            }
            catch (DecoderFallbackException)
            {
                throw Malformed(path, $"{what} isn't valid UTF-8");
            }
        }

        var names = new List<string>(neededOffsets.Count);
        foreach (var offset in neededOffsets)
            names.Add(String(offset, "a dependency name"));

        return (names,
            rpathOffset is { } r ? String(r, "its DT_RPATH") : null,
            runpathOffset is { } u ? String(u, "its DT_RUNPATH") : null);
    }

    // Validates the ELF header and returns the program header table, the size of one entry and the
    // number of entries.
    private static (byte[] Table, int EntrySize, int Count) ReadProgramHeaders(string path, Func<long, int, byte[]?> read)
    {
        var header = Read(path, read, 0, HeaderSize, "ELF header");
        if (header[0] != 0x7F || header[1] != (byte)'E' || header[2] != (byte)'L' || header[3] != (byte)'F')
            throw Malformed(path, "it is not an ELF file");
        if (header[4] != 2 || header[5] != 1)
            throw Malformed(path, "it is not a 64-bit little-endian ELF file");

        var programHeaderOffset = ToOffset(path, BinaryPrimitives.ReadUInt64LittleEndian(header.AsSpan(32)));
        var programHeaderSize = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(54));
        var programHeaderCount = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(56));
        if (programHeaderSize < ProgramHeaderSize || programHeaderCount is 0 or > MaxProgramHeaders)
            throw Malformed(path, "its program header table is malformed");

        // Both fields are 16-bit, so their product can reach 256 MB; bound the table like every
        // other region read, before anything is allocated for it.
        var tableBytes = ToSize(path, (ulong)programHeaderSize * programHeaderCount, "program header table");
        return (Read(path, read, programHeaderOffset, tableBytes, "program headers"), programHeaderSize, programHeaderCount);
    }

    private static byte[] Read(string path, Func<long, int, byte[]?> read, long offset, int count, string what)
        => read(offset, count) is { } bytes && bytes.Length == count ? bytes : throw Malformed(path, $"its {what} runs past the end of the file");

    private static long ToOffset(string path, ulong value)
        => value <= long.MaxValue ? (long)value : throw Malformed(path, "a file offset is out of range");

    private static int ToSize(string path, ulong value, string what)
        => value <= MaxSegmentBytes ? (int)value : throw Malformed(path, $"its {what} is implausibly large");

    private static SecurityException Malformed(string path, string reason)
        => new($"'{path}' is not a well-formed ELF shared object: {reason}.");
}
