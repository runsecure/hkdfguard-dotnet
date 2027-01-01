using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;
using HkdfGuard.SecureFile.Test.TestHelpers;

namespace HkdfGuard.SecureFile.Test;

public class TrustedFileTests
{
    private const int Limit = 64;

    private static ValueTask<byte[]> ReadContents(Stream stream, int maxBytes = Limit)
        => TrustedFile.ReadContentsAsync(stream, "secret.enc", maxBytes, CancellationToken.None);

    private static ValueTask<int> ReadContentsLength(Stream stream, int maxBytes = Limit)
        => TrustedFile.ReadContentsAsync(stream, "secret.enc", maxBytes, contents => contents.Length, CancellationToken.None);

    [Fact]
    public async Task ReadContents_ReturnsTheContentsExactly()
    {
        var contents = RandomNumberGenerator.GetBytes(40);

        Assert.Equal(contents, await ReadContents(new MemoryStream(contents)));
    }

    [Fact]
    public async Task ReadContents_ExactlyTheLimit_IsAccepted()
    {
        var contents = RandomNumberGenerator.GetBytes(Limit);

        Assert.Equal(contents, await ReadContents(new MemoryStream(contents)));
        Assert.Equal(Limit, await ReadContentsLength(new MemoryStream(contents)));
    }

    [Fact]
    public async Task ReadContents_AnEmptyFile_IsReturnedEmpty()
    {
        Assert.Empty(await ReadContents(new MemoryStream()));
        Assert.Equal(0, await ReadContentsLength(new MemoryStream()));
    }

    [Fact]
    public async Task ReadContents_OverTheLimit_IsRefused_ReadingOnlyOneBytePast()
    {
        var stream = new MemoryStream(new byte[Limit * 4]);
        var ex = await Assert.ThrowsAsync<InvalidDataException>(async () => await ReadContents(stream));
        Assert.Contains($"larger than {Limit} bytes", ex.Message);
        Assert.Equal(Limit + 1, stream.Position);

        var parsed = false;
        stream = new MemoryStream(new byte[Limit * 4]);
        await Assert.ThrowsAsync<InvalidDataException>(async () =>
            await TrustedFile.ReadContentsAsync(stream, "secret.enc", Limit, _ => parsed = true, CancellationToken.None));
        Assert.False(parsed);
        Assert.Equal(Limit + 1, stream.Position);
    }

    [Fact]
    public async Task ReadContents_AppliesNoKeyFileRules()
    {
        // Exactly 32 bytes looks like a plaintext key, but TrustedFile leaves the contents to its
        // caller.
        var contents = RandomNumberGenerator.GetBytes(32);

        Assert.Equal(contents, await ReadContents(new MemoryStream(contents)));
    }

    [Fact]
    public async Task ReadContents_ParserSeesTheContents_AndItsResultIsReturned()
    {
        var contents = RandomNumberGenerator.GetBytes(40);

        Assert.Equal(contents, await TrustedFile.ReadContentsAsync(new MemoryStream(contents), "secret.enc", Limit,
            span => span.ToArray(), CancellationToken.None));
    }

    [Fact]
    public async Task ReadContents_AParserException_Propagates()
    {
        await Assert.ThrowsAsync<FormatException>(async () =>
            await TrustedFile.ReadContentsAsync<int>(new MemoryStream([1, 2, 3]), "secret.enc", Limit,
                _ => throw new FormatException(), CancellationToken.None));
    }

    [Fact]
    public async Task ReadContents_HonorsCancellation()
    {
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await TrustedFile.ReadContentsAsync(new MemoryStream([1, 2, 3]), "secret.enc", Limit, new CancellationToken(canceled: true)));
    }

    [Fact]
    public void Read_WithTheUserTrusted_ReadsTheFileThroughEitherOverload()
    {
        using var folder = new TrustedTempDirectory();
        var contents = RandomNumberGenerator.GetBytes(40);
        var path = folder.Write("secret.enc", contents);

        Assert.Equal(contents, TrustedFile.Read(path, folder.Trust, Limit));
        Assert.Equal(contents, TrustedFile.Read(path, folder.Trust, Limit, span => span.ToArray()));
    }

    // On Unix, .NET takes a shared flock for FileShare.Read, which fails while anyone - any reader
    // of the file, not just a writer - holds an exclusive one. Opening it with FileShare.None takes
    // that lock here, as another process could.
    [Fact]
    public async Task Read_AFileAnotherReaderHoldsAnExclusiveLockOn_IsStillRead_OnUnix()
    {
        if (OperatingSystem.IsWindows())
            return; // Windows sharing modes are enforced for every open, and other rules apply
        using var folder = new TrustedTempDirectory();
        var contents = RandomNumberGenerator.GetBytes(40);
        var path = folder.Write("secret.enc", contents);

        using var locker = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None);

        Assert.Equal(contents, TrustedFile.Read(path, folder.Trust, Limit));
        Assert.Equal(contents, await TrustedFile.ReadAsync(path, folder.Trust, Limit));
    }

    [Fact]
    public void Read_AFileWhoseAclLetsEveryoneWrite_IsRefused_OnMacOs()
    {
        if (!OperatingSystem.IsMacOS())
            return; // Linux's POSIX ACLs: Read_AFolderWhoseAclLetsAnotherUserWrite_IsRefused_OnLinux.

        using var folder = new TrustedTempDirectory();
        var path = folder.Write("secret.json", "{}");
        Assert.Equal("{}", System.Text.Encoding.UTF8.GetString(TrustedFile.Read(path, folder.Trust, 1024)));

        // The mode bits stay 0644; only the ACL changes.
        ChmodAcl("+a", "everyone allow write", path);

        var ex = Assert.Throws<UnauthorizedAccessException>(() => TrustedFile.Read(path, folder.Trust, 1024));
        Assert.Contains("access control list", ex.Message);
    }

    [Fact]
    public void Read_InAFolderWhoseAclLetsEveryoneAddFiles_IsRefused_OnMacOs()
    {
        if (!OperatingSystem.IsMacOS())
            return;

        using var folder = new TrustedTempDirectory();
        var path = folder.Write("secret.json", "{}");
        ChmodAcl("+a", "everyone allow add_file,delete_child", folder.Path);

        var ex = Assert.Throws<UnauthorizedAccessException>(() => TrustedFile.Read(path, folder.Trust, 1024));
        Assert.Contains(folder.Path, ex.Message);
    }

    [Fact]
    public void Read_AnAclThatOnlyDeniesOrOnlyGrantsReading_IsAccepted_OnMacOs()
    {
        if (!OperatingSystem.IsMacOS())
            return;

        using var folder = new TrustedTempDirectory();
        var path = folder.Write("secret.json", "{}");
        // As a home folder has: "group:everyone deny delete".
        ChmodAcl("+a", "everyone deny delete", folder.Path);
        try
        {
            ChmodAcl("+a", "everyone allow read", path);

            Assert.Equal("{}", System.Text.Encoding.UTF8.GetString(TrustedFile.Read(path, folder.Trust, 1024)));
        }
        finally
        {
            // Or the folder couldn't be deleted.
            ChmodAcl("-N", null, folder.Path);
        }
    }

    [Fact]
    public void Read_AFolderWhoseAclLetsAnotherUserWrite_IsRefused_OnLinux()
    {
        // Under an ACL the group bits are its mask: with the folder's group trusted, a named user's
        // write entry passed as "group write" (Python review M5, Ruby L8).
        if (!OperatingSystem.IsLinux() || !File.Exists("/usr/bin/setfacl"))
            return;

        using var folder = new TrustedTempDirectory();
        var path = folder.Write("secret.json", "{}");
        File.SetUnixFileMode(folder.Path, (UnixFileMode)Convert.ToInt32("775", 8));
        var trust = new KeyFileTrust { UnixUserIds = folder.Trust.UnixUserIds, UnixGroupIds = [GroupOf(folder.Path)] };
        Assert.Equal("{}", System.Text.Encoding.UTF8.GetString(TrustedFile.Read(path, trust, 1024)));

        Run("/usr/bin/setfacl", "-m", "u:65534:rwx", folder.Path);

        var ex = Assert.Throws<UnauthorizedAccessException>(() => TrustedFile.Read(path, trust, 1024));
        Assert.Contains("uid 65534", ex.Message);
        Assert.Contains("setfacl -x", ex.Message);

        // A named entry the mask takes write from, or one that only reads, is no grant.
        Run("/usr/bin/setfacl", "-m", "u:65534:r-x", folder.Path);
        Assert.Equal("{}", System.Text.Encoding.UTF8.GetString(TrustedFile.Read(path, trust, 1024)));
    }

    private static uint GroupOf(string path) => uint.Parse(Run("/usr/bin/stat", "-c", "%g", path).Trim(), System.Globalization.CultureInfo.InvariantCulture);

    private static string Run(string program, params string[] arguments)
    {
        using var process = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(program, arguments)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        })!;
        var output = process.StandardOutput.ReadToEnd();
        var error = process.StandardError.ReadToEnd();
        process.WaitForExit();
        Assert.True(process.ExitCode == 0, $"{program} {string.Join(' ', arguments)} failed: {error}");
        return output;
    }

    private static void ChmodAcl(string operation, string? entry, string path)
    {
        string[] arguments = entry is null ? [operation, path] : [operation, entry, path];
        using var chmod = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("/bin/chmod", arguments) { RedirectStandardError = true })!;
        var error = chmod.StandardError.ReadToEnd();
        chmod.WaitForExit();
        Assert.True(chmod.ExitCode == 0, $"chmod {operation} '{entry}' failed: {error}");
    }

    [HkdfGuard.SecureFile.Test.TestHelpers.NotRootFact]
    public void Read_AFileTheUserOwns_IsRefusedByDefault()
    {
        using var folder = new TrustedTempDirectory();
        var path = folder.Write("secret.enc", RandomNumberGenerator.GetBytes(40));

        Assert.Throws<UnauthorizedAccessException>(() => TrustedFile.Read(path, KeyFileTrust.AdministratorsOnly, Limit));
        Assert.Throws<UnauthorizedAccessException>(() => TrustedFile.Read(path, KeyFileTrust.AdministratorsOnly, Limit, span => span.Length));
    }

    [Fact]
    public void Read_OverTheLimit_IsRefused_WithoutParsing()
    {
        using var folder = new TrustedTempDirectory();
        var path = folder.Write("secret.enc", new byte[Limit + 1]);
        var parsed = false;

        Assert.Throws<InvalidDataException>(() => TrustedFile.Read(path, folder.Trust, Limit));
        Assert.Throws<InvalidDataException>(() => TrustedFile.Read(path, folder.Trust, Limit, _ => parsed = true));
        Assert.False(parsed);
        Assert.Equal(Limit, TrustedFile.Read(folder.Write("exact.enc", new byte[Limit]), folder.Trust, Limit).Length);
    }

    [Fact]
    public void Read_InvalidArguments_AreRefusedBeforeAnythingIsOpened()
    {
        var trust = KeyFileTrust.AdministratorsOnly;
        Assert.Throws<ArgumentException>(() => TrustedFile.Read("", trust, Limit));
        Assert.Throws<ArgumentNullException>(() => TrustedFile.Read("secret.enc", null!, Limit));
        Assert.Throws<ArgumentOutOfRangeException>(() => TrustedFile.Read("secret.enc", trust, 0));
        Assert.Throws<ArgumentNullException>(() => TrustedFile.Read<int>("secret.enc", trust, Limit, null!));
    }

    [Fact]
    public async Task ReadAsync_InvalidArguments_AreRefusedBeforeAnythingIsOpened()
    {
        var trust = KeyFileTrust.AdministratorsOnly;

        await Assert.ThrowsAsync<ArgumentException>(async () => await TrustedFile.ReadAsync("", trust, Limit));
        await Assert.ThrowsAsync<ArgumentNullException>(async () => await TrustedFile.ReadAsync(null!, trust, Limit));
        await Assert.ThrowsAsync<ArgumentNullException>(async () => await TrustedFile.ReadAsync("secret.enc", null!, Limit));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(async () => await TrustedFile.ReadAsync("secret.enc", trust, 0));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(async () => await TrustedFile.ReadAsync("secret.enc", trust, Array.MaxLength));
        await Assert.ThrowsAsync<ArgumentNullException>(async () => await TrustedFile.ReadAsync<int>("secret.enc", trust, Limit, null!));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(async () => await TrustedFile.ReadAsync("secret.enc", trust, -1, span => span.Length));
    }

    [WindowsFact]
    [SupportedOSPlatform("windows")]
    public async Task ReadAsync_Windows_AFileInTheUsersOwnFolder_IsRefusedByDefault()
    {
        using var dir = new WindowsTempDirectory();
        var path = dir.Write("secret.enc", RandomNumberGenerator.GetBytes(40));

        var ex = await Assert.ThrowsAsync<UnauthorizedAccessException>(async () =>
            await TrustedFile.ReadAsync(path, KeyFileTrust.AdministratorsOnly, Limit));
        Assert.Contains("not trusted", ex.Message);
    }

    [WindowsFact]
    [SupportedOSPlatform("windows")]
    public async Task ReadAsync_Windows_WithTheUserTrusted_ReadsTheFileThroughEitherOverload()
    {
        using var dir = new WindowsTempDirectory();
        var contents = RandomNumberGenerator.GetBytes(40);
        var path = dir.Write("secret.enc", contents);

        Assert.Equal(contents, await TrustedFile.ReadAsync(path, WindowsTempDirectory.TrustCurrentUser, Limit));
        Assert.Equal(contents, await TrustedFile.ReadAsync(path, WindowsTempDirectory.TrustCurrentUser, Limit, span => span.ToArray()));
    }

    [WindowsFact]
    [SupportedOSPlatform("windows")]
    public async Task ReadAsync_Windows_AFileOverTheLimit_IsRefused()
    {
        using var dir = new WindowsTempDirectory();
        var path = dir.Write("secret.enc", new byte[Limit + 1]);

        await Assert.ThrowsAsync<InvalidDataException>(async () =>
            await TrustedFile.ReadAsync(path, WindowsTempDirectory.TrustCurrentUser, Limit));
    }

    [WindowsFact]
    [SupportedOSPlatform("windows")]
    public async Task ReadAsync_Windows_ARelativePath_IsReadFromTheWorkingDirectory()
    {
        using var dir = new WindowsTempDirectory();
        var contents = RandomNumberGenerator.GetBytes(40);
        var path = dir.Write("secret.enc", contents);

        var relative = Path.GetRelativePath(Environment.CurrentDirectory, path);
        Assert.Equal(contents, await TrustedFile.ReadAsync(relative, WindowsTempDirectory.TrustCurrentUser, Limit));
    }

    [WindowsFact]
    [SupportedOSPlatform("windows")]
    public async Task ReadAsync_Windows_AFileOthersMayWrite_IsRefused_EvenWithTheUserTrusted()
    {
        using var dir = new WindowsTempDirectory();
        var path = dir.Write("secret.enc", RandomNumberGenerator.GetBytes(40));
        var file = new FileInfo(path);
        var security = file.GetAccessControl();
        security.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), System.Security.AccessControl.FileSystemRights.Write,
            System.Security.AccessControl.AccessControlType.Allow));
        file.SetAccessControl(security);

        var ex = await Assert.ThrowsAsync<UnauthorizedAccessException>(async () =>
            await TrustedFile.ReadAsync(path, WindowsTempDirectory.TrustCurrentUser, Limit));
        Assert.Contains("grants", ex.Message);
    }

    [WindowsFact]
    [SupportedOSPlatform("windows")]
    public async Task ReadAsync_Windows_AShortName_IsExpanded_AndTheRealPathChecked()
    {
        using var dir = new WindowsTempDirectory();
        var contents = RandomNumberGenerator.GetBytes(40);
        var path = dir.Write("a-long-secret-file-name.enc", contents);
        var shortPath = WindowsTempDirectory.ShortPath(path);

        // Path.GetFullPath expands 8.3 names, so the folders checked are the real ones.
        Assert.Equal(contents, await TrustedFile.ReadAsync(shortPath, WindowsTempDirectory.TrustCurrentUser, Limit));
        await Assert.ThrowsAsync<UnauthorizedAccessException>(async () =>
            await TrustedFile.ReadAsync(shortPath, KeyFileTrust.AdministratorsOnly, Limit));
    }

    [WindowsFact]
    [SupportedOSPlatform("windows")]
    public async Task ReadAsync_Windows_AMissingFile_IsNotFound()
    {
        using var dir = new WindowsTempDirectory();

        await Assert.ThrowsAsync<FileNotFoundException>(async () =>
            await TrustedFile.ReadAsync(Path.Combine(dir.Path, "missing.enc"), WindowsTempDirectory.TrustCurrentUser, Limit));
    }

    [WindowsFact]
    [SupportedOSPlatform("windows")]
    public async Task ReadAsync_Windows_AFileOpenForWriting_IsRefused()
    {
        using var dir = new WindowsTempDirectory();
        var path = dir.Write("secret.enc", RandomNumberGenerator.GetBytes(40));
        await using var writer = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite);

        await Assert.ThrowsAsync<IOException>(async () =>
            await TrustedFile.ReadAsync(path, WindowsTempDirectory.TrustCurrentUser, Limit));
    }

    [WindowsFact]
    [SupportedOSPlatform("windows")]
    public async Task ReadAsync_Windows_AUncPath_IsRefusedWithoutBeingOpened()
    {
        var ex = await Assert.ThrowsAsync<UnauthorizedAccessException>(async () =>
            await TrustedFile.ReadAsync(@"\\hkdfguard-no-such-server.invalid\share\secret.enc", KeyFileTrust.AdministratorsOnly, Limit));
        Assert.Contains("UNC", ex.Message);
    }

    [UnixFact]
    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("macos")]
    public async Task ReadAsync_Unix_AFileTheUserOwns_IsRefusedByDefault()
    {
        var dir = Directory.CreateDirectory(Path.Combine(AppContext.BaseDirectory, $"secrets-{Guid.NewGuid():N}"));
        try
        {
            var path = Path.Combine(dir.FullName, "secret.enc");
            await File.WriteAllBytesAsync(path, RandomNumberGenerator.GetBytes(40));
            if (UnixNative.GetStatusOrNull(path)!.Value.OwnerId == 0)
                return; // running as root, whose files are trusted

            await Assert.ThrowsAsync<UnauthorizedAccessException>(async () =>
                await TrustedFile.ReadAsync(path, KeyFileTrust.AdministratorsOnly, Limit));
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    [UnixFact]
    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("macos")]
    public async Task ReadAsync_Unix_ARootOwnedSystemFile_IsReadThroughEitherOverload()
    {
        // /etc/hosts: root-owned all the way up (through macOS's root-owned /etc link), and any
        // contents at all are accepted.
        var expected = await File.ReadAllBytesAsync("/etc/hosts");

        Assert.Equal(expected, await TrustedFile.ReadAsync("/etc/hosts", KeyFileTrust.AdministratorsOnly, 1024 * 1024));
        Assert.Equal(expected.Length, await TrustedFile.ReadAsync("/etc/hosts", KeyFileTrust.AdministratorsOnly, 1024 * 1024, span => span.Length));
    }

    [UnixFact]
    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("macos")]
    public async Task ReadAsync_Unix_AFileUnderTheSharedTempDirectory_IsRefused()
    {
        var dir = Directory.CreateDirectory(Path.Combine("/tmp", $"hkdfguard-{Guid.NewGuid():N}"));
        try
        {
            var path = Path.Combine(dir.FullName, "secret.enc");
            await File.WriteAllBytesAsync(path, RandomNumberGenerator.GetBytes(40));

            var ex = await Assert.ThrowsAsync<UnauthorizedAccessException>(async () =>
                await TrustedFile.ReadAsync(path, KeyFileTrust.AdministratorsOnly, Limit));
            Assert.Contains("not trusted", ex.Message);
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    [UnixFact]
    [SupportedOSPlatform("linux")]
    [SupportedOSPlatform("macos")]
    public async Task ReadAsync_Unix_AMissingFile_IsNotFound()
    {
        await Assert.ThrowsAsync<FileNotFoundException>(async () =>
            await TrustedFile.ReadAsync($"/hkdfguard-missing-{Guid.NewGuid():N}.enc", KeyFileTrust.AdministratorsOnly, Limit));
    }

    [Theory]
    [InlineData("missing.sock")]
    [InlineData("missing/vault.sock")]
    public void VerifySocket_AMissingSocket_OrFolder_IsNotFound(string name)
    {
        using var folder = new TrustedTempDirectory();

        Assert.Throws<FileNotFoundException>(() => TrustedFile.VerifySocket(Path.Combine(folder.Path, name), folder.Trust));
    }

    // A stream's own buffer would keep a copy of the file, which nothing zeroes.
    [Fact]
    public void TheStream_HasNoBufferOfItsOwn()
    {
        using var folder = new TrustedTempDirectory();
        using var stream = TrustedFile.OpenTrusted(folder.Write("secret", "value"), folder.Trust);

        var strategy = typeof(FileStream).GetField("_strategy", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!.GetValue(stream)!;
        Assert.DoesNotContain("Buffered", strategy.GetType().Name);
    }
}
