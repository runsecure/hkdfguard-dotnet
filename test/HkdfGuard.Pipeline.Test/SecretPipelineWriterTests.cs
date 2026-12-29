using System.Text;
using System.Text.Json;
using HkdfGuard.Abstractions;
using HkdfGuard.Pipeline.Test.TestHelpers;

namespace HkdfGuard.Pipeline.Test;

// A store of secret values by name, as UTF-8 bytes; names are ASCII letters, digits, '-', '_' and '/'.
internal sealed class FakeWriter(IPipelineDataProtector protector, IList<string> secretNames, FakeStore store, string? defaultKey = null)
    : SecretPipelineWriter(protector, secretNames, FakeStore.IsValidName, defaultKey)
{
    public bool Disposed { get; private set; }

    protected override Task ReadSecretAsync(string name, IReadOnlyList<SecretRequest> requests, IDictionary<string, string> values,
        CancellationToken cancellationToken)
    {
        store.Reads.Add(name);
        if (store.FailWith is not null)
            throw store.FailWith;
        if (store.Secrets.TryGetValue(name, out var secret))
            ProtectSecret(secret, requests, values);
        return Task.CompletedTask;
    }

    protected override void Dispose(bool disposing)
    {
        Disposed = disposing;
        base.Dispose(disposing);
    }
}

internal sealed class FakeStore
{
    public Dictionary<string, byte[]> Secrets { get; } = new(StringComparer.Ordinal);

    public List<string> Reads { get; } = [];

    public Exception? FailWith { get; set; }

    public static bool IsValidName(string name) => name.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '/');

    public void Set(string name, string value) => Secrets[name] = Encoding.UTF8.GetBytes(value);
}

/// <summary>The shared writer's contract over an in-memory store, and what only it does: the default key, file names, its own arguments.</summary>
public sealed class SecretPipelineWriterTests : SecretPipelineWriterContractTests
{
    private readonly FakeStore _store = new();

    protected override ISecretPipelineWriter CreateWriter(IPipelineDataProtector protector, IList<string> secretNames)
        => new FakeWriter(protector, secretNames, _store);

    protected override void SetText(string name, string text) => _store.Set(name, text);

    protected override void SetKeys(string name, string json) => _store.Set(name, json);

    protected override void FailReads() => _store.FailWith = new HttpRequestException("down");

    protected override Type ReadFailure => typeof(HttpRequestException);

    [Fact]
    public async Task AnIncompleteSet_IsWritten_OnlyWithAllowPartial_OrOnceAPullFindsEverything()
    {
        SetText("found", "value");
        using var strict = new FakeWriter(Protector, ["found", "absent"], _store);
        using var partial = new FakeWriter(Protector, ["found", "absent"], _store) { AllowPartial = true };
        await Assert.ThrowsAsync<KeyNotFoundException>(() => strict.PullSecretsAsync());
        await Assert.ThrowsAsync<KeyNotFoundException>(() => partial.PullSecretsAsync());

        var refused = Assert.Throws<InvalidOperationException>(() => strict.WriteProtectedSecretFiles(Folder));
        Assert.Contains("no value for 1 of", refused.Message);
        Assert.Contains("AllowPartial", refused.Message);
        partial.WriteProtectedSecretFiles(Folder);
        Assert.Equal(["found"], Directory.GetFiles(Folder).Select(Path.GetFileName));

        SetText("absent", "now there");
        await strict.PullSecretsAsync();
        strict.WriteProtectedSecretFiles(Folder);
        Assert.Equal(["absent", "found"], Directory.GetFiles(Folder).Select(Path.GetFileName).Order());
    }

    // Creating a folder follows the links above it, so they are checked before, not after.
    [Fact]
    public async Task OnLinuxAndMacOs_NothingIsCreated_BeneathAFolderSomeoneElseCouldHavePlantedALinkIn()
    {
        if (OperatingSystem.IsWindows())
            return;

        SetText("api-key", "value");
        using var writer = CreateWriter("api-key");
        await writer.PullSecretsAsync();
        var target = Path.Join(Folder, "elsewhere");
        CreateFolder(target);
        var shared = Path.Join(Folder, "shared");
        CreateFolder(shared);
        File.SetUnixFileMode(shared, File.GetUnixFileMode(shared) | UnixFileMode.GroupWrite | UnixFileMode.OtherWrite);
        Directory.CreateSymbolicLink(Path.Join(shared, "out"), target);

        Assert.Throws<IOException>(() => writer.WriteProtectedSecretFiles(Path.Join(shared, "out", "new", "secrets")));

        Assert.Empty(Directory.EnumerateFileSystemEntries(target));
    }

    [Fact]
    public async Task WritingAgain_ReplacesEachFile_AndLeavesNoTemporaryFileBehind()
    {
        SetText("api-key", "first");
        using var writer = CreateWriter("api-key");
        await writer.PullSecretsAsync();
        writer.WriteProtectedSecretFiles(Folder);
        writer.WriteJsonSecrets(Path.Join(Folder, "secrets.json"));
        var first = await File.ReadAllTextAsync(Path.Join(Folder, "api-key"));

        SetText("api-key", "second");
        await writer.PullSecretsAsync();
        writer.WriteProtectedSecretFiles(Folder);
        writer.WriteJsonSecrets(Path.Join(Folder, "secrets.json"));

        Assert.Equal(["api-key", "secrets.json"], Directory.GetFiles(Folder).Select(Path.GetFileName).Order());
        Assert.NotEqual(first, await File.ReadAllTextAsync(Path.Join(Folder, "api-key")));
        Assert.Equal("second", Decrypt(await File.ReadAllTextAsync(Path.Join(Folder, "api-key")), "api-key"));
    }

    [Fact]
    public async Task AFileNameOfTheLongestLengthAllowed_IsWritten()
    {
        // 255 characters passes validation, so it has to be writable: a temporary name built from it
        // would be too long, and the run would fail partway through its files.
        var name = new string('a', 255);
        SetText(name, "s3cret");
        using var writer = CreateWriter(name);
        await writer.PullSecretsAsync();

        writer.WriteProtectedSecretFiles(Folder);

        Assert.Equal([name], Directory.GetFiles(Folder).Select(Path.GetFileName));
        Assert.Equal("s3cret", Decrypt(await File.ReadAllTextAsync(Path.Join(Folder, name)), name));
    }

    [Fact]
    public void ATemporaryFile_IsHidden_AndNamedApartFromTheFileItReplaces()
    {
        CreateFolder(Folder);
        var path = Path.Join(Folder, "api-key");
        string[] during = [];

        SecretPipelineWriter.ReplaceFile(path, _ => during = [.. Directory.GetFiles(Folder).Select(Path.GetFileName)!]);

        var temporary = Assert.Single(during);
        Assert.StartsWith(".", temporary);
        Assert.EndsWith(".tmp", temporary);
        Assert.DoesNotContain("api-key", temporary);
        Assert.Equal(["api-key"], Directory.GetFiles(Folder).Select(Path.GetFileName));
    }

    [Fact]
    public void AWriteThatFails_LeavesTheOldFileIntact_AndRemovesItsTemporaryFile()
    {
        CreateFolder(Folder);
        var path = Path.Join(Folder, "api-key");
        File.WriteAllText(path, "old");

        Assert.Throws<IOException>(() => SecretPipelineWriter.ReplaceFile(path, stream =>
        {
            stream.Write("partial"u8);
            throw new IOException("disk full");
        }));

        Assert.Equal("old", File.ReadAllText(path));
        Assert.Equal(["api-key"], Directory.GetFiles(Folder).Select(Path.GetFileName));
    }

    [Fact]
    public async Task ASymbolicLinkAtAFilesName_IsReplaced_NotWrittenThrough()
    {
        CreateFolder(Folder);
        var outside = Path.Join(Folder, "..", $"outside-{Guid.NewGuid():N}");
        File.WriteAllText(outside, "untouched");
        try
        {
            var link = Path.Join(Folder, "api-key");
            try
            {
                File.CreateSymbolicLink(link, outside);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                return; // Windows without the symbolic-link privilege or developer mode: nothing to check.
            }

            SetText("api-key", "value");
            using var writer = CreateWriter("api-key");
            await writer.PullSecretsAsync();
            writer.WriteProtectedSecretFiles(Folder);

            Assert.Equal("untouched", File.ReadAllText(outside));
            Assert.Null(new FileInfo(link).LinkTarget);
            Assert.Equal("value", Decrypt(File.ReadAllText(link), "api-key"));
        }
        finally
        {
            File.Delete(outside);
        }
    }

    [Fact]
    public async Task OnLinuxAndMacOs_FilesAndNewFoldersAreWritableByTheirOwnerOnly()
    {
        if (OperatingSystem.IsWindows())
            return;

        SetText("api-key", "value");
        using var writer = CreateWriter("api-key");
        await writer.PullSecretsAsync();
        var folder = Path.Join(Folder, "new");
        writer.WriteProtectedSecretFiles(folder);
        writer.WriteJsonSecrets(Path.Join(folder, "secrets.json"));

        const UnixFileMode groupOrOtherWrite = UnixFileMode.GroupWrite | UnixFileMode.OtherWrite;
        Assert.Equal(UnixFileMode.None, File.GetUnixFileMode(folder) & groupOrOtherWrite);
        Assert.Equal(UnixFileMode.None, File.GetUnixFileMode(Path.Join(folder, "api-key")) & groupOrOtherWrite);
        Assert.Equal(UnixFileMode.None, File.GetUnixFileMode(Path.Join(folder, "secrets.json")) & groupOrOtherWrite);
        Assert.True(File.GetUnixFileMode(Path.Join(folder, "api-key")).HasFlag(UnixFileMode.OtherRead));
    }

    // An output folder that leads elsewhere, or that others can write, would let them replace,
    // remove or redirect what is written.
    [Fact]
    public async Task AnOutputFolderThatIsALink_IsRefused_AndNothingIsWritten()
    {
        SetText("api-key", "value");
        using var writer = CreateWriter("api-key");
        await writer.PullSecretsAsync();
        var target = Path.Join(Folder, "real");
        CreateFolder(target);
        var link = Path.Join(Folder, "link");
        try
        {
            Directory.CreateSymbolicLink(link, target);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return; // Windows without the right to create links
        }

        var ex = Assert.Throws<IOException>(() => writer.WriteProtectedSecretFiles(link));
        Assert.Throws<IOException>(() => writer.WriteJsonSecrets(Path.Join(link, "secrets.json")));

        Assert.Contains("symbolic link", ex.Message, StringComparison.Ordinal);
        Assert.Empty(Directory.EnumerateFileSystemEntries(target));
    }

    [Theory]
    [InlineData(UnixFileMode.GroupWrite)]
    [InlineData(UnixFileMode.OtherWrite)]
    [InlineData(UnixFileMode.OtherWrite | UnixFileMode.StickyBit)]
    public async Task OnLinuxAndMacOs_AnOutputFolderOthersCanWrite_IsRefused_AndNothingIsWritten(UnixFileMode extra)
    {
        if (OperatingSystem.IsWindows())
            return;

        SetText("api-key", "value");
        using var writer = CreateWriter("api-key");
        await writer.PullSecretsAsync();
        var folder = Path.Join(Folder, "shared");
        CreateFolder(folder);
        File.SetUnixFileMode(folder, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
            | UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute | extra);

        var ex = Assert.Throws<IOException>(() => writer.WriteProtectedSecretFiles(folder));
        Assert.Throws<IOException>(() => writer.WriteJsonSecrets(Path.Join(folder, "secrets.json")));

        Assert.Contains("group or others", ex.Message, StringComparison.Ordinal);
        Assert.Empty(Directory.EnumerateFileSystemEntries(folder));
    }

    protected override IEnumerable<string> Reads => _store.Reads;

    [Fact]
    public async Task ANameWithoutAKey_ReadsTheWholeValue_OrTheDefaultKeyWhenThereIsOne()
    {
        _store.Set("app", """{"value":"s3cret"}""");
        using var whole = new FakeWriter(Protector, ["app"], _store);
        using var byDefault = new FakeWriter(Protector, ["app"], _store, defaultKey: "value");

        await whole.PullSecretsAsync();
        await byDefault.PullSecretsAsync();

        Assert.Equal("""{"value":"s3cret"}""", Decrypt(whole.ProtectedSecrets["app"], "app"));
        Assert.Equal("s3cret", Decrypt(byDefault.ProtectedSecrets["app"], "app"));
    }

    [Fact]
    public async Task ASecretIsReadOnce_ForItsWholeValueAndItsKeys()
    {
        _store.Set("prod/app", """{"user":"app"}""");
        using var writer = new FakeWriter(Protector, ["prod/app", "prod/app#user"], _store);

        await writer.PullSecretsAsync();

        Assert.Equal(["prod/app"], _store.Reads);
        Assert.Equal("""{"user":"app"}""", Decrypt(writer.ProtectedSecrets["prod__app"], "prod__app"));
        Assert.Equal("app", Decrypt(writer.ProtectedSecrets["prod__app__user"], "prod__app__user"));
    }

    [Fact]
    public async Task AValueThatIsntUtf8Text_IsRefused()
    {
        _store.Secrets["binary"] = [0xFF, 0xFE, 0x00, 0x80];
        using var writer = new FakeWriter(Protector, ["binary"], _store);

        await Assert.ThrowsAsync<InvalidDataException>(() => writer.PullSecretsAsync());
        Assert.Empty(writer.ProtectedSecrets);
    }

    [Fact]
    public async Task AWhitespaceValue_HoldsNoKeys()
    {
        _store.Set("blank", "   ");
        using var writer = new FakeWriter(Protector, ["blank#key"], _store);

        await Assert.ThrowsAsync<KeyNotFoundException>(() => writer.PullSecretsAsync());
    }

    [Fact]
    public void ThroughTheInterface_DisposingDisposesTheStore()
    {
        var writer = new FakeWriter(Protector, ["app"], _store);

        ((ISecretPipelineWriter)writer).Dispose();

        Assert.True(writer.Disposed);
    }

    [Theory]
    [InlineData("prod/app#password", "prod__app__password")]
    [InlineData("prod/app", "prod__app")]
    [InlineData("app", "app")]
    public void GetFileName_ReplacesEachSeparator(string secretName, string fileName)
        => Assert.Equal(fileName, SecretPipelineWriter.GetFileName(secretName));

    [Fact]
    public void NamesMappingToOneFileName_AreRefused()
        => Assert.Throws<ArgumentException>(() => new FakeWriter(Protector, ["a/b", "a#b"], _store));

    [Theory]
    [InlineData("a__b")] // 1: holds the separator itself, as "a/b" becomes
    [InlineData("a/b__c")]
    [InlineData("a#b__c")]
    [InlineData("a_/b")] // 2: '_' beside a separator would run into its "__"
    [InlineData("a/_b")]
    [InlineData("a_#b")]
    [InlineData("a#_b")]
    [InlineData("/a")] // 3: empty parts
    [InlineData("a/")]
    [InlineData("a//b")]
    [InlineData("a/#b")]
    [InlineData("a#b/c")] // 4: a separator in the key, as "a/b#c" is
    [InlineData("a#b#c")]
    public void ANameWhoseFileNameAnotherNameCouldMake_IsRefused_SayingWhy(string secretName)
    {
        var refused = Assert.Throws<ArgumentException>(() => new FakeWriter(Protector, [secretName], _store));
        Assert.Contains($"'{secretName}'", refused.Message);
        Assert.Contains("could also be another secret's", refused.Message);
    }

    [Theory]
    [InlineData("a_b", "a_b")]
    [InlineData("_a/b", "_a__b")]
    [InlineData("a/b_", "a__b_")]
    [InlineData("a_b/c_d#e_f", "a_b__c_d__e_f")]
    [InlineData("prod/app#password", "prod__app__password")]
    public void ANameWhoseFileNameOnlyItCanMake_IsAccepted(string secretName, string fileName)
    {
        using var writer = new FakeWriter(Protector, [secretName], _store);
        Assert.Equal(fileName, SecretPipelineWriter.GetFileName(secretName));
    }

    [Fact]
    public async Task WritingWithoutReplacing_IntoAFolderAlreadyHoldingOneOfTheFiles_WritesNothing()
    {
        SetText("api-key", "mine");
        SetText("db-login", "mine");
        CreateFolder(Folder);
        await File.WriteAllTextAsync(Path.Join(Folder, "db-login"), "theirs");
        using var writer = CreateWriter("api-key", "db-login");
        await writer.PullSecretsAsync();

        var refused = Assert.Throws<IOException>(() => writer.WriteProtectedSecretFiles(Folder, replaceExisting: false));

        Assert.Contains("db-login", refused.Message);
        Assert.Equal(["db-login"], Directory.GetFiles(Folder).Select(Path.GetFileName));
        Assert.Equal("theirs", await File.ReadAllTextAsync(Path.Join(Folder, "db-login")));
    }

    [Fact]
    public async Task WritingWithoutReplacing_RefusesAFileDifferingOnlyInCase()
    {
        SetText("api-key", "mine");
        CreateFolder(Folder);
        await File.WriteAllTextAsync(Path.Join(Folder, "API-KEY"), "theirs");
        using var writer = CreateWriter("api-key");
        await writer.PullSecretsAsync();

        Assert.Throws<IOException>(() => writer.WriteProtectedSecretFiles(Folder, replaceExisting: false));
        Assert.Equal("theirs", await File.ReadAllTextAsync(Path.Join(Folder, "API-KEY")));
    }

    [Fact]
    public async Task TwoRunsWithoutReplacing_CantReplaceEachOthersFile()
    {
        // The one pair the name rules leave: the secret at a/b and key b of the secret a.
        SetText("a/b", "the secret at a/b");
        SetText("a", """{"b":"key b of a"}""");
        using (var first = CreateWriter("a/b"))
        {
            await first.PullSecretsAsync();
            first.WriteProtectedSecretFiles(Folder, replaceExisting: false);
        }

        using var second = CreateWriter("a#b");
        await second.PullSecretsAsync();

        Assert.Throws<IOException>(() => second.WriteProtectedSecretFiles(Folder, replaceExisting: false));
        Assert.Equal("the secret at a/b", Decrypt(await File.ReadAllTextAsync(Path.Join(Folder, "a__b")), "a__b"));
    }

    [Fact]
    public async Task WritingWithoutReplacing_IntoAnEmptyFolder_WritesEveryFile()
    {
        SetText("api-key", "s3cret");
        SetText("db-login", "hunter2");
        using var writer = CreateWriter("api-key", "db-login");
        await writer.PullSecretsAsync();

        writer.WriteProtectedSecretFiles(Folder, replaceExisting: false);

        Assert.Equal(["api-key", "db-login"], Directory.GetFiles(Folder).Select(Path.GetFileName).Order());
        Assert.Equal("hunter2", Decrypt(await File.ReadAllTextAsync(Path.Join(Folder, "db-login")), "db-login"));
    }

    [Fact]
    public void ARenameWithoutReplacing_FailsIfAFileAppearedInTheMeantime_AndRemovesItsTemporaryFile()
    {
        CreateFolder(Folder);
        var path = Path.Join(Folder, "api-key");

        Assert.Throws<IOException>(() => SecretPipelineWriter.ReplaceFile(path, stream =>
        {
            stream.Write("mine"u8);
            File.WriteAllText(path, "theirs");
        }, replace: false));

        Assert.Equal("theirs", File.ReadAllText(path));
        Assert.Equal(["api-key"], Directory.GetFiles(Folder).Select(Path.GetFileName));
    }

    [Fact]
    public void Constructor_ChecksTheDefaultKeyAndTheNameRule()
    {
        Assert.Throws<ArgumentNullException>(() => SecretPipelineWriter.GetFileName(null!));
        Assert.Throws<ArgumentException>(() => new FakeWriter(Protector, ["app"], _store, defaultKey: ""));
        Assert.Throws<ArgumentException>(() => new FakeWriter(Protector, ["app"], _store, defaultKey: "a#b"));
        Assert.Throws<ArgumentNullException>(() => new NullRuleWriter(Protector));
    }

    private sealed class NullRuleWriter(IPipelineDataProtector protector) : SecretPipelineWriter(protector, ["app"], null!)
    {
        protected override Task ReadSecretAsync(string name, IReadOnlyList<SecretRequest> requests, IDictionary<string, string> values,
            CancellationToken cancellationToken) => Task.CompletedTask;
    }
}

/// <summary>Reading a body into pinned memory.</summary>
public class PinnedBodyTests
{
    [Fact]
    public async Task ReadAsync_ReadsTheWholeBody_GrowingAsNeeded()
    {
        var body = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { value = new string('x', 100_000) }));

        var (buffer, length) = await PinnedBody.ReadAsync(new MemoryStream(body));

        Assert.Equal(body, buffer.AsSpan(0, length).ToArray());
    }

    [Fact]
    public async Task ReadAsync_RefusesABodyOfTheMaximumOrMore()
    {
        await Assert.ThrowsAsync<InvalidDataException>(() => PinnedBody.ReadAsync(new MemoryStream(new byte[PinnedBody.MaxLength])));
        await Assert.ThrowsAsync<ArgumentNullException>(() => PinnedBody.ReadAsync(null!));
    }
}
