using System.Security.Cryptography;
using HkdfGuard.Native.Interop.Test.TestHelpers;
using HkdfGuard.Native.Test.TestHelpers;

namespace HkdfGuard.Native.Test;

/// <summary>
/// NativeSecretSource against the installed library (spec §14.4): a password written by
/// hkdfguard protect reads back, and is refused under another secret name or service. Protected-
/// secret files go beneath a key file root, as key files do; reading one opens no session.
/// Linux only: on macOS and Windows the source refuses to be built, pointing at the OS
/// certificate stores.
/// </summary>
public sealed class NativeSecretSourceIntegrationTests : IDisposable
{
    private const string Name = "tls-pfx-password";
    private const string Password = "correct horse battery staple - pässwörd";

    private string? _directory;

    private string Directory => _directory ??= TestDirectories.CreateKeyFileDirectory("hkdfguard-secrets-");

    public void Dispose()
    {
        if (_directory is not null)
            System.IO.Directory.Delete(_directory, recursive: true);
    }

    private static NativeSecretSource Source(string service, string name, string path)
        => new(service, new Dictionary<string, string> { [name] = path });

    [NativeIntegrationFact]
    public void OnMacOsAndWindows_TheSourcePointsAtTheCertificateStores()
    {
        if (OperatingSystem.IsLinux())
        {
            Assert.NotNull(Source(NativeHost.Service, Name, "/var/lib/hkdfguard/keys/unread.secret"));
            return;
        }

        var ex = Assert.Throws<PlatformNotSupportedException>(() => Source(NativeHost.Service, Name, Path.Combine(Path.GetTempPath(), "unread.secret")));

        Assert.Equal(NativeSecretSource.NoSecretsMessage(isLinux: false), ex.Message);
    }

    [NativeIntegrationFact(NeedsKeyFileDirectory = true, NeedsProtectedSecrets = true)]
    public async Task APasswordWrittenByHkdfguardProtect_ReadsBack_AsTextAndAsBytes()
    {
        var path = await NativeHost.ProtectAsync(Directory, Name, Password);
        var source = Source(NativeHost.Service, Name, path);

        Assert.True(source.TryGetMaxDecryptedLength(Name, out var max));
        var chars = new char[max];
        Assert.Equal(Password, new string(chars, 0, source.Decrypt(Name, chars.AsSpan())));

        var bytes = new byte[max];
        Assert.Equal(System.Text.Encoding.UTF8.GetBytes(Password), bytes[..source.Decrypt(Name, bytes.AsSpan())]);
    }

    [NativeIntegrationFact(NeedsKeyFileDirectory = true, NeedsProtectedSecrets = true)]
    public async Task UnderAnotherSecretName_ThePasswordIsRefused()
    {
        var path = await NativeHost.ProtectAsync(Directory, Name, Password);
        var source = Source(NativeHost.Service, "other-password", path);

        var ex = Assert.Throws<CryptographicException>(() => source.Decrypt("other-password", new char[256].AsSpan()));

        Assert.Contains("wrong service or secret name", ex.Message);
    }

    [NativeIntegrationFact(NeedsKeyFileDirectory = true, NeedsProtectedSecrets = true)]
    public async Task UnderAnotherService_ThePasswordIsRefused()
    {
        var path = await NativeHost.ProtectAsync(Directory, Name, Password);
        var source = Source(NativeTestEnvironment.OtherServiceName, Name, path);

        Assert.ThrowsAny<CryptographicException>(() => source.Decrypt(Name, new char[256].AsSpan()));
    }

    [NativeIntegrationFact(NeedsKeyFileDirectory = true, NeedsProtectedSecrets = true)]
    public void AMissingFile_IsReportedAsOne()
    {
        var path = Path.Combine(Directory, "missing.secret");
        var source = Source(NativeHost.Service, Name, path);

        var ex = Assert.Throws<FileNotFoundException>(() => source.Decrypt(Name, new char[256].AsSpan()));

        Assert.Equal(path, ex.FileName);
    }

    [NativeIntegrationFact(NeedsKeyFileDirectory = true, NeedsProtectedSecrets = true)]
    public async Task AKeyFile_IsNotAProtectedSecretFile()
    {
        var keyFile = await NativeHost.NewKeyFileAsync(Directory);
        var source = Source(NativeHost.Service, Name, keyFile);

        // A DEK payload is shorter than a secret's, or fails as one: never read as a password.
        var ex = Record.Exception(() => source.Decrypt(Name, new char[256].AsSpan()));
        Assert.True(ex is InvalidDataException or CryptographicException, ex?.ToString());
    }
}
