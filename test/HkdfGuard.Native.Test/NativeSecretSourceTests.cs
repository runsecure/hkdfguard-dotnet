using System.Security.Cryptography;
using System.Text;
using HkdfGuard.Abstractions;
using HkdfGuard.Native.Interop;
using HkdfGuard.Native.Test.TestHelpers;

namespace HkdfGuard.Native.Test;

/// <summary>NativeSecretSource over a fake native table (spec §10.1, §11's secret column).</summary>
public class NativeSecretSourceTests
{
    private const string Service = NativeTestKeys.Service;
    private const string Name = "tls-pfx-password";
    private static readonly string FilePath = Path.Combine(Path.GetTempPath(), "keys", "tls-pfx-password.secret");

    private static (NativeSecretSource Source, FakeNativeAead Native) Create(string secret = "correct horse")
    {
        var native = new FakeNativeAead();
        native.Protect(FilePath, Service, Name, Encoding.UTF8.GetBytes(secret));
        return (new NativeSecretSource(native, Service, new Dictionary<string, string> { [Name] = FilePath }), native);
    }

    private static string Read(IProtectedReadOnlyCache source, string name)
    {
        Assert.True(source.TryGetMaxDecryptedLength(name, out var max));
        var result = new char[max];
        return new string(result, 0, source.Decrypt(name, result.AsSpan()));
    }

    [Theory]
    [InlineData("correct horse")]
    [InlineData("pässwörd 密码")]
    [InlineData("x")]
    public void ASecret_ReadsBackAsText(string secret)
    {
        var (source, native) = Create(secret);

        Assert.Equal(secret, Read(source, Name));
        var unwrap = Assert.Single(native.Calls, c => c.Kind == NativeCallKind.UnwrapSecret);
        Assert.Equal((Service, Name), (unwrap.Service, unwrap.KeyFilePath)); // KeyFilePath records the secret name
        Assert.Equal(HkdfGuardNative.SecretMaxLength, unwrap.OutputLength);
        Assert.Equal(HkdfGuardNative.SecretWrappedMaxLength,
            Assert.Single(native.Calls, c => c.Kind == NativeCallKind.OpenSecretFile).OutputLength);
    }

    [Fact]
    public void ASecret_ReadsBackAsItsBytes_Undecoded()
    {
        var native = new FakeNativeAead();
        byte[] binary = [0xFF, 0x00, 0xC3, 0x28];
        native.Protect(FilePath, Service, Name, binary);
        var source = new NativeSecretSource(native, Service, new Dictionary<string, string> { [Name] = FilePath });
        var result = new byte[256];

        Assert.Equal(binary, result[..source.Decrypt(Name, result.AsSpan())]);
        Assert.Throws<ArgumentException>(() => source.Decrypt(Name, new char[256].AsSpan())); // not UTF-8 text
    }

    [Fact]
    public void Names_AreComparedIgnoringAsciiCase_AndUnwrappedUnderTheExactProtectedName()
    {
        var (source, native) = Create();

        Assert.Equal("correct horse", Read(source, "TLS-PFX-Password"));
        Assert.Equal(Name, native.Calls.Single(c => c.Kind == NativeCallKind.UnwrapSecret).KeyFilePath);
    }

    [Fact]
    public void AnUnknownName_IsMissing_WithoutReachingTheLibrary()
    {
        var (source, native) = Create();

        Assert.False(source.TryGetMaxDecryptedLength("other", out var max));
        Assert.Equal(0, max);
        Assert.Equal(0, source.Decrypt("other", new char[16].AsSpan()));
        Assert.Equal(0, source.Decrypt("other", new byte[16].AsSpan()));
        Assert.Empty(native.Calls);
    }

    [Fact]
    public void TheMaximum_IsTheLongestSecret_WithoutReadingTheFile()
    {
        var (source, native) = Create();

        Assert.True(source.TryGetMaxDecryptedLength(Name, out var max));
        Assert.Equal(256, max);
        Assert.Empty(native.Calls);
    }

    [Fact]
    public void NothingIsCached_ASecretProtectedAgainIsReadAtTheNextLookup()
    {
        var (source, native) = Create("first");
        Assert.Equal("first", Read(source, Name));

        native.Protect(FilePath, Service, Name, "second"u8.ToArray());

        Assert.Equal("second", Read(source, Name));
        Assert.Equal(2, native.CallCount(NativeCallKind.OpenSecretFile));
    }

    [Fact]
    public void TheSecretBuffer_IsPinned_AndZeroedOnEveryPath()
    {
        var (source, native) = Create("a password");
        var buffers = new List<byte[]>();
        source.SecretBufferReleased = buffers.Add;

        Read(source, Name);
        Assert.Throws<ArgumentException>(() => source.Decrypt(Name, new char[3].AsSpan()));
        Assert.Throws<ArgumentException>(() => source.Decrypt(Name, new byte[3].AsSpan()));
        native.Intercept = c => c.Kind == NativeCallKind.UnwrapSecret ? NativeStatus.PayloadAuthFailed : null;
        Assert.Throws<CryptographicException>(() => source.Decrypt(Name, new char[256].AsSpan()));

        Assert.Equal(4, buffers.Count);
        Assert.All(buffers, b =>
        {
            Assert.True(IsPinned(b));
            Assert.All(b, x => Assert.Equal(0, x));
        });
    }

    // The pinned object heap reports as the oldest generation, as PinnedKeyMaterialTests checks.
    private static bool IsPinned(Array array) => GC.GetGeneration(array) == GC.MaxGeneration;

    [Fact]
    public void ATooSmallResult_IsZeroed()
    {
        var (source, _) = Create("a longer password");
        var bytes = Enumerable.Repeat((byte)0xAA, 4).ToArray();

        Assert.Throws<ArgumentException>(() => source.Decrypt(Name, bytes.AsSpan()));

        Assert.All(bytes, b => Assert.Equal(0, b));
    }

    [Fact]
    public void ASecretLengthOutsideTheBuffer_IsRefused()
    {
        var (source, native) = Create();
        native.OverrideWritten = (_, _) => 257;

        var ex = Assert.Throws<CryptographicException>(() => source.Decrypt(Name, new char[512].AsSpan()));

        Assert.Contains("257 bytes", ex.Message);
    }

    [Theory]
    [InlineData(NativeStatus.FileNotFound, typeof(FileNotFoundException))]
    [InlineData(NativeStatus.FileAccessDenied, typeof(UnauthorizedAccessException))]
    [InlineData(NativeStatus.FileUntrusted, typeof(UnauthorizedAccessException))]
    [InlineData(NativeStatus.FileOutsideRoots, typeof(UnauthorizedAccessException))]
    [InlineData(NativeStatus.FileTooShort, typeof(InvalidDataException))]
    [InlineData(NativeStatus.FileMalformed, typeof(InvalidDataException))]
    [InlineData(NativeStatus.FileIo, typeof(IOException))]
    [InlineData(NativeStatus.KekNotFound, typeof(CryptographicException))]
    [InlineData(NativeStatus.KekAccessDenied, typeof(CryptographicException))]
    [InlineData(NativeStatus.NotSupported, typeof(PlatformNotSupportedException))]
    [InlineData(NativeStatus.InvalidArgument, typeof(CryptographicException))]
    [InlineData(NativeStatus.InternalError, typeof(CryptographicException))]
    public void OpeningTheFile_MapsEachStatus_Unwrapped(NativeStatus status, Type expected)
    {
        var (source, native) = Create();
        native.Intercept = c => c.Kind == NativeCallKind.OpenSecretFile ? status : null;

        var ex = Record.Exception(() => source.Decrypt(Name, new char[256].AsSpan()));

        Assert.IsType(expected, ex);
        Assert.Null(ex.InnerException);
        Assert.Contains($"Protected-secret file '{FilePath}' (secret '{Name}') of service '{Service}'", ex.Message);
        Assert.Equal(0, native.CallCount(NativeCallKind.UnwrapSecret));
    }

    [Fact]
    public void AWrongServiceOrName_SaysSo()
    {
        var native = new FakeNativeAead();
        native.Protect(FilePath, "other.service", Name, "x"u8.ToArray());
        var source = new NativeSecretSource(native, Service, new Dictionary<string, string> { [Name] = FilePath });

        var ex = Assert.Throws<CryptographicException>(() => source.Decrypt(Name, new char[256].AsSpan()));

        Assert.IsNotType<AuthenticationTagMismatchException>(ex);
        Assert.Contains("wrong service or secret name, or the file was altered", ex.Message);
    }

    [Theory]
    [InlineData("")]
    [InlineData("Tls-Password")]
    [InlineData("tls password")]
    [InlineData("tls/password")]
    [InlineData("pässwort")]
    public void ASecretNameTheLibraryRefuses_IsRefusedAtConstruction(string name)
    {
        var native = new FakeNativeAead();

        Assert.Throws<ArgumentException>(() => new NativeSecretSource(native, Service, new Dictionary<string, string> { [name] = FilePath }));
        Assert.False(NativeSecretSource.IsValidSecretName(name));
    }

    [Fact]
    public void SecretNames_UpTo64Characters_AreAccepted()
    {
        Assert.True(NativeSecretSource.IsValidSecretName(new string('a', 64)));
        Assert.False(NativeSecretSource.IsValidSecretName(new string('a', 65)));
        Assert.True(NativeSecretSource.IsValidSecretName("vault.password_2-b"));
    }

    [Theory]
    [InlineData("relative/path.secret")]
    [InlineData("")]
    public void APathThatIsNotFullyQualified_IsRefused(string path)
        => Assert.Throws<ArgumentException>(() =>
            new NativeSecretSource(new FakeNativeAead(), Service, new Dictionary<string, string> { [Name] = path }));

    [Fact]
    public void ABadServiceName_IsRefused()
        => Assert.Throws<ArgumentException>(() =>
            new NativeSecretSource(new FakeNativeAead(), "bad service", new Dictionary<string, string> { [Name] = FilePath }));

    [Fact]
    public void ALibraryWithoutSecrets_IsNotSupported()
    {
        var native = new FakeNativeAead { Capabilities = NativeCapabilities.Aead | NativeCapabilities.Wrapped };

        var ex = Assert.Throws<PlatformNotSupportedException>(() =>
            new NativeSecretSource(native, Service, new Dictionary<string, string> { [Name] = FilePath }));

        Assert.Equal(NativeSecretSource.NoSecretsMessage(OperatingSystem.IsLinux()), ex.Message);
    }

    [Fact]
    public void WithoutSecrets_LinuxBlamesTheInstall_AndElsewhereTheOsStoresAreNamed()
    {
        Assert.Contains("0.9.4 or later", NativeSecretSource.NoSecretsMessage(isLinux: true));

        var elsewhere = NativeSecretSource.NoSecretsMessage(isLinux: false);
        Assert.Contains("Linux only", elsewhere);
        Assert.Contains("CertificateOptions.MacOS", elsewhere);
        Assert.Contains("CertificateOptions.Windows", elsewhere);
    }

    [Fact]
    public async Task TheAsyncMembers_GiveTheSameAnswers()
    {
        var (source, _) = Create("async");
        var chars = new char[256];
        var bytes = new byte[256];

        Assert.Equal(5, await source.DecryptAsync(Name, chars.AsMemory()));
        Assert.Equal("async", new string(chars, 0, 5));
        Assert.Equal(5, await source.DecryptAsync(Name, bytes.AsMemory()));
        Assert.Equal(256, await source.GetMaxDecryptedLengthAsync(Name));
        Assert.Equal(0, await source.GetMaxDecryptedLengthAsync("missing"));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await source.DecryptAsync(Name, chars.AsMemory(), new CancellationToken(canceled: true)));
    }
}
