using System.Security.Cryptography;
using HkdfGuard.Abstractions;
using HkdfGuard.Native.Interop;
using HkdfGuard.Native.Test.TestHelpers;

namespace HkdfGuard.Native.Test;

/// <summary>Every row of spec §11: the exception each native status becomes, and what it says.</summary>
public class NativeErrorsTests
{
    private static readonly NativeKeyIdentity KeyFile = new("my.service", "/etc/hkdfguard/keys/a.key", AeadAlgorithm.ChaCha20Poly1305);
    private static readonly NativeKeyIdentity Wrapped = new("my.service", null, AeadAlgorithm.Aes256Gcm);

    public static TheoryData<NativeStatus, int, Type, Type?> Rows()
    {
        var data = new TheoryData<NativeStatus, int, Type, Type?>();
        void Row(NativeStatus status, Type onOpen, Type? innerOnOpen, Type onOperation, Type? innerOnOperation)
        {
            data.Add(status, (int)NativeErrors.Phase.Open, onOpen, innerOnOpen);
            data.Add(status, (int)NativeErrors.Phase.Encrypt, onOperation, innerOnOperation);
            data.Add(status, (int)NativeErrors.Phase.Decrypt, onOperation, innerOnOperation);
        }

        var crypto = typeof(CryptographicException);
        void FileRow(NativeStatus status, Type file) => Row(status, file, null, crypto, file);
        void Same(NativeStatus status, Type type) => Row(status, type, null, type, null);

        FileRow(NativeStatus.FileNotFound, typeof(FileNotFoundException));
        FileRow(NativeStatus.FileAccessDenied, typeof(UnauthorizedAccessException));
        FileRow(NativeStatus.FileUntrusted, typeof(UnauthorizedAccessException));
        FileRow(NativeStatus.FileOutsideRoots, typeof(UnauthorizedAccessException));
        FileRow(NativeStatus.FileTooShort, typeof(InvalidDataException));
        FileRow(NativeStatus.FileTooLong, typeof(InvalidDataException));
        FileRow(NativeStatus.FilePlaintextKey, typeof(InvalidDataException));
        FileRow(NativeStatus.FileMalformed, typeof(InvalidDataException));
        FileRow(NativeStatus.FileIo, typeof(IOException));

        Same(NativeStatus.SessionSuspended, crypto);
        Same(NativeStatus.SessionLimitReached, crypto);
        Same(NativeStatus.EncryptionLimitReached, typeof(EncryptionLimitReachedException));
        Same(NativeStatus.KeyRotationRequired, typeof(EncryptionLimitReachedException));
        Same(NativeStatus.PayloadExpired, crypto);
        Row(NativeStatus.AlgorithmUnsupported, typeof(PlatformNotSupportedException), null, crypto, null);
        Same(NativeStatus.CiphertextMalformed, crypto);
        Same(NativeStatus.CiphertextAuthFailed, typeof(AuthenticationTagMismatchException));
        Same(NativeStatus.PayloadAuthFailed, crypto);
        Same(NativeStatus.PayloadMalformed, crypto);
        Same(NativeStatus.PayloadUnsupported, crypto);
        Same(NativeStatus.KekFingerprintMismatch, crypto);
        Same(NativeStatus.KekNotFound, crypto);
        Same(NativeStatus.KekAccessDenied, crypto);
        Same(NativeStatus.MemoryProtectionFailed, crypto);
        Same(NativeStatus.NotSupported, typeof(PlatformNotSupportedException));
        Same(NativeStatus.InvalidArgument, crypto);
        Same(NativeStatus.BufferTooSmall, crypto);
        Same(NativeStatus.InternalError, crypto);
        Same(NativeStatus.ProviderUnavailable, crypto);
        return data;
    }

    [Theory]
    [MemberData(nameof(Rows))]
    public void EachStatus_BecomesItsException(NativeStatus status, int phase, Type expected, Type? inner)
    {
        var ex = NativeErrors.Map(status, (NativeErrors.Phase)phase, KeyFile, new FakeNativeAead());

        Assert.IsType(expected, ex);
        if (inner is null)
            Assert.Null(ex.InnerException);
        else
            Assert.IsType(inner, ex.InnerException);
        Assert.Contains("Key file '/etc/hkdfguard/keys/a.key' of service 'my.service'", ex.Message);
    }

    [Theory]
    [MemberData(nameof(Rows))]
    public void EveryMessage_CarriesTheLibrarysDescription_AndTheCode_ExceptAnAuthenticationFailure(
        NativeStatus status, int phase, Type expected, Type? inner)
    {
        _ = expected;
        _ = inner;
        var ex = NativeErrors.Map(status, (NativeErrors.Phase)phase, Wrapped, new FakeNativeAead());

        Assert.Contains("The native ephemeral key of service 'my.service'", ex.Message);
        if (status == NativeStatus.CiphertextAuthFailed)
            Assert.Contains("Aes256Gcm", ex.Message);
        else
            Assert.Contains($"described {status} (native status {status}, {(int)status})", ex.Message);
    }

    [Fact]
    public void ADescribeThatThrows_LeavesTheCode()
    {
        var ex = NativeErrors.Map(NativeStatus.KekNotFound, NativeErrors.Phase.Open, Wrapped, new FakeNativeAead { DescribeThrows = true });

        Assert.Contains("(native status KekNotFound, -17)", ex.Message);
        Assert.Contains("hkdfguard provision", ex.Message);
    }

    [Fact]
    public void FileNotFound_NamesTheFile()
    {
        var ex = Assert.IsType<FileNotFoundException>(NativeErrors.Map(NativeStatus.FileNotFound, NativeErrors.Phase.Open, KeyFile, new FakeNativeAead()));

        Assert.Equal(KeyFile.KeyFilePath, ex.FileName);
    }

    [Fact]
    public void OutsideRoots_SaysWhereKeyFilesMayLive()
        => Assert.Contains(NativeErrors.OutsideRootsAdvice,
            NativeErrors.Map(NativeStatus.FileOutsideRoots, NativeErrors.Phase.Open, KeyFile, new FakeNativeAead()).Message);

    [Fact]
    public void SessionLimit_NamesTheSettingForTheKind()
    {
        var native = new FakeNativeAead();

        Assert.Contains(NativeErrors.PolicySetting("[session] max_sessions", "SessionMaxSessions"),
            NativeErrors.Map(NativeStatus.SessionLimitReached, NativeErrors.Phase.Open, KeyFile, native).Message);
        Assert.Contains(NativeErrors.PolicySetting("[session] max_wrapped_sessions", "SessionMaxWrappedSessions"),
            NativeErrors.Map(NativeStatus.SessionLimitReached, NativeErrors.Phase.Open, Wrapped, native).Message);
    }

    [Fact]
    public void MemoryProtection_OnWindowsOnly_SaysToRaiseTheWorkingSet()
    {
        var message = NativeErrors.Map(NativeStatus.MemoryProtectionFailed, NativeErrors.Phase.Open, KeyFile, new FakeNativeAead()).Message;

        Assert.Equal(OperatingSystem.IsWindows(), message.Contains(NativeErrors.WindowsWorkingSetAdvice.Trim(), StringComparison.Ordinal));
    }

    [Fact]
    public void PolicyAgeLimits_NameTheirSettings()
    {
        var native = new FakeNativeAead();

        Assert.Contains(NativeErrors.PolicySetting("[payloads] encrypt_max_age_seconds", "PayloadEncryptMaxAgeSeconds"),
            NativeErrors.Map(NativeStatus.KeyRotationRequired, NativeErrors.Phase.Encrypt, KeyFile, native).Message);
        Assert.Contains(NativeErrors.PolicySetting("[payloads] max_age_seconds", "PayloadMaxAgeSeconds"),
            NativeErrors.Map(NativeStatus.PayloadExpired, NativeErrors.Phase.Decrypt, KeyFile, native).Message);
    }

    [Fact]
    public void PolicySettings_AreSpelledAsThisPlatformsPolicySpellsThem()
    {
        var expected = OperatingSystem.IsLinux() ? "linux" : OperatingSystem.IsWindows() ? "windows" : "macos";

        Assert.Equal(expected, NativeErrors.PolicySetting("linux", "macos", "windows"));
        Assert.Equal(OperatingSystem.IsLinux() ? "linux" : "macos", NativeErrors.PolicySetting("linux", "macos"));
    }
}
