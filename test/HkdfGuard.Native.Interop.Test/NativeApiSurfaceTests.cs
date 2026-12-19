using System.Runtime.InteropServices;
using HkdfGuard.Abstractions;
using HkdfGuard.Native.Interop.Internal;

namespace HkdfGuard.Native.Interop.Test;

/// <summary>
/// The parts of the public surface that don't need a library: the header's constants and numbers,
/// capability discovery, the platform choice, and status descriptions.
/// </summary>
public class NativeApiSurfaceTests
{
    // --- Constants and numbers, from the shared header ---------------------------------------------

    [Theory]
    [InlineData(0, 40)]       // 28 bytes -> 40 characters
    [InlineData(1, 40)]
    [InlineData(2, 40)]
    [InlineData(3, 44)]
    [InlineData(32, 80)]
    [InlineData(1024, 1404)]
    [InlineData(HkdfGuardNative.AeadMaxPlaintextLength, 2_147_483_644)]
    public void AeadValueLength_IsTheHeadersFormula(int plaintextLength, int expected)
        => Assert.Equal(expected, HkdfGuardNative.AeadValueLength(plaintextLength));

    [Theory]
    [InlineData(-1)]
    [InlineData(HkdfGuardNative.AeadMaxPlaintextLength + 1)]
    public void AeadValueLength_RefusesALengthEncryptWouldRefuse(int plaintextLength)
        => Assert.Throws<ArgumentOutOfRangeException>(() => HkdfGuardNative.AeadValueLength(plaintextLength));

    [Fact]
    public void TheValueOfTheLargestPlaintext_WithItsNul_StillFitsAnInt()
        => Assert.True(HkdfGuardNative.AeadValueLength(HkdfGuardNative.AeadMaxPlaintextLength) + 1 > 0);

    [Fact]
    public void TheSizeConstants_AreTheHeaders()
    {
        Assert.Equal(28, HkdfGuardNative.AeadOverhead);
        Assert.Equal(284, HkdfGuardNative.WrappedMaxLength);
        Assert.Equal(510, HkdfGuardNative.SecretWrappedMaxLength);
        Assert.Equal(256, HkdfGuardNative.SecretMaxLength);
        Assert.Equal(64, HkdfGuardNative.SecretNameMaxLength);
    }

    [Fact]
    public void TheAlgorithms_AreTheHeadersNumbers()
    {
        Assert.Equal(1, (int)AeadAlgorithm.Aes256Gcm);
        Assert.Equal(2, (int)AeadAlgorithm.ChaCha20Poly1305);
    }

    [Theory]
    [InlineData(NativeStatus.SessionSuspended, -112)]
    [InlineData(NativeStatus.SessionLimitReached, -113)]
    [InlineData(NativeStatus.EncryptionLimitReached, -114)]
    [InlineData(NativeStatus.AlgorithmUnsupported, -115)]
    [InlineData(NativeStatus.CiphertextMalformed, -116)]
    [InlineData(NativeStatus.CiphertextAuthFailed, -117)]
    [InlineData(NativeStatus.MemoryProtectionFailed, -118)]
    [InlineData(NativeStatus.KeyRotationRequired, -119)]
    [InlineData(NativeStatus.PayloadExpired, -120)]
    [InlineData(NativeStatus.FileUntrusted, -39)]
    [InlineData(NativeStatus.FileOutsideRoots, -40)]
    [InlineData(NativeStatus.PayloadAuthFailed, -11)]
    [InlineData(NativeStatus.SignedDeliveryRequired, -138)]
    public void TheNewStatuses_AreTheHeadersNumbers(NativeStatus status, int expected)
        => Assert.Equal(expected, (int)status);

    [Fact]
    public void NotSupported_CanNeverBeANativeCode()
        => Assert.Equal(int.MinValue, (int)NativeStatus.NotSupported);

    [Fact]
    public void EveryStatus_IsDescribed()
    {
        foreach (var status in Enum.GetValues<NativeStatus>().Where(s => s != NativeStatus.Ok))
            Assert.False(string.IsNullOrEmpty(StatusDescriptions.Common(status)), $"{status} has no description");
    }

    [Theory]
    [InlineData("LINUX", "/etc/hkdfguard/policy.toml")]
    [InlineData("WINDOWS", @"HKLM\Software\Policies\HkdfGuard")]
    [InlineData("OSX", "keychain")]
    public void APlatformsOwnAdvice_TakesPrecedence(string platform, string hint)
    {
        var status = platform == "OSX" ? NativeStatus.KekAccessDenied : NativeStatus.PolicyInvalid;

        Assert.Contains(hint, StatusDescriptions.Describe(status, p => p == OSPlatform.Create(platform)));
    }

    [Fact]
    public void ACodeNoPlatformRefines_GetsTheSharedText()
        => Assert.Equal(StatusDescriptions.Common(NativeStatus.CiphertextAuthFailed),
            StatusDescriptions.Describe(NativeStatus.CiphertextAuthFailed, p => p == OSPlatform.Linux));

    [Fact]
    public void AnUnknownCode_HasNoDescription()
        => Assert.Null(StatusDescriptions.Describe((NativeStatus)(-150), _ => false));

    // --- Capabilities from the exports ---------------------------------------------------------------

    [Fact]
    public void EveryExport_GivesEveryGroup()
        => Assert.Equal(
            NativeCapabilities.Aead | NativeCapabilities.Secrets | NativeCapabilities.Hardening | NativeCapabilities.Wrapped,
            FunctionPointerApi.CapabilitiesOf(FunctionPointerApi.Exports.Select(e => e.Name)));

    [Fact]
    public void NoExports_GiveNoGroup()
        => Assert.Equal(NativeCapabilities.None, FunctionPointerApi.CapabilitiesOf([]));

    [Theory]
    [InlineData("hkdfguard_encrypt", NativeCapabilities.Aead)]
    [InlineData("hkdfguard_decrypt", NativeCapabilities.Aead)]
    [InlineData("hkdfguard_open_secret_file", NativeCapabilities.Secrets)]
    [InlineData("hkdfguard_unwrap_secret", NativeCapabilities.Secrets)]
    [InlineData("hkdfguard_harden_process_with_flags", NativeCapabilities.Hardening)]
    [InlineData("hkdfguard_generate_and_wrap_dek", NativeCapabilities.Wrapped)]
    [InlineData("hkdfguard_encrypt_wrapped", NativeCapabilities.Wrapped)]
    [InlineData("hkdfguard_decrypt_wrapped", NativeCapabilities.Wrapped)]
    [InlineData("hkdfguard_wrapped_key_release", NativeCapabilities.Wrapped)]
    public void OneMissingFunction_LeavesOutItsWholeGroup_AndOnlyThatGroup(string missing, NativeCapabilities group)
    {
        var all = NativeCapabilities.Aead | NativeCapabilities.Secrets | NativeCapabilities.Hardening | NativeCapabilities.Wrapped;

        var capabilities = FunctionPointerApi.CapabilitiesOf(FunctionPointerApi.Exports.Select(e => e.Name).Where(n => n != missing));

        Assert.Equal(all & ~group, capabilities);
    }

    [Fact]
    public void ALibraryWithoutTheWrappedKeyFunctions_HasEverythingElse()
    {
        // The first 0.9.4 builds: encrypt, decrypt and secrets, but no wrapped-key functions.
        string[] early = ["hkdfguard_encrypt", "hkdfguard_decrypt", "hkdfguard_open_secret_file", "hkdfguard_unwrap_secret",
            "hkdfguard_harden_process_with_flags", "hkdfguard_generate_and_wrap_dek", "hkdfguard_wrap_dek", "hkdfguard_unwrap_dek"];

        Assert.Equal(NativeCapabilities.Aead | NativeCapabilities.Secrets | NativeCapabilities.Hardening, FunctionPointerApi.CapabilitiesOf(early));
    }

    // --- The platform choice -------------------------------------------------------------------------

    private static readonly LoadedLibrary WindowsLibrary = new(1, "windows", new Version(0, 9, 4));
    private static readonly LoadedLibrary MacOsLibrary = new(2, "macos", new Version(0, 9, 4));
    private static readonly LoadedLibrary LinuxLibrary = new(3, "linux", null);

    private static LoadedLibrary LoadOn(string platform)
        => NativeLibraryHost.Load(p => p == OSPlatform.Create(platform), platform, () => WindowsLibrary, () => MacOsLibrary, () => LinuxLibrary);

    [Theory]
    [InlineData("WINDOWS", "windows")]
    [InlineData("OSX", "macos")]
    [InlineData("LINUX", "linux")]
    public void EachPlatform_LoadsThroughItsOwnLoader(string platform, string expected)
        => Assert.Equal(expected, LoadOn(platform).Path);

    [Fact]
    public void AnUnsupportedPlatform_ThrowsNamingIt()
    {
        var ex = Assert.Throws<PlatformNotSupportedException>(() => LoadOn("FREEBSD"));

        Assert.Contains("FREEBSD", ex.Message);
    }
}
