using System.Security.Cryptography;
using HkdfGuard.Abstractions;
using HkdfGuard.DataEncryptionKey;
using HkdfGuard.Native.Interop.Test.TestHelpers;
using HkdfGuard.Native.Test.TestHelpers;

namespace HkdfGuard.Native.Test;

/// <summary>
/// Native ephemeral keys (spec §8.5) against the installed library: a ring with Native storage,
/// and a service with no KEK. The tests that need a policy setting are in
/// NativePolicyIntegrationTests.
/// </summary>
public class NativeEphemeralKeyIntegrationTests
{
    private static KeyRingBuilder Builder(string service) => new KeyRingBuilder()
        .WithServiceName(service)
        .WithCryptoProviderFactory(new NativeCryptoProviderFactory())
        .WithEphemeralKeyStorage(EphemeralKeyStorage.Native);

    private static string Read(IDataProtector protector, string formatted)
    {
        var result = new char[protector.GetMaxDecryptedLength(formatted)];
        return new string(result, 0, protector.Decrypt(formatted, result));
    }

    [WrappedKeysFact]
    public async Task ARing_WithNativeStorage_RoundTrips_UnderEachAlgorithm()
    {
        foreach (var algorithm in new[] { AeadAlgorithm.Aes256Gcm, AeadAlgorithm.ChaCha20Poly1305 })
        {
            await using var ring = await Builder(NativeHost.Service).WithAlgorithm(algorithm).WithEphemeralKey(1).WithEphemeralKey(2).BuildAsync();
            var protector = ring.CreateProtector("sessions");

            var formatted = protector.Encrypt("kept by the native library");

            Assert.StartsWith("enc::v2::", formatted);
            Assert.Equal("kept by the native library", Read(protector, formatted));
            Assert.All(new[] { 1, 2 }, v => Assert.Equal(algorithm, ring.Get(v).Algorithm));
        }
    }

    [WrappedKeysFact]
    public async Task TwoNativeKeys_DoNotReadEachOthersValues()
    {
        await using var one = await Builder(NativeHost.Service).WithEphemeralKey(1).BuildAsync();
        await using var two = await Builder(NativeHost.Service).WithEphemeralKey(1).BuildAsync();

        var formatted = one.CreateProtector("sessions").Encrypt("only for one");

        Assert.ThrowsAny<CryptographicException>(() => Read(two.CreateProtector("sessions"), formatted));
    }

    [WrappedKeysFact]
    public async Task AServiceWithNoKek_FailsTheBuild()
    {
        var ex = await Assert.ThrowsAnyAsync<CryptographicException>(() =>
            Builder(NativeTestEnvironment.UnprovisionedServiceName).WithEphemeralKey(1).BuildAsync());

        Assert.Contains(NativeTestEnvironment.UnprovisionedServiceName, ex.Message);
    }
}
