using HkdfGuard.Abstractions;
using HkdfGuard.Integration.HashiCorpVault.Test.TestHelpers;

namespace HkdfGuard.Integration.HashiCorpVault.Test;

/// <summary>
/// Y1: a token protected once stops decrypting when the ring retires the key it was protected
/// under, failing every request until restart. KeepCurrent, and the Protect overload taking the
/// ring, have it encrypted again on each rotation, before the old key can retire.
/// </summary>
public class StaticVaultTokenRotationTests
{
    private static string Decrypt(IDataProtector protector, StaticVaultToken token)
    {
        var chars = VaultHttp.DecryptToken(protector, token.ToString(), out var length);
        return new string(chars, 0, length);
    }

    [Fact]
    public async Task ATokenProtectedOnce_FailsOnceItsKeyRetires_NamingTheCause()
    {
        await using var ring = new RetiringRing();
        var protector = ring.CreateProtector(VaultClient.TokenPurpose);
        var token = StaticVaultToken.Protect(protector, FakeVault.Token);

        ring.Rotate();
        ring.RetireSuperseded();

        var e = Assert.Throws<InvalidOperationException>(() => Decrypt(protector, token));
        Assert.Contains("no longer holds", e.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(token.ToString(), e.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Protect_WithTheRing_KeepsTheTokenDecrypting_AcrossRotationsAndRetirements()
    {
        await using var ring = new RetiringRing();
        var protector = ring.CreateProtector(VaultClient.TokenPurpose);
        var token = StaticVaultToken.Protect(protector, ring, FakeVault.Token);
        var first = token.ToString();

        for (var i = 0; i < 3; i++)
        {
            ring.Rotate();
            ring.RetireSuperseded();
            Assert.Equal(FakeVault.Token, Decrypt(protector, token));
        }

        Assert.NotEqual(first, token.ToString());
        Assert.StartsWith($"v{ring.CurrentVersion}:", await token.GetTokenAsync(CancellationToken.None), StringComparison.Ordinal);
    }

    [Fact]
    public async Task KeepCurrent_OnALoginsToken_KeepsItDecrypting()
    {
        await using var ring = new RetiringRing();
        var protector = ring.CreateProtector(VaultClient.TokenPurpose);
        // As the client's JSON reader makes a login's ClientToken.
        var token = new StaticVaultToken(protector.Encrypt(FakeVault.Token));

        Assert.Same(token, token.KeepCurrent(protector, ring));
        ring.Rotate();
        ring.RetireSuperseded();

        Assert.Equal(FakeVault.Token, Decrypt(protector, token));
    }

    [Fact]
    public async Task KeepCurrent_ATokenTheProtectorCantDecrypt_IsLeftAsItWas()
    {
        await using var ring = new RetiringRing();
        var protector = ring.CreateProtector(VaultClient.TokenPurpose);
        var other = ring.CreateProtector("another purpose");
        var token = new StaticVaultToken(other.Encrypt(FakeVault.Token)).KeepCurrent(protector, ring);
        var before = token.ToString();

        ring.Rotate();

        Assert.Equal(before, token.ToString());
        Assert.Throws<InvalidOperationException>(() => Decrypt(protector, token));
    }

    [Fact]
    public async Task KeepCurrent_RefusesNulls()
    {
        await using var ring = new RetiringRing();
        var protector = ring.CreateProtector(VaultClient.TokenPurpose);
        var token = StaticVaultToken.Protect(protector, FakeVault.Token);

        Assert.Throws<ArgumentNullException>(() => token.KeepCurrent(null!, ring));
        Assert.Throws<ArgumentNullException>(() => token.KeepCurrent(protector, null!));
        Assert.Throws<ArgumentNullException>(() => StaticVaultToken.Protect(protector, null!, FakeVault.Token));
    }

    [Fact]
    public async Task FromEnvironment_WithTheRing_KeepsVaultTokenDecrypting()
    {
        await using var ring = new RetiringRing();
        var protector = ring.CreateProtector(VaultClient.TokenPurpose);
        Func<string, string?> variables = name => name == "VAULT_TOKEN" ? "hvs.from-env" : null;

        var token = Assert.IsType<StaticVaultToken>(VaultClientOptions.FromEnvironment(variables, protector, ring).Token);
        ring.Rotate();
        ring.RetireSuperseded();

        Assert.Equal("hvs.from-env", Decrypt(protector, token));
    }

    [Fact]
    public async Task AClient_WhoseTokenKeepsCurrent_StillReadsAfterItsKeyRetires()
    {
        await using var ring = new RetiringRing();
        var protector = ring.CreateProtector(VaultClient.TokenPurpose);
        var vault = new FakeVault();
        using var client = new VaultClient(protector, new VaultClientOptions
        {
            Address = FakeVault.Address,
            HttpMessageHandler = vault,
            Token = StaticVaultToken.Protect(protector, ring, FakeVault.Token),
        });

        ring.Rotate();
        ring.RetireSuperseded();
        await client.ReadAsync("secret/data/app");

        Assert.Equal(FakeVault.Token, vault.Single().Header("X-Vault-Token"));
    }
}
