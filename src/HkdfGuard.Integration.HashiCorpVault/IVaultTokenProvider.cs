using HkdfGuard.Abstractions;

namespace HkdfGuard.Integration.HashiCorpVault;

/// <summary>
/// Supplies a Vault token, protected: as the token protector of whatever uses it encrypted it
/// (tokenProtector.Encrypt(token)), never the token itself - <see cref="VaultClient"/>'s, or
/// HashiCorpVaultSecretCache's. Asked for once per request or fetch; the token is decrypted only to
/// put it in that request's X-Vault-Token header, and that copy is zeroed as soon as the request has
/// been sent. Logging in, renewing and replacing tokens are the provider's business, so any auth
/// method can sit behind it; <see cref="StaticVaultToken"/> is a token you already hold. Code that
/// runs before there is a key ring uses <see cref="IVaultTokenSource"/> instead.
/// </summary>
public interface IVaultTokenProvider
{
    /// <summary>
    /// The token to make the next request with, protected by the user's token protector. A token
    /// that isn't protected so fails the request with InvalidOperationException.
    /// </summary>
    /// <param name="cancellationToken">The request's cancellation, including its timeout.</param>
    ValueTask<string> GetTokenAsync(CancellationToken cancellationToken);
}

/// <summary>
/// A token held only in protected form: one issued elsewhere (VAULT_TOKEN, say), or one Vault
/// returned to a <see cref="VaultClient"/> - <see cref="VaultResponseAuth.ClientToken"/> after a
/// login, or <see cref="VaultResponseWrapInfo.Token"/> for a wrapped response - which the client
/// protects as it reads the response, so it never becomes a string. Nothing renews or replaces it,
/// so once it expires or is revoked every request fails with 403.
/// <para>
/// The protected form is encrypted under the ring's key of the moment. A ring that rotates and
/// retires keys (an ephemeral key, as the README recommends) would leave it undecryptable once that
/// version retires, failing every request until restart; <see cref="KeepCurrent"/>, or the
/// <see cref="Protect(IDataProtector, IKeyRing, ReadOnlySpan{char})"/> overload, has it encrypted
/// again under each new key while the old one still decrypts. HashiCorpVaultSecretCache does that
/// for a StaticVaultToken it is given; a <see cref="VaultClient"/> has no ring, so for one, use them.
/// </para>
/// </summary>
public sealed class StaticVaultToken : IVaultTokenProvider
{
    private readonly Lock _rotationLock = new();
    private volatile string _protectedToken;

    // The ring holds its rotation callback weakly: this keeps it alive exactly as long as the token.
    private Action<int>? _onRotated;

    /// <param name="protectedToken">The token as its user's token protector protected it
    /// (tokenProtector.Encrypt(token)), never the token itself; see <see cref="Protect(IDataProtector, ReadOnlySpan{char})"/>.</param>
    /// <exception cref="ArgumentException">protectedToken is empty</exception>
    public StaticVaultToken(string protectedToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(protectedToken);
        _protectedToken = protectedToken;
    }

    /// <summary>
    /// Protects token with tokenProtector - the protector the client or cache is given - and holds
    /// only the result. token is read-only, so it isn't zeroed: clear it once this returns. With a
    /// ring that retires keys, use the overload taking the ring.
    /// </summary>
    /// <exception cref="ArgumentNullException">tokenProtector is null</exception>
    /// <exception cref="ArgumentException">token is empty, or isn't printable ASCII without spaces</exception>
    public static StaticVaultToken Protect(IDataProtector tokenProtector, ReadOnlySpan<char> token)
    {
        ArgumentNullException.ThrowIfNull(tokenProtector);
        if (!VaultHttp.IsValidToken(token))
            throw new ArgumentException("A Vault token is printable ASCII, with no spaces.", nameof(token));

        return new StaticVaultToken(tokenProtector.Encrypt(token));
    }

    /// <summary>
    /// Protects token with tokenProtector, a protector on keyRing, and keeps it encrypted under the
    /// ring's current key as the ring rotates (<see cref="KeepCurrent"/>). token is read-only, so it
    /// isn't zeroed: clear it once this returns.
    /// </summary>
    /// <exception cref="ArgumentNullException">tokenProtector or keyRing is null</exception>
    /// <exception cref="ArgumentException">token is empty, or isn't printable ASCII without spaces</exception>
    public static StaticVaultToken Protect(IDataProtector tokenProtector, IKeyRing keyRing, ReadOnlySpan<char> token)
    {
        ArgumentNullException.ThrowIfNull(keyRing);
        var result = Protect(tokenProtector, token);
        result.KeepCurrent(tokenProtector, keyRing);
        // A rotation between the encryption and the registration would have gone unseen.
        result.ReEncrypt(tokenProtector);
        return result;
    }

    /// <summary>
    /// Has keyRing re-encrypt this token with tokenProtector, a protector on that ring, each time a
    /// new key version becomes current - before the version it superseded can retire - so the token
    /// keeps decrypting for as long as the ring does. Call it as soon as the token is protected (for
    /// a login's <see cref="VaultResponseAuth.ClientToken"/>, on the response): a rotation before
    /// the call isn't seen. A later call replaces an earlier one. A re-encryption that fails (the
    /// token isn't protected by tokenProtector) leaves the token as it was, so the request that uses
    /// it fails as it would have.
    /// </summary>
    /// <returns>This token.</returns>
    /// <exception cref="ArgumentNullException">tokenProtector or keyRing is null</exception>
    public StaticVaultToken KeepCurrent(IDataProtector tokenProtector, IKeyRing keyRing)
    {
        ArgumentNullException.ThrowIfNull(tokenProtector);
        ArgumentNullException.ThrowIfNull(keyRing);

        Action<int> onRotated = _ => ReEncrypt(tokenProtector);
        lock (_rotationLock)
            _onRotated = onRotated;
        keyRing.AddRotationCallback(onRotated);
        return this;
    }

    // Decrypts into pinned memory, encrypts under the current key, swaps, zeroes. Quietly: the ring
    // ignores a callback's exception, and a request still reports a token that won't decrypt.
    private void ReEncrypt(IDataProtector tokenProtector)
    {
        lock (_rotationLock)
        {
            char[] token;
            int length;
            try
            {
                token = VaultHttp.DecryptToken(tokenProtector, _protectedToken, out length);
            }
            catch (InvalidOperationException)
            {
                return;
            }

            try
            {
                _protectedToken = tokenProtector.Encrypt(token.AsSpan(0, length));
            }
            finally
            {
                ArrayUtility.ZeroMemory(token.AsSpan());
            }
        }
    }

    /// <inheritdoc/>
    public ValueTask<string> GetTokenAsync(CancellationToken cancellationToken) => ValueTask.FromResult(_protectedToken);

    /// <summary>The protected token: what <see cref="GetTokenAsync"/> returns, never the token itself.</summary>
    public override string ToString() => _protectedToken;
}
