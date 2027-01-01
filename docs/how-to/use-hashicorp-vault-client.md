# Call Vault's API with the HashiCorp Vault client

This page uses `VaultClient`, from the package `HkdfGuard.Integration.HashiCorpVault`, to call
HashiCorp Vault's HTTP API from .NET: logging in, managing tokens, the KV and cubbyhole secrets
engines, the transit engine, and through generic methods anything else Vault exposes. It's a port of
HashiCorp's [vault-client-go](https://github.com/hashicorp/vault-client-go), generated from the same
OpenAPI spec but only for the endpoints HkdfGuard needs, and it holds Vault tokens the way the rest of
HkdfGuard does: only in protected form.

To read secrets into memory your application uses, prefer `HashiCorpVaultSecretCache` (package
`HkdfGuard.Cache.HashiCorpVault`). It reads each secret straight into pinned memory and keeps it
encrypted. `VaultClient` returns response data as ordinary .NET strings and JSON values, like any
other API client.

## 1. Create a client

A client needs a token protector: a protector on your application's key ring, created for
`VaultClient.TokenPurpose`. Every token the client holds is encrypted with it.

```csharp
using HkdfGuard.Integration.HashiCorpVault;
using HkdfGuard.Integration.HashiCorpVault.Schema;

// keyRing is your application's KeyRing; see Getting started.
var tokenProtector = keyRing.CreateProtector(VaultClient.TokenPurpose);

using var vault = new VaultClient(tokenProtector, new VaultClientOptions
{
    Address = new Uri("https://vault.example.com:8200"),
});
```

Or take every setting from the environment variables vault-client-go and the `vault` CLI read
(`VAULT_ADDR`, `VAULT_TOKEN`, `VAULT_NAMESPACE`, `VAULT_CACERT` and the rest):

```csharp
using var vault = new VaultClient(tokenProtector, VaultClientOptions.FromEnvironment(tokenProtector, keyRing));
```

`FromEnvironment` protects `VAULT_TOKEN` with the protector you pass. Without a protector it ignores
`VAULT_TOKEN`. Given the ring too, it keeps the token encrypted under the ring's current key as the
ring rotates (see [Tokens and key rotation](#tokens-and-key-rotation)).

It refuses `VAULT_CACERT`, `VAULT_CACERT_BYTES` and `VAULT_CAPATH` with a `FormatException` unless you
pass `allowCaFromEnvironment: true`: they decide who may vouch for Vault, and so who is sent the
token. The client logs a warning when it uses them. On Linux, .NET itself also takes the system's
CA certificates from `SSL_CERT_FILE` and `SSL_CERT_DIR`, which this doesn't cover: set `Tls` to a CA
of your own, or protect the service's environment.

To trust a private CA or present a client certificate, set `Tls` to a `VaultTlsOptions`. It takes
PEM, as vault-client-go does, or a password-protected PKCS#12 trust store (`TrustStoreFile`) and
client key store (`ClientKeyStoreFile`). A store's password is given encrypted, by a protector on
your key ring created for `VaultTlsOptions.PasswordPurpose` (`VaultTlsOptions.ProtectPassword`),
and decrypted only while the store is read. The secret cache and the pipeline writer take the
same `VaultTlsOptions` through their own `Tls` option.

A few rules keep these settings from reaching further than you meant:

- **Every TLS file must come from where only administrators could put it.** The CA certificate
  file (`VAULT_CACERT`), each file in the CA directory (`VAULT_CAPATH`), the client certificate and
  key (`VAULT_CLIENT_CERT`, `VAULT_CLIENT_KEY`) and both key stores are read through `TrustedFile`.
  Each is refused unless only administrators, and the principals `VaultTlsOptions.FileTrust`
  names, could have written or replaced it and every folder above it. Whoever can add a CA
  certificate can have the client trust their own server and send it the token. Add the account
  or group that deploys the files to `FileTrust`, never the account the application runs as,
  except on a developer machine. The client key and the key stores are read into pinned memory.
- **TLS settings need a handler that hasn't sent a request.** A `SocketsHttpHandler` takes its own
  copy of its TLS settings at its first request and ignores any change after it, so a CA set then
  would silently give way to the operating system's trust. The client refuses a supplied handler
  that has already been used.
- **A custom CA vouches only for TLS server certificates.** A certificate it issued whose extended
  key usage leaves out server authentication, such as a client certificate, is refused as Vault's.
- **Revocation is checked only if you ask.** Set `Tls.RevocationMode` to `Online` or `Offline` to
  refuse a server certificate that is revoked, or whose status can't be found. It is `NoCheck` by
  default, since most private CAs publish no revocation list.
- **A unix socket must be one only administrators could have made.** Whoever listens on it is sent
  the token, so the socket, its owner and every folder above it are checked each time the client
  connects. Name the account your Vault Agent runs as in `SocketTrust`. Anyone may be allowed to
  connect to the socket. On Windows only the folders above it are checked.
- **A handler you supply is never reconfigured behind your back.** If you pass
  `HttpMessageHandler`, the client sets TLS and unix-socket callbacks on it only where none is set
  already. It refuses rather than replace yours, or another client's on a shared handler, so give
  each client a handler of its own. A handler fresh from `VaultHttp.CreateHandler()` is accepted for a
  unix socket.
- **`InsecureSkipVerify` (`VAULT_SKIP_VERIFY`) is logged and contained.** The client logs a warning
  whenever certificate verification is off, and refuses it for a handler you supply, where it would
  turn off verification for everything else that handler serves. `FromEnvironment` refuses
  `VAULT_SKIP_VERIFY=true` with a `FormatException` unless you pass
  `allowInsecureFromEnvironment: true`, for development only, so a variable alone never turns
  verification off.
- **A handler must say it doesn't follow redirects.** The client reads `AllowAutoRedirect`, or
  `AutomaticRedirection` for handlers such as `WinHttpHandler`. A handler with neither property
  counts as following redirects and is refused, since one that did would send the token along.
  For a test double, add `public bool AllowAutoRedirect => false;` to it.
- **A loopback address is never sent through a proxy.** The client's own handler reaches a local
  Vault Agent or dev server directly, whatever `HTTP_PROXY` or the system proxy says: loopback is
  the one place plain `http` is allowed, and a proxy given that request would see the token and
  every secret in it. Every other address uses the proxy it otherwise would. A handler you supply
  keeps its own proxy settings.
- **Client private keys never become strings.** PEM keys are decoded into pinned memory and zeroed
  once loaded. On Windows the key is held in a temporary key container, and on macOS .NET holds any
  private key in a temporary keychain file, because their TLS stacks can't sign with a key held
  only in memory. Each is deleted when the client certificate is disposed, which the client does
  when you dispose it (and the secret cache and pipeline writer when you dispose them). **Dispose
  the client:** .NET runs no finalizers at exit, so an undisposed one leaves the file on disk, as
  a crash does.

> **Security:** The address must be `https`. Plain `http` is allowed only on a loopback address (a
> local Vault Agent or dev server), or when you set `AllowUnencryptedHttp`, because every request
> carries a token. Loopback means a loopback IP address (`127.0.0.1`, `[::1]`), or `localhost`
> only if it resolves to loopback addresses alone, checked when the client is created and before a
> redirect is followed. The client's own handler checks again as it connects, and connects to
> nothing but loopback; a handler you supply doesn't, so prefer the IP address with one. Another
> local user can listen on the port while the agent is down: set `RequireHttps` to refuse `http`
> even on loopback, or use a unix socket.

The client's own handler reports nothing to .NET's HTTP tracing (`System.Net.Http` activities and
`DiagnosticSource` events), which would show the token's header and the secret's path. With a
handler you supply, set `ActivityHeadersPropagator` to null for the same.

Errors keep secrets out of what gets logged. A response that isn't Vault's error list (a proxy's
page, say) is never quoted in the exception's message; it is in `RawResponseBytes`. An exception's
`RequestUri` and `RedirectLocation` hold no query or fragment, and an environment variable that
can't be read is named but never quoted, since `VAULT_ADDR` can hold credentials.

## 2. Authenticate

Log in with any auth method. The `Auth` methods are generated, one per endpoint. The token in the
response is protected as the response is read, so it never becomes a string. Hand it straight to the
client:

```csharp
var login = await vault.Auth.AppRoleLoginAsync(new AppRoleLoginRequest
{
    RoleId = roleId,
    SecretId = secretId,
});
vault.SetToken(login!.Auth!.ClientToken!.KeepCurrent(tokenProtector, keyRing));
```

For a token you already hold, `vault.SetToken(StaticVaultToken.Protect(tokenProtector, keyRing, token))`
protects it and keeps only the protected form.
These are the same token types `HashiCorpVaultSecretCache` takes. A protected token only works for the
protector it was protected with, though, and the cache's purpose (`HashiCorpVaultSecretCache.TokenPurpose`)
isn't the client's, so protect a token separately for each.
Clear your own copy afterwards. To log in, renew and replace tokens on your own schedule, implement
`IVaultTokenProvider`; the client asks it for a protected token on every request.

### Tokens and key rotation

A protected token is encrypted under the key that was current when it was protected. If the ring
rotates and retires keys, as an ephemeral key does, a token protected once stops decrypting when
that key retires (2-3 days at the defaults), and every request fails with
`InvalidOperationException` ("a key version the key ring no longer holds") until the process
restarts. `StaticVaultToken.KeepCurrent(tokenProtector, keyRing)`, and the `Protect` and
`FromEnvironment` overloads that take the ring, have the ring encrypt the token again on each
rotation, while the old key still decrypts. The client has no ring of its own, so it can't do this
for you; `SetToken(token)` with a plain token, `ProtectToken` and a login's `ClientToken` are
protected once. `HashiCorpVaultSecretCache` keeps a `StaticVaultToken` it's given current itself.
An `IVaultTokenProvider` of your own must protect afresh, or re-encrypt, on rotation.

## 3. Call Vault

The generated methods are grouped as vault-client-go groups them. Only a subset of Vault's API is
generated, the endpoints listed in `generator.json`:

| Group | What it has |
|---|---|
| `vault.Auth` | Every auth method's login (`AppRoleLoginAsync`, `KubernetesLoginAsync`, `AwsLoginAsync`, `CertLoginAsync`, `JwtLoginAsync`, ...), the JWT/OIDC browser flow and Okta push verification, and creating, looking up, renewing and revoking tokens |
| `vault.Secrets` | The KV version 2 and 1 engines, cubbyhole, and the whole transit engine (encrypt, decrypt, rewrap, data keys, sign, verify, HMAC, random bytes, and creating, rotating, configuring and trimming keys) |
| `vault.System` | Health, seal status, leader status, the list of mounts, and wrapping (wrap, unwrap, rewrap, lookup) |

Configuring auth methods and other secrets engines, policies, identity and the rest of `sys/` aren't
generated: use the generic methods below, or add them to `generator.json` and regenerate. Each
generated method is named after the endpoint's operation ID (`kv-v2-read` is `KvV2ReadAsync`), takes
the path's parameters and a typed request body, and returns a typed response from the `Schema`
namespace.

A parameter that names one thing (a transit key, a role, a user) is one path segment, and a `/` or
`\` in it is refused with `ArgumentException`. Vault decodes an escaped `/`, so the key name
`victim/rotate` would otherwise reach `keys/victim/rotate`, a different endpoint, with your token.
Only a mount path and a secret's path (the parameter named `path`) may span segments, and neither
may hold a `.` or `..` segment. A secrets engine's mount path, and a KV version 1 secret's path, may
not hold `sys`, `auth` or `identity` as a segment either: under a namespace those are Vault's own
APIs, so a mount path of `admin/sys` would call them. If an engine really is mounted there, set
`AllowReservedMountSegments`; a mount path that starts with one is refused regardless. For a name Vault itself allows a `/` in, use the generic methods.

`TokenLookUpAsync` and `TokenLookUpSelfAsync` return the token's properties with the token itself
(`id`) overwritten by `*`: it is the token you passed in, and returning it as plain data would put
it on the heap as an ordinary string. The generic methods do the same for those two paths.

```csharp
// The engine's default mount is "kv-v2"; a dev server mounts KV version 2 at "secret".
var kv = new VaultRequestOptions { MountPath = "secret" };

await vault.Secrets.KvV2WriteAsync("myapp/config", new KvV2WriteRequest
{
    Data = new Dictionary<string, object?> { ["feature"] = "on" },
}, kv);

var config = await vault.Secrets.KvV2ReadAsync("myapp/config", kv);
var feature = config!.Data!.Data!["feature"].GetString();

var mounts = await vault.System.MountsListSecretsEnginesAsync();
```

The generic methods reach any path, typed or not:

```csharp
var raw = await vault.ReadAsync("sys/mounts");
await vault.WriteAsync("secret/data/myapp/flags", new Dictionary<string, object?>
{
    ["data"] = new Dictionary<string, object?> { ["beta"] = true },
});
var keys = await vault.ListAsync("secret/metadata/myapp");
await vault.DeleteAsync("secret/metadata/myapp/flags");
```

The generic methods refuse a path with an empty, `.` or `..` segment, white space at either end,
or holding `?`, `#`, `%`, `\` or a control character, with `ArgumentException`. Each of these would otherwise make the
request reach a different path than the one written: `secret/data/` + `../../sys/policies/acl/root`
leaves the mount, and `foo?list=true` turns a read into a list. Put query parameters in
`VaultRequestOptions.QueryParameters` instead. A name from outside your application can still
name any secret under the path you put it in, so check it against what that caller may read.

`VaultRequestOptions` sets things for one request: another token, a namespace, extra headers or
query parameters, MFA credentials, response wrapping, or a forwarding mode. The client's own
`Set...` methods set them for every later request, and a request's settings win over the client's.

### Wrap and unwrap a response

```csharp
var wrapped = await vault.Secrets.KvV2ReadAsync("myapp/config", kv with { ResponseWrappingTtl = TimeSpan.FromMinutes(5) });
var unwrapped = await vault.UnwrapAsync<KvV2ReadResponse>(wrapped!.WrapInfo!.Token!);
```

The wrapping token is protected by this client's protector. A process with a different key ring
can't use it as it is.

### Handle errors

Vault's refusals throw `VaultResponseException`, with Vault's status and error messages. A redirect
the client won't follow throws `VaultRedirectException`: a 301, 302, 307 or 308 unless
`FollowRedirects` is set, and any other redirect status (303, say) always, since nothing was read
or written. A followed redirect carries the token, so it may lead only to `Address`'s own server or
to one listed in `RedirectHosts` ("host" or "host:port"; a bare host is taken on `Address`'s port).
List a cluster's other nodes there when a standby redirects to the active node. Both derive from
`HttpRequestException`.
A request that outlives `RequestTimeout` (60 seconds by default) throws `TimeoutException`.

```csharp
try
{
    await vault.Secrets.KvV2ReadAsync("myapp/missing", kv);
}
catch (VaultResponseException e) when (VaultClient.IsErrorStatus(e, HttpStatusCode.NotFound))
{
    // No such secret.
}
```

## How it differs from vault-client-go

| | vault-client-go | `VaultClient` |
|---|---|---|
| Tokens | Plain strings (`SetToken(string)`) | Protected by the token protector; decrypted only into the request's header, zeroed once it's sent |
| Login and wrapping tokens in responses | Strings | Protected as they're read (`StaticVaultToken`) |
| Address | Any scheme | `https`, or `http` on loopback, or `unix://`; any other `http` needs `AllowUnencryptedHttp`, and `RequireHttps` refuses it all |
| Redirects | Follows one, never `https` to `http` | Refused (`VaultRedirectException`) unless `FollowRedirects` is set; then as vault-client-go, plus 308, but only to `Address`'s server or one in `RedirectHosts`. Never counted as a success |
| Path parameters | Escaped, `/` included | The same for a mount or secret path; a `/` in any other parameter is refused |
| Proxy | `HTTP_PROXY` and friends | The same, except that a loopback address is always direct |
| Token lookup | Returns the token (`id`) | `id` overwritten with `*` |
| Address with a path | Path dropped | Kept as a prefix, for Vault behind a reverse proxy |
| Free-form values | `map[string]interface{}` | `Dictionary<string, object?>` sent, `Dictionary<string, JsonElement>` returned |
| Optional fields | Zero values left out (`omitempty`) | Nullable; null left out, so `false` and `0` can be sent |
| Response fields Vault types differently from its spec | Decoding fails | A number where the spec says string is read as its text |
| Rate limiting | `rate.Limiter` | `VaultRateLimiter`, the same token bucket |
| Retries, MFA, namespaces, replication, callbacks, TLS, unix sockets | Yes | Yes, as vault-client-go |
| Every request | | Sends `X-Vault-Request: true`, as the `vault` CLI does |
| Typed endpoints | All 907 | The 103 `generator.json` names: logins and tokens, KV, cubbyhole, transit, and a few of `sys/` |

## Regenerate from a newer spec, or for other endpoints

The `Generated/` folder is produced by `tools/HkdfGuard.Integration.HashiCorpVault.Generator` from
`src/HkdfGuard.Integration.HashiCorpVault/openapi.json`, which is vault-client-go's spec (Vault API
1.15.0). As in vault-client-go, operations whose ID ends in `2`, `3` or `4` (alternative paths to the
same endpoint) or starts with `enterprise-stub` are left out, along with their schemas.

`generator.json`, beside the spec, narrows that to the endpoints HkdfGuard needs. Its `include` list
holds regular expressions matched against method names without `Async` (`"^KvV2"`, `"^AppRoleLogin$"`).
Only the operations they match are generated, with only the schemas those operations use. Each
expression must match at least one operation, so a typo, or an endpoint a newer spec has dropped,
stops the generator instead of quietly generating less. To generate another endpoint, add a pattern
and regenerate. To generate everything vault-client-go does, delete the file.

To update:

1. Replace `openapi.json` with the newer spec. The simplest source is vault-client-go's own
   `openapi.json`. A spec read from your own Vault must use generic mount paths
   (`{kv_v2_mount_path}` and so on), as vault-client-go's does: the generator turns those into
   `VaultRequestOptions.MountPath` and needs a default for each.
2. From the repository root, run:

   ```bash
   dotnet run --project tools/HkdfGuard.Integration.HashiCorpVault.Generator
   ```

   It reads `generator.json` beside the spec (or the file `--settings` names), rewrites only the
   files that changed, and deletes those no longer produced.
3. Build and test. `GeneratedApiTests.TheGeneratedCode_IsWhatTheSpecGenerates` fails whenever the
   checked-in code isn't what the spec and `generator.json` generate, so a hand edit to `Generated/`
   doesn't survive. `TheGeneratedApi_IsTheSubsetGeneratorJsonNames` pins the subset itself; update it
   when you change `generator.json` on purpose.

If the generator meets something it doesn't handle, such as an inline object with its own
properties or a header parameter, it stops with an `InvalidDataException` naming the operation or
schema. Extend `VaultClientGenerator` rather than editing its output.

## Run the integration tests

`VaultClientIntegrationTests` write, read and delete secrets under `secret/hkdfguard-client-test/`
on a Vault dev server, wrap and unwrap a response, and create and revoke a token. They run only
when `HKDFGUARD_TEST_VAULT_TOKEN` is set and `HKDFGUARD_TEST_VAULT_ADDR` is a loopback address.
Otherwise they're reported as skipped.

```bash
docker run --rm -d --name vault-dev -p 8200:8200 hashicorp/vault server -dev -dev-root-token-id=dev-root
HKDFGUARD_TEST_VAULT_ADDR=http://127.0.0.1:8200 HKDFGUARD_TEST_VAULT_TOKEN=dev-root \
  dotnet test test/HkdfGuard.Integration.HashiCorpVault.Test
```

For a dev server started with `-dev-tls`, use its `https` address and set
`HKDFGUARD_TEST_VAULT_CACERT` to the CA certificate it prints. The tests trust it through
`VaultTlsOptions.ServerCertificatePem`, since the dev server writes it to a folder of yours, which
`ServerCertificateFile` would refuse (see `FileTrust`).
