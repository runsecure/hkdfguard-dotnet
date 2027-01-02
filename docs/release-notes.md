# Release notes

## 0.9.5 (pre-release)

A Linux pipeline can now keep its data encryption key (DEK) out of .NET altogether, with the new
package `HkdfGuard.CryptoProvider.PipelineAgent`. This release also tightens what the native
loaders, trusted files, Vault connections and pipeline writers accept, and keeps secret names out
of logs.

### Host requirements

- **The native library 0.9.4 or later** on every host: Linux, macOS and Windows. The loaders
  refuse anything older. On Linux the version is the one the library states itself, which it does
  from 0.9.5 on. For 0.9.4 it is the installed dpkg or RPM package's, so a 0.9.4 library copied from
  the container overlay image or the tarball is refused; 0.9.5's loads.

### Packages

| Package | What it does |
|---|---|
| `HkdfGuard.CryptoProvider.PipelineAgent` | `PipelineAgent`, for a Linux pipeline whose DEK never enters .NET |

### Features

- **A pipeline's DEK can stay out of .NET.** The new package `HkdfGuard.CryptoProvider.PipelineAgent`
  drives the native library's `hkdfguard-pipeline` (0.9.5 or later, Linux only): its agent process
  generates the DEK, encrypts each value, and seals the DEK to each host. The pipeline writers'
  constructors now take an `IPipelineValueEncryptor`, which its `PipelineAgent` and every
  `IPipelineDataProtector` are, so code that calls them needs only recompiling. See
  [Keep the DEK out of the pipeline's process](how-to/deliver-a-dek.md#keep-the-dek-out-of-the-pipelines-process-linux).
- **`RemoteSecretCache.MissLifetime`** now defaults to 5 seconds (was 30), as in every port, so a
  secret created after a lookup missed it appears sooner. Set it to keep a longer one.

### Fixes

- **A Linux provider key can't bypass `TrustedFile`.** OpenSSL's own providers (`default`, `base`,
  `legacy`, `fips`, `null`) are refused. A `KeyUri` that is a file path is accepted only for
  `tpm2`, and the file is read through `TrustedFile` first and must be a TPM key blob. Any other
  must use the provider's own URI scheme: `handle:` for `tpm2`, `pkcs11:` or the provider's name for
  the rest. A `file:` URI is refused, and so is a `pkcs11:` URI holding `pin-value` anywhere.

- **A PKCS#12 file its password doesn't protect is refused.** .NET opens a file with no MAC, or
  with its key in a plain keyBag, whatever password it is given. Such a file now needs
  `AllowUnprotectedPrivateKey` with no `PasswordSecretName` (Options.Certificate): where a password is
  named, the file must be protected by it. It is always refused as a Vault key store.
- **An unprotected private key loads only with `AllowUnprotectedPrivateKey`.** An empty password secret
  now throws `KeyNotFoundException`, as a missing one does, instead of opening the file with the empty
  password. A PKCS#12 file that opens with no password, read with `RequirePrivateKey` false, now gives
  its certificate without the key.

- **macOS: the native loader no longer trusts a folder administrators can rearrange.** `/`, `/Library`,
  `/Library/Application Support` and `/Users` could be writable by `wheel` or `admin`, so a process
  of an administrator's could, with no password, rename the install's folder aside between its
  verification and its loading. **Group write is now accepted there only if the folder is also
  sticky, and an extended ACL entry for a group is refused on every folder.** The folders macOS
  27.3 ships pass as they are. If one is refused, run `sudo chmod g-w` on it, or `chmod -a` for an
  ACL entry.

- **`SecureFileSystem.VerifyPrivateFolder` refuses a path holding `..`** on Linux and macOS, with an `ArgumentException`. It checked the
  path with `..` removed as text, but the system resolves `..` after following symbolic links, so a
  caller that then wrote to the path it had passed could write to a folder that wasn't checked. Pass
  `Path.GetFullPath`'s result, and write to that same path. The pipeline writers already did.

- **Windows: the pipeline writers check who can change the output folder.** `SecureFileSystem.VerifyPrivateFolder`
  looked only for a link or junction there. It now also reads the owner and access control list of the
  folder and of every folder above it, as it already did on Linux and macOS, and refuses one that
  anyone but the account writing and administrators could change, or swap for another. That includes
  most folders made directly under a drive's root, and a folder whose permissions let anyone else
  change only the files created in it. See
  [Name the secrets](how-to/deliver-a-dek.md#name-the-secrets).

- **Lookups can't cache one value once per spelling of its name.** `ResolvingProtectedCacheCollection`
  kept an entry for each spelling looked up, without limit. It now keeps at most eight
  (`MaxCachedSpellings`) that differ only in ASCII case, forgetting the oldest.
- **`Invalidate` on a resolving collection forgets every case spelling.** `Invalidate("conn")` left
  `Conn` holding the value resolved before a rotation.

- **A per-user macOS install needs an opt-in.** It is loaded only after
  `HkdfGuardNative.AllowMacUserInstall()`, since anything running as the user can replace it.

- **An incomplete pull isn't written.** After `PullSecretsAsync` reports missing secrets, a pipeline
  writer refuses to write unless `AllowPartial` is set. It also checks the folder above the output
  before creating anything, so a link planted there can't have folders made elsewhere.

- **Vault connections are held to more.** Plain `http` to `localhost` connects only to loopback
  addresses, and `RequireHttps` refuses it altogether. A unix socket is checked as a trusted file is
  (`SocketTrust`). CA certificates named by environment variables need `allowCaFromEnvironment`.
  `Tls.RevocationMode` turns on revocation checks. HTTP tracing no longer sees the token. A completed
  write is no longer reported as failed when the token provider fails afterwards.

- **A Vault path that could reach Vault's own APIs is refused.** A mount path with a `sys`, `auth` or
  `identity` segment throws `ArgumentException`, and so does such a secret path for KV version 1: in
  `VaultClient`, the secret cache and the pipeline writer. If an engine really is mounted there, set
  `AllowReservedMountSegments`; the mount path's first segment is refused even so. A cache lookup of such
  a name throws rather than reporting the secret missing, so a collection doesn't go on to a later source.

- **Secrets Manager over plain `http` is refused**, except on this machine.

- **Text with half a surrogate pair is refused** rather than encrypted as U+FFFD.

- **More network filesystems and Windows groups are never trusted**: BeeGFS, OCFS2, GFS2, OrangeFS,
  PanFS, StorNext, ACFS, Ibrix and Parallels shared folders; and shared accounts and groups such as
  LOCAL SERVICE, NETWORK SERVICE, IIS_IUSRS and Power Users.

- **A value provider's `ArgumentException` propagates** from `ResolvingProtectedCacheCollection`. It was
  taken for a buffer that was too small, and the value was asked for again and again.

- **A template that can't be read never puts its text in an error.** `ResolvingProtectedCacheCollection`
  passed the template library's own exceptions on. It now throws an `InvalidDataException` that names the
  template and the kind of failure, whatever a later version of that library reports.
  `ConfigurationKeyException` is still passed on: its message gives only the item's position.

### Telemetry and logging

- **Failures no longer name secrets while sensitive logging is off.** In a failure that is logged or
  recorded on an activity, each secret or key name it could quote is replaced with `[redacted]`, in
  any ASCII case and as URLs and JSON escape it. Such an entry's exception is a stand-in with the
  original's type and text but no `InnerException`: a log filter that tests the exception's type
  needs `EnableSensitiveLogging`, or the text. On an activity, `exception.type` is still the
  original's. Exceptions thrown to callers are unchanged. New on `ComponentTelemetry`:
  `LoggedException`, `RecordFailure`, `NoteQuotedNames` and `RedactedName`.
- **`VaultClient` logs paths only while sensitive logging is on.** A KV path ends in the secret's name,
  and events 1 (`Retrying`) and 2 (`FollowingRedirect`) logged it. With sensitive logging off they show
  `[redacted]` in its place, and a redirect's scheme, host and port alone.
- **Decrypts are counted.** `hkdfguard.cache.operations` now also counts each decrypt of a
  `ProtectedCache` or a remote secret cache, as operation `hkdfguard.cache.decrypt` with result
  `success`, `not_found` or `error`, so its total rises. A cached value that can't be decrypted is
  also logged as event 2. A cache derived from `ProtectedCacheBase` can log it by overriding
  `OnDecryptFailed`, and leave its lookups uncounted by overriding `CountsDecrypts`.
- **"Completed" is logged only once the operation has.** Event 1 was logged before the operation
  ran, so it also appeared for one that then failed.

## 0.9.4 (pre-release)

The native HkdfGuard libraries now do the encryption and decryption. On a host, every data
encryption key (DEK) stays inside the native library, in protected memory, and .NET never sees it
or reads a key file. Every DEK, from any pipeline, reaches the host through the `hkdfguard` tool,
and certificate passwords come from `hkdfguard protect`. Each key uses AES-256-GCM or
ChaCha20-Poly1305.

### Host requirements

- **The native library 0.9.4 or later** on every host: Linux, macOS and Windows. The loaders
  refuse anything older on Windows and macOS. On Linux, an older library lacks the functions this
  release calls, so it fails with `PlatformNotSupportedException`.
- **Key files wrapped by 0.9.4.** Its wrapped payload records when the DEK was created. A key file
  or protected-secret file written by an earlier build fails with `InvalidDataException` (status
  -35, "must be wrapped again"). Deliver the DEK to `hkdfguard wrap` again, or redeploy.
- **On Linux, key files beneath a key file root.** The library opens a key file or
  protected-secret file only beneath a folder listed in its policy's `[key_files] roots`. The
  defaults are `/etc/hkdfguard/keys` and `/var/lib/hkdfguard/keys`. Any other path fails with
  `UnauthorizedAccessException` (status -40, `FileOutsideRoots`). Give each service its own folder
  there, such as `/etc/hkdfguard/keys/com.company.orders/`, or add its folder to `roots`. Setting
  `roots` replaces the defaults.

### Packages

| Package | What it does |
|---|---|
| `HkdfGuard.Native.Interop` | Loads the native library, with its load protections, and binds its C API |
| `HkdfGuard.Native` | `NativeCryptoProviderFactory` (key files and native ephemeral keys) and `NativeSecretSource` |
| `HkdfGuard.CryptoProvider.Managed` | In-memory keys, for managed ephemeral keys and the pipeline's `PipelineDataProtector` |

DEKs from a store's pipeline are delivered to the host and wrapped there. See
[Deliver a DEK from a pipeline to a host](how-to/deliver-a-dek.md). For certificate passwords,
see [Protect a certificate's password](how-to/protect-a-certificate-password.md).

### Building a ring

```csharp
var ring = await new KeyRingBuilder()
    .WithServiceName("com.company.orders")
    .WithCryptoProviderFactory(new NativeCryptoProviderFactory())
    .WithKeyFile(1, "/etc/hkdfguard/keys/com.company.orders/v1.key")   // AES-256-GCM by default
    .WithEphemeralKey(2)
    .BuildAsync();
```

- `WithAlgorithm(AeadAlgorithm)` sets the ring's default algorithm, which is `Aes256Gcm` if not
  set. `WithKeyFile` and `WithEphemeralKey` can each name their own algorithm.
  `WithEphemeralKeyStorage(EphemeralKeyStorage)` chooses managed or native ephemeral keys.
  `HkdfGuardOptions` has the same settings.
- `WithServiceName` is required whenever the ring has a key file or a native ephemeral key.
- `BuildAsync` opens each key file in the native library straight away. A missing, untrusted or
  unusable key file fails the build, not the first `Encrypt`. It also refuses the same key file
  (by full path) at two versions.

### Set in the native policy, not in .NET

- **Refresh and fail-open.** The library refreshes each key's session itself, under the
  `[session]` table: `refresh_seconds` (60 by default), `max_refresh_failures` (3),
  `allow_fail_open` and `idle_seconds` (900). While a key is suspended, every `Encrypt` and
  `Decrypt` throws `CryptographicException`, which says to see the native audit log.
- **Key age.** The `[payloads]` limits measure the DEK's own authenticated creation time:

  ```toml
  [payloads]
  encrypt_max_age_seconds = 31536000   # stop encrypting with a DEK after a year
  ```

  Past it, `Encrypt` throws `EncryptionLimitReachedException`, and values still decrypt.
  `max_age_seconds` stops decryption too. Neither limit is set by default. When a limit is
  reached, the library writes audit event 2014.

### Values

The stored format is `enc::v<n>::<base64>`. Inside .NET, a ciphertext is held as its value: the
base64 of `nonce ‖ ciphertext ‖ tag` as ASCII bytes, exactly the text after `enc::v<n>::`.
`ICryptoProvider` and `IDataEncryptionKey` take and return values, so a host does no base64 work
of its own. `DefaultFormatProvider.Parse` refuses base64 that isn't canonical (missing padding, or
non-zero unused bits) with `FormatException`, as the native library does.

### Features

- **ChaCha20-Poly1305** alongside AES-256-GCM, chosen per key: native keys, managed keys and the
  pipeline. A ChaCha20-Poly1305 value from the pipeline decrypts on the host.
- **Native ephemeral keys** (`EphemeralKeyStorage.Native`): the library generates and wraps the
  DEK, and the ring holds only the wrapped payload. They count against the policy's
  `max_wrapped_sessions` (16 by default).
- **Early rotation.** When the current ephemeral key can no longer encrypt, the ring rotates at
  once instead of waiting for its schedule.
- **Signed DEK delivery.** `PipelineDataProtector.WriteDekAsync` feeds `hkdfguard seal-dek`. The
  host's `hkdfguard wrap --dek-envelope-file` accepts the envelope only from a signer its policy
  pins.
- **`NativeSecretSource`** for certificate passwords, on Linux only (macOS and Windows keep the
  certificate in the keychain or certificate store, which needs no password). Secret names
  are 1-64 lowercase `[a-z0-9._-]`.
- **`HkdfGuardNative.Capabilities`**, which reports what the installed library supports.

### Fixes

- **A Vault client certificate's key no longer outlives the client.** On Windows its key is held in
  a temporary key container, and on macOS in a temporary keychain file; each is deleted only when the
  certificate is disposed, and the certificate was never disposed, so one was left on disk per
  process. `VaultClient`, and the `HttpClient` from `VaultHttp.CreateHttpClient` (so the HashiCorp
  Vault secret cache and pipeline writer), now dispose it with themselves, never a handler you
  supplied. On macOS a PEM client key is no longer round-tripped through an unencrypted PKCS#12
  export: macOS's TLS signs with it as it is.

- **`CertificateOptionsLoader` says what a certificate's key leaves on disk.** It said a PKCS#12
  key was "not persisted". On Windows it is held in a temporary key container, and on macOS any
  private key in a temporary keychain file, until the certificate is disposed: dispose the
  certificate it returns. A thumbprint over 256 characters is now refused before it is read, so an
  option's value can't overflow the stack.

- **Vault TLS files are read through `TrustedFile`.** `VaultTlsOptions`' CA certificate file and
  directory, client certificate and key, and trust and client key stores (`VAULT_CACERT`,
  `VAULT_CAPATH`, `VAULT_CLIENT_CERT`, `VAULT_CLIENT_KEY`) were read with no check on who could
  write them, so whoever could add a CA certificate could intercept the token. Each is now refused
  unless only administrators, and the principals the new `VaultTlsOptions.FileTrust` names, could
  have written it and the folders above it. **This refuses files a deployment or developer owns
  until `FileTrust` names that account.** The client key and the key stores are read into pinned
  memory. `TrustedFile` gains synchronous `Read` overloads for this.

- **`TrustedFile`'s checks always use the system's own libc and kernel32.** In a self-contained
  application, a `libc.so.6` (Linux) or `kernel32.dll` (Windows) placed in the application's folder
  was loaded ahead of the system's, despite `DefaultDllImportSearchPaths`, and answered the calls
  that decide whether a file can be trusted. `HkdfGuard.SecureFile` now has the same resolver rule
  as `HkdfGuard.Native.Interop`: system libraries are loaded from where the system keeps them, with
  no search.

- **On macOS, an extended ACL counts as permissions.** `TrustedFile` and the native loader checked
  only owners and mode bits, so `chmod +a "everyone allow write"` on a trusted file or a folder
  above it went unseen. An ACL entry that lets anyone else change a file or folder (write, append,
  add or delete entries, write attributes or the ACL, change the owner) now refuses it, as the
  same grant in the mode bits would. Entries that deny, that only grant reading, or that only pass
  to new children are ignored, so a home folder's `everyone deny delete` is fine.

- **The macOS native loader checks revocation.** After the code-signature check, a second pass asks
  Apple's servers whether the signing certificate, or the notarization, has been revoked, and
  refuses the library if so. As on Windows, a host that can't reach them still loads it.

- **The Linux native loader works on arm64.** On arm64, glibc's dependency listing starts with an
  entry that has no name (the listed library itself). The loader refused it as a line it couldn't
  read, so it refused the native library on every arm64 Linux host. That entry is now skipped;
  every other line is read as before.

- **`InternalsVisibleTo` grants only this repository's test assemblies.** The grant to
  `HkdfGuard.Benchmarks` is gone. The documentation's "never accepts a DEK" now says what holds:
  no public API accepts one. Internals, including the test-only constructor that takes a DEK, are
  no barrier against code already running in the process.

- **The Linux native loader refuses a dynamic-linker variable it can't read.** `LD_LIBRARY_PATH`,
  `LD_PRELOAD` and `LD_AUDIT`, as the process started with them, were decoded lossily, so a path
  that wasn't UTF-8 was checked as a different path, which usually didn't exist and so passed. Such
  a value is now refused with a `SecurityException`.

- **A buffer too small for a decrypted value is left untouched.** Decrypting into a caller's
  `Span<char>` that was too small wrote as much plaintext as fit, then threw. The protectors and
  caches now measure first, and throw `ArgumentException` without writing anything.

- **A failed native call leaves nothing in its output.** Whatever the native library wrote into
  the output buffer is zeroed when a call fails, such as a decrypt whose authentication fails,
  instead of relying on the library to have left it clean.

- **An encrypt into a too-small buffer no longer spends the key's budget.** The managed
  `AeadCryptoSession` checks the result size before counting the encryption.

- **An encrypted configuration value may start with whitespace or a byte-order mark.**
  `HasFormatMarker` matched only an exact prefix, so such a value read as plain text.

- **Remote cache secret bodies refuse a secret property in another case.** `SecretJsonBody`
  matched `SecretString`, `SecretBinary` and path steps by exact case, and skipped a property that
  differed only in case, which an SDK might still have read. Such a property is now refused with
  `InvalidDataException`; other properties are left alone, as before.

- **AWS and Azure responses must be for the secret asked for.** The caches and pipeline writers
  check the response's secret name (Secrets Manager's `Name`, exactly; Key Vault's `id`, ignoring
  case as Key Vault does) and throw `CryptographicException` otherwise, keeping nothing from it.

- **A secret in an Azure error response stays out of the exception.** For any status but 200, the
  cache and pipeline writer gave the body to `SecretClient` as received, and its
  `RequestFailedException` quotes the body, so a 203 carrying a value put it in the log. Key
  Vault's own error object still passes through; any other body is replaced with an error naming
  only the status.

- **Azure: `DisableChallengeResourceVerification` and a vault address with a path are refused.**
  The option sent the bearer token to whatever a server's challenge named. The vault address must
  be `https://{vault}...` alone: no path, query or credentials.

- **A Linux provider key can't bypass `TrustedFile`.** OpenSSL's own providers (`default`, `base`,
  `legacy`, `fips`, `null`) are refused. A `KeyUri` that is a file path is accepted only for
  `tpm2`, and the file is read through `TrustedFile` first and must be a TPM key blob. A `file:`
  URI is refused, and so is a `pkcs11:` URI holding `pin-value` anywhere.

- **A disposed `NativeCryptoProvider` refuses new calls at once.** It admitted any call while
  another was in flight, so steady traffic kept a disposed key working.

- **A proxy's JSON 404 no longer makes a Vault secret silently missing.** Only Vault's own "not
  found" (`{"errors":[]}`, or a KV version 2 answer for a deleted version) reads as missing; `{}`
  or `{"message":...}` is a failure.

- **Linux ACLs count in `TrustedFile`.** Under a POSIX ACL the group bits are its mask, so with the
  owning group trusted, a named user's write entry passed unseen. Each component's access ACL is
  now read, and a write grant to anyone untrusted is refused.

- **Secrets whose names differ only in case are one secret in `FilePerSecretCache`.** A value is
  bound to its name ignoring ASCII case, so on Linux `db-password` and `DB-PASSWORD` could each be
  read as the other. Names now match ignoring case on every platform, and a folder holding both is
  refused for that name.

- **Failure messages never quote what a store sent.** The name-mismatch errors no longer include
  the store's name, which could hold line breaks, and `ProtectedCache`'s duplicate-name error no
  longer includes the name. Vault's error strings are quoted at most 8 at a time, 512 characters
  each, with control characters replaced. An address containing `@` is never quoted.

- **The Linux loader refuses when it can't read the startup environment.** `/proc/self/environ` is
  read when the assembly loads and again at load time; if neither worked, the loader used to check
  the current environment instead.

- **The Secrets Manager / Key Vault other-case guard reads escaped names.** A property name written
  wholly in `\uXXXX` escapes was longer than the guard looked at, and passed.

- **Vault paths can't be empty or hold an empty segment.** `KvV2ReadAsync("")` read the mount
  itself; such a path or name now throws `ArgumentException` before anything is sent.
- **A followed Vault redirect goes only where you said Vault is.** It must lead to the address's
  own server or one in the new `VaultClientOptions.RedirectHosts`; anywhere else throws
  `VaultRedirectException`, and the token isn't sent. List a cluster's other nodes there if you set
  `FollowRedirects`.
- **A PKCS#12 file its password doesn't protect is refused.** .NET opens a file with no MAC, or
  with its key in a plain keyBag, whatever password it is given. Such a file now needs
  `AllowUnprotectedPrivateKey` (Options.Certificate) and is always refused as a Vault key store.
- **Windows: an explicitly distrusted signer refuses the native library**, as a revoked one does.
- **Windows: more is guarded on a trusted file's path.** Write-attributes rights, and four more
  broad groups (Terminal Server Users, NTLM Authentication, asserted identities, All Services), now
  refuse it; so does a UNC path, before the server it names is contacted.
- **Linux: the executable's `DT_RPATH` is checked** before the native library loads, as
  `LD_LIBRARY_PATH` is.
- **macOS: the dyld fallback paths are refused,** and after loading, each of the library's
  dependencies must have been mapped from its own path.
- **Another reader's lock can't stop a trusted file, or the native library, being read** on Linux
  and macOS.
- **The pipeline writer refuses an output folder that is a link,** or on Unix one others can write.
- **`NativeLockedMemory.Reserve`** sizes a Windows process's working set for the sessions it holds.
- **The Vault client generator refuses a spec version that isn't a plain version.**
- **TLS options for a handler that has already sent a request are refused.** The runtime copies a
  `SocketsHttpHandler`'s TLS settings at its first request, so a CA set on a used handler was
  silently ignored, and the operating system's trust decided instead. `VaultClient` and
  `VaultHttp.CreateHttpClient` now refuse such a handler with an `ArgumentException`.

- **Vault errors keep secrets out of logs.** An unreadable environment variable (`VAULT_ADDR`,
  say, which can hold credentials) is named but not quoted. A response body that isn't Vault's
  error list is no longer quoted in `VaultResponseException.Message`; it's in `RawResponseBytes`.
  `RequestUri` and `RedirectLocation` on Vault's exceptions hold no query or fragment.

- **Plain http to `localhost` requires it to resolve to loopback.** An `http` Vault address, or
  redirect, was allowed by the name `localhost` alone. It's now allowed for a loopback IP address,
  or for `localhost` only when every address it resolves to is loopback.

- **Remote secret caches no longer fail after key retirement.** A secret cached by
  `RemoteSecretCache` (the Azure Key Vault, AWS Secrets Manager, Google Secret Manager and
  HashiCorp Vault caches), or a value cached by `ResolvingProtectedCacheCollection`, was
  encrypted under the ring's current ephemeral key and kept forever. Once the ring retired that
  key (after about two days with the default rotation and retention), every lookup of it threw
  `KeyNotFoundException` until the process restarted. In a `ProtectedCacheCollection`, that also
  blocked every source after it. Now the remote caches fetch the secret again, and the resolving
  collection resolves the template again.
- **`ProtectedCache` values no longer expire with their key.** A value the application added
  was encrypted under the current ephemeral key and failed the same way once that key retired.
  Now the cache re-encrypts every value under the new key each time the ring rotates, while the
  old key still decrypts. The ring tells it through a new `IKeyRing.AddRotationCallback`. It is a
  default interface member that does nothing, so another `IKeyRing` implementation still
  compiles, but gets no re-encryption until it implements it. The re-encryption is recorded as
  the `hkdfguard.cache.re_encrypt` activity and operation.

- **Pipeline secret names can no longer make the same file name.** A pipeline file name is the
  secret name with each `/` and `#` replaced by `__`, so `a/b`, `a#b` and `a__b` all wrote
  `a__b`, and runs sharing a folder could replace each other's values. `SecretPipelineWriter` now
  refuses a name that holds `__`, has `_` beside `/` or `#`, has an empty part (a leading or
  trailing `/`, or `//`), or has `/` or `#` in its key. File names are unchanged for every other
  name. The one pair left, `a/b` and `a#b`, is refused within one writer, and the new
  `WriteProtectedSecretFiles(folder, replaceExisting: false)` writes nothing if any of its files is
  already in the folder, so runs sharing it can't replace each other's. `ISecretPipelineWriter`
  gains the parameter, defaulting to `true`, as before. See
  [Name the secrets](how-to/deliver-a-dek.md#name-the-secrets).

- **An escaped item in a template now always reads as literal text.** In a template source,
  `$${name}` reads as `${name}`. A value whose only items were escaped was returned with the `$$`
  still in it, because it wasn't run through the resolver; now it is.

### Telemetry and logging

- The managed provider's activity source is `HkdfGuard.CryptoProvider.Managed`
  (`HkdfGuardTelemetry.CryptoProviderManaged`), with activities
  `hkdfguard.crypto_provider_managed.encrypt` and `.decrypt`.
- Each key's encrypt and decrypt carry an `hkdfguard.algorithm` attribute. Ephemeral rotation
  carries `hkdfguard.trigger` (`schedule` or `limit`).
- Log event 14 is `EphemeralKeyRotationStarted`. `NativeCryptoProvider` logs events 15-19: key
  access suspended, key access resumed, encryption limit reached, DEK past
  `encrypt_max_age_seconds`, and DEK past `max_age_seconds`. Give `NativeCryptoProviderFactory` a
  logger to receive them.
- The native library writes session refreshes, suspensions and budget warnings to its own audit
  log.
