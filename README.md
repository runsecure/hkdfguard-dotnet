# HkdfGuard

A set of .NET libraries for encrypting data at rest, and secrets held in memory, under keys a
native, platform-backed library protects: TPM2 on Linux, Secure Enclave on macOS, the Platform
Crypto Provider (TPM) on Windows - see `HkdfGuard.Native`. Application code works against a
`KeyRing` to encrypt and decrypt strings and binary data, with versioned keys, AES-256-GCM or
ChaCha20-Poly1305, and purpose-scoped Additional Authenticated Data (AAD).

## Key concepts

- **On a host, the DEK never enters this process.** A data encryption key (DEK) lives in a key
  file, wrapped under a key encryption key (KEK) that the native HkdfGuard library holds for a
  service. The library opens the key file, reveals the DEK into its own protected memory, and does
  every encrypt and decrypt there (`NativeCryptoProvider`). .NET hands it the key file's path, the
  plaintext and the value, never sees the DEK, and never opens a key file itself. A DEK is in
  managed memory in only two places: a deployment pipeline, which generates it
  (`PipelineDataProtector`), and a managed ephemeral key (below).
- **Identified by service name, not a shared master key.** A KEK is identified to the native
  library by a service name - not by any secret this library holds itself. `KeyRingBuilder`
  carries it (`WithServiceName`), and it is required whenever the ring has a key file or a native
  ephemeral key.
- **The native library runs each key's session, under the machine's policy.** A key file's DEK
  stays in a native session between calls. A background thread re-reads the key file and reveals
  the DEK again every `refresh_seconds` (60 by default), so a revoked KEK, a removed key file or a
  tightened policy stops a running process within a few intervals: after `max_refresh_failures`
  (3) failed refreshes in a row the library wipes the key, and every `Encrypt` and `Decrypt` throws
  `CryptographicException` ("Key access is suspended") until a refresh succeeds, with no restart.
  An idle session is wiped after `idle_seconds` (900) and reopened by the next call. These
  settings, and fail-open, are in the native policy's `[session]` table, owned by an administrator;
  application code can't change or weaken them. The library writes an audit event for each
  suspension, resumption and failed refresh.
  `BuildAsync` opens every key file's session with a throwaway encrypt, so a missing, untrusted or
  unusable key file fails at startup, not at the first `Encrypt`.
- **One DEK, one algorithm.** Each key is AES-256-GCM (the default) or ChaCha20-Poly1305, fixed
  when the ring is built: `WithAlgorithm` sets the ring's default, and `WithKeyFile` and
  `WithEphemeralKey` can override it per key. Values are `enc::v{version}::{base64}` either way,
  and nothing in a value says which algorithm made it: the key version decides. A key file records
  no algorithm either, so **every consumer of a key file configures the algorithm that came with
  it** (the pipeline delivers the two together - see
  [Deliver a DEK](docs/how-to/deliver-a-dek.md)). A key configured with the wrong algorithm never
  yields wrong plaintext: every value fails with an `AuthenticationTagMismatchException` that names
  the key version and the algorithm configured. ChaCha20-Poly1305 is keyed by a key derived from
  the DEK exactly as the native library derives it, so a value the pipeline writes decrypts on the
  host, and in every port.
- **Versioned, rotatable keys via `KeyRing`.** A `KeyRing` tracks any number of keys by an integer
  version. The highest version added automatically becomes the ring's `CurrentVersion` - no
  separate "mark as current" step, so it can never drift out of sync with what's actually
  registered.
- **Three kinds of key, two lifetimes.** The intended operating model:
  - *Key files* exist so the application can **decrypt** what its pipeline wrote. Each deployment
    gets a fresh random DEK: the pipeline generates it (`PipelineDataProtector`), protects that
    deployment's configuration with it, and delivers it to the host, where `hkdfguard wrap` turns
    it into a key file. Nothing is carried forward from a previous deployment, so keys are never
    rotated in place and old versions never need to stay registered. How often keys rotate is
    therefore set by how often you deploy. The library has no rotation setting for key files; how
    old a DEK may get is the native policy's `[payloads]` limits (see [Key rotation](#key-rotation)).
  - *Ephemeral keys* (`WithEphemeralKey`, registered at a higher version so they become
    `CurrentVersion`) are what the running process **encrypts** with - caches and other in-process
    protected values. One is generated at startup and is gone at the next restart, deliberately,
    and so is everything encrypted under it. **Never persist runtime ciphertext** - in a database, a
    file, a distributed cache, or anywhere else that outlives the process: after a restart nothing
    can decrypt it. An ephemeral key is one of two kinds, chosen for the whole ring with
    `WithEphemeralKeyStorage`:
    - *Managed* (`EphemeralKeyStorage.Managed`, the default): a random DEK in pinned managed memory,
      with no KEK. It works where no native library is installed (`ManagedCryptoProviderFactory`).
      Unlike a key file's DEK, it is protected only by the process's memory.
    - *Native* (`EphemeralKeyStorage.Native`): the native library generates the DEK, wraps it under
      the service's KEK, and runs a session for it exactly as for a key file. The ring holds only
      the wrapped payload, in memory, and the DEK never reaches managed memory. Disposing the key
      (when retention retires it, or the ring is disposed) wipes its native session at once. A copy
      of the payload, from a memory dump say, still opens for as long as the KEK exists; a service
      whose keys must not outlive the process at all should use a KEK from the native library's
      ephemeral provider.

  What bounds any key's life is the cipher itself: with random 96-bit nonces, NIST SP 800-38D caps
  one AES-GCM key at 2^32 encryptions, past which a repeated nonce - which breaks both
  confidentiality and integrity for everything under that key - is no longer negligible, and the
  same nonce rule applies to ChaCha20-Poly1305. Decryption never consumes any of this, and a
  pipeline's few hundred writes are nothing against it. What consumes it is runtime encryption,
  and the budget belongs to the key, not the application: with an ephemeral key as
  `CurrentVersion`, every process has its own key, so the budget is per process per lifetime.
  (Only if many instances shared one key file as their current version would their encryption
  rates add up against a single budget.) Per key:

  | Key lifetime (e.g. one process's uptime) | Sustained encrypt rate under that key that reaches 2^32 |
  |---|---|
  | 30 days | ~1,650 / s |
  | 90 days | ~550 / s |
  | 1 year | ~135 / s |

  Every key counts its own encryptions and refuses to encrypt - decryption keeps working - past
  2^31 (half the NIST limit, because a per-process counter cannot see the other instances sharing
  a key), with `EncryptionLimitReachedException`. A managed key counts in `EncryptionBudget`, and
  raises an `hkdfguard.encryption_budget_warning` event on the encrypt span that crosses 2^28. A
  native key is counted by the library, which writes audit event 1011 at 2^28.

  **The count is kept per process, by design.** It is exact for an ephemeral key, which only one
  process ever holds, and when the current ephemeral key reaches its limit the ring rotates early
  (see [Key rotation](#key-rotation)). Key files carry what the deployment pipeline encrypted and
  are meant to be decrypted at runtime; every process that loads one starts a fresh count for it.
  **For encrypt operations, add an ephemeral key** (`WithEphemeralKey(2)` beside
  `WithKeyFile(1, ...)`) so new values are encrypted under it. If an application does encrypt
  values that must outlive the process under a key file, bound that key's use by deploying a new
  key file at a higher version regularly, and set the native policy's `encrypt_max_age_seconds` to
  enforce it.
- **Purpose-scoped protectors.** `IDataProtector` binds a `name` (purpose) to every operation as
  AAD, so a value protected for one purpose can never be decrypted under another - even using the
  same underlying key.
- **Span-based, allocation-conscious API.** Byte and char spans are used throughout; secrets are
  zeroed immediately after use (via `CryptographicOperations.ZeroMemory`, which the runtime never
  optimizes away) and never returned as strings except for the final, already-encrypted,
  Base64-formatted output. Every buffer the library itself fills with a secret is one the GC
  never moves, so zeroing it erases the only managed copy:
  - Key material that outlives a call (a managed ephemeral key's DEK, the pipeline's DEK and its
    base64 form, a native ephemeral key's payload) is allocated on the Pinned Object Heap
    (`ArrayUtility.AllocatePinned`).
  - Plaintext scratch buffers go on the stack up to `ArrayUtility.MaxStackBytes` (4 KiB, enough
    for any value `DefaultFormatProvider` accepts by default), and on the pinned heap beyond that.

  This is still a reduction of exposure, not a guarantee. Pinned memory can be paged to disk or
  captured in a crash dump. A managed cipher keeps its own copy of the key in native crypto state,
  released when the key is disposed. Anything that reaches the library as a `string` (a
  configuration value, a `string` passed to `IDataProtector.Encrypt`) can never be zeroed at all.
  Hand secrets in as spans over buffers you own wherever you can, ideally ones on the stack or
  pinned heap too.
- **The value form, end to end.** A ciphertext is held everywhere as its value: the base64 of
  `nonce ‖ ciphertext ‖ tag`, exactly the text after `enc::v{version}::`. The native library reads
  and writes that form, so on a host .NET does no base64 work on an encrypt or decrypt; formatting
  and parsing a value only copy it.
- **Safe under concurrency, without a lock on the hot path.** A `NativeCryptoProvider` keeps no
  state of its own, and the library serializes what it must. A managed key never shares a cipher
  instance between concurrent operations: .NET's `AesGcm` and `ChaCha20Poly1305` are not
  thread-safe (on the OpenSSL backend one instance owns a single cipher context that every call
  mutates, so two threads sharing it can encrypt one plaintext under the other's nonce), so each
  Encrypt/Decrypt takes one for its exclusive use from a small per-key pool and returns it after.
  The pool grows to the peak number of concurrent operations and no further; every pooled instance
  holds its own native copy of the key, all released when the key is disposed.
- **Built-in telemetry.** The key ring, data protectors, managed crypto provider, protected cache
  and encrypted configuration emit `System.Diagnostics.ActivitySource` activities
  (OpenTelemetry-compatible) with exceptions recorded on failure, and an opt-in sensitive-logging
  mode that emits operation metadata (never raw key/plaintext/ciphertext bytes). See
  [Diagnostics](#diagnostics).

## Key rotation

The library has no rotation schedule for key files, by design. Each kind of key is rotated by an
event outside the running process, or by the ring itself:

| Key | Rotated when | How |
|---|---|---|
| Data encryption keys in key files | Every release | The release pipeline generates a fresh DEK, re-encrypts that release's configuration under it, delivers it to the host, which wraps it into a new key file, and deploys the file at a new version. Nothing is carried over from the previous release. |
| Ephemeral keys (`WithEphemeralKey`) | Every 24 hours by default, on every application restart, and early when the current one can no longer encrypt | Generated fresh, never written anywhere. On a schedule the ring generates a new one and adds it as the next version, so every later `Encrypt` uses it. A restart discards them all and builds a new ring. |

A rotation adds the new key and keeps the one it replaced for a **retention** period (24 hours
by default), so values encrypted just before the rotation still decrypt. Once a superseded key
has been out of use for that long, the next rotation retires it: it is removed from the ring and
disposed - zeroing a managed key's DEK, or releasing a native key's session - and anything still
encrypted under it fails with `KeyNotFoundException`. A ring therefore holds at most about
`retention / interval` superseded ephemeral keys, however long the process runs. Keys from key
files are never retired. Configure both on the builder, or in configuration through
`HkdfGuardOptions`:

```csharp
builder.WithEphemeralKeyRotation(TimeSpan.FromHours(6));  // 1 hour to ~49 days; default 24 hours
builder.WithEphemeralKeyRetention(TimeSpan.FromHours(12)); // at least 1 minute; default 24 hours
builder.WithoutEphemeralKeyRotation();                    // keep the startup key until restart (early rotation still happens)
builder.WithLogger(logger);                               // ILogger<KeyRing>: logs each rotation, retirement and failure
```

```jsonc
{ "EphemeralKeyRotationHours": 6 }          // 1-1193
{ "EphemeralKeyRetentionHours": 12 }        // 1-87600; default 24
{ "DisableEphemeralKeyRotation": true }
```

Rotation can't be set below one hour. A native ephemeral key is generated through the KEK, which
on a TPM takes tens to hundreds of milliseconds, so rotating faster buys nothing.

**Early rotation.** When an `Encrypt` under the ring's current version fails with
`EncryptionLimitReachedException` and that version is an ephemeral key - its encryption budget is
spent, or a native key has reached the policy's `encrypt_max_age_seconds` - the ring starts a
rotation on the thread pool. The failing call still throws: it never waits for a new key, which for
a native key is a KEK operation. A caller that retries after a short delay finds the new key
current. Further failures while that rotation runs are merged into it, and early rotations start at
most once a minute. The scheduled rotations keep their cadence. A ring built with
`WithoutEphemeralKeyRotation` still rotates early, since the alternative is a ring that can't
encrypt until it restarts.

A ring built only from key files never rotates; its highest key-file version stays current. If
creating a new key fails, for example because the KEK is unreachable, the current key stays in
use, the failure is logged as an error, and the next interval (or the next early rotation) tries
again.

Rotation applies to everything that encrypts through the ring:

- **`IDataProtector`.** Each one from `KeyRing.CreateProtector` asks the ring for its current key
  on every `Encrypt`.
- **`ProtectedCache`.** It takes the ring (as `IKeyRing`) rather than a single key. Every
  `Add`/`AddOrUpdate` encrypts under the current key and records that key's version with the entry,
  and `Decrypt` uses the recorded version. When the ring rotates, the cache re-encrypts every value
  under the new key while the old one still decrypts, so values outlive the retirement of the key
  they were stored under; values cached after a rotation use the new key; `AddOrUpdate` of an
  existing name re-encrypts it under the new key. A value that can't be re-encrypted is logged and
  keeps its old key, and throws `KeyNotFoundException` once that key is retired. The ring
  notifies the cache through `IKeyRing.AddRotationCallback`, which `KeyRing` implements; a custom
  `IKeyRing` that doesn't gets no re-encryption. `AddKeyRingAsync` registers the ring as both
  `KeyRing` and `IKeyRing`, so a `ProtectedCache` registered in the same container picks it up.

```csharp
await using var ring = await new KeyRingBuilder() /* ... */ .WithEphemeralKey(100).BuildAsync();
var cache = new ProtectedCache(ring);
```

**How old a DEK may get is the native policy's.** Every wrapped DEK records, authenticated, when
it was created. The policy's `[payloads]` table limits its age, for key files and native ephemeral
keys alike:

```toml
[payloads]
encrypt_max_age_seconds = 7776000    # 90 days: past it, Encrypt throws EncryptionLimitReachedException; Decrypt still works
max_age_seconds = 63072000           # 2 years: past it, the key can't be used at all
```

Neither is set by default. .NET has no age setting of its own: a key file's write time stopped
meaning its DEK's age once `hkdfguard rewrap` could rewrite a file without changing its DEK. When
`encrypt_max_age_seconds` stops a key file, `NativeCryptoProvider` logs a critical message naming
the version, once per key; the remedy is a new key file at a higher version. The library writes
audit event 2014 whenever a limit is reached, and it is the only early warning: .NET can't read a
DEK's creation time. With native ephemeral keys, set the rotation interval below
`encrypt_max_age_seconds`, so early rotation stays the exception, and the retention below
`max_age_seconds`. Managed ephemeral keys have no age limit; rotation bounds them.

What this means in practice:

- **Release regularly.** A data encryption key lives exactly as long as its release, so release
  cadence is rotation cadence. If a release stays in production for a long time, schedule a
  redeployment, even one with no code changes, to rotate its key. Compliance rules about key age
  belong in the deployment process, and in the policy's `[payloads]` limits.
- **Rotate by adding a version.** A key file replaced in place takes effect at the library's next
  refresh, and values the old DEK wrote then fail to decrypt. Replace a version's key file only in
  the same deployment that replaces every value under that version.
- **Expect the cache to be empty after a restart.** Everything encrypted under an ephemeral key
  becomes unreadable once the process restarts, so treat cached values as rebuildable. Never
  persist them. Rotating the cache key on every restart is intended.
- **A background refresh is not a rotation.** The library's refresh re-reveals the same DEK, to
  confirm the KEK is still reachable. It never changes which key encrypts; only a release, a
  restart, or an ephemeral rotation does that.
- **Size the retention to the cache's life.** A cached value is readable only while the key that
  encrypted it is in the ring: the current key, or a superseded one still within retention. With
  the defaults (24-hour rotation, 24-hour retention) a value written just before a rotation stays
  readable for at least 24 hours and at most 48. If values must live longer, raise the retention;
  if a key's exposure window matters more, lower it and treat older cached values as rebuildable.
- **Keep native ephemeral keys within the session limit.** Each native ephemeral key the rings
  in a process hold is one wrapped-key session, about `retention / interval + 1` per ring, and the
  policy's `[session] max_wrapped_sessions` (16 by default) caps them. Past it, creating a key
  fails with a message naming `max_wrapped_sessions`. Key files have a limit of their own,
  `max_sessions` (8 by default), per process and caller identity.

## Architecture overview

```
                  +--------------------------------------------+
                  | Hardware-backed KEK (TPM2 / Secure Enclave) |
                  +--------------------------------------------+
                                       |
                              (Wraps / unwraps)
                                       v
   +--------------------------------------------------------------+
   | Native HkdfGuard library                                      |
   |  reads key files, holds each DEK in protected memory,         |
   |  refreshes it under the machine policy, does the AEAD         |
   +--------------------------------------------------------------+
                                       ^
                  (HkdfGuard.Native.Interop: verified load, P/Invoke)
                                       |
          +-------------------------------------------------------+
          |                    ICryptoProvider                     |
          |  NativeCryptoProvider (key files, native ephemeral)     |
          |  InMemoryCryptoProvider (managed ephemeral)             |
          +-------------------------------------------------------+
                                       |
                               (AEAD in the value form)
                                       v
                          +---------------------------+
                          |     IDataEncryptionKey     |
                          |    (DataEncryptionKey)     |
                          +---------------------------+
                                       |
                           (Version management / AAD)
                                       v
           +-------------------------------------------------------+
           |                       KeyRing                         |
           +-------------------------------------------------------+
                /                      |                       \
               v                       v                        v
 +------------------------+  +--------------------------+  +------------------------------+
 |     IDataProtector      |  |  IProtectedCache /        |  | IProtectedConfigurationRoot   |
 | (strings / char spans)  |  |  IProtectedReadOnlyCache  |  | (IConfigurationRoot wrapper)  |
 +------------------------+  +--------------------------+  +------------------------------+
```

Same shape as every other port in this workspace (the .NET repo drives the design, so Java/Go/
Node/Python mirror this layering, adding their own consumer branches as they catch up):

1. **KEK (Key Encryption Key)** - a hardware-backed key managed by the OS/TPM/Enclave, referenced
   only by a service name. The plaintext KEK never enters this process's memory.
2. **DEK (Data Encryption Key)** - a 256-bit symmetric key. On a host it is wrapped by the KEK, in
   a key file or a native ephemeral key's payload, and revealed only inside the native library; a
   managed ephemeral key's DEK is generated in pinned memory and never wrapped. Each is a
   `DataEncryptionKey` around an `ICryptoProvider` minted by an `ICryptoProviderFactory`
   (`OpenKeyFileAsync`, `CreateNativeEphemeralAsync` or `CreateEphemeral`).
3. **`ICryptoProvider`** - encrypts and decrypts under one key, with one algorithm, in the value
   form.
4. **`KeyRing`** - manages multiple versioned keys. Adding a new key version doesn't break
   decryption of data already protected under older versions.
5. **Formatted encrypted value** - the standardized `enc::v{version}::{base64}` string, handled by
   `IEncryptedFormatProvider`/`DefaultFormatProvider`. Values are capped at 4096 characters by
   default (about 3 KB of UTF-8 plaintext; configurable via the `DefaultFormatProvider` constructor):
   `Parse` rejects longer input before decoding it, and `Format` refuses to produce a value `Parse`
   would then reject, so an oversized secret fails when it's encrypted, not when it's read. `Parse`
   also refuses base64 that isn't canonical (missing padding, non-zero trailing bits), as the
   native library does.

Three kinds of file sit on a host, and only one is read by .NET:

| File | Holds | Read by |
|---|---|---|
| Key file | A wrapped DEK, from `hkdfguard wrap` | The native library only |
| Protected-secret file | A wrapped password, from `hkdfguard protect` | The native library, for `NativeSecretSource` |
| Secrets file | `enc::v{n}::` values, one per file (`FilePerSecretCache`) or a JSON document (`JsonSecretsFileReadOnlyCache`) | .NET, through `TrustedFile` and `KeyFileTrust`; each value is decrypted through the ring |

On Linux the native library opens a key file or protected-secret file only beneath a folder the
policy's `[key_files] roots` allows - by default `/etc/hkdfguard/keys` and
`/var/lib/hkdfguard/keys` - and refuses any other with `FileOutsideRoots` (-40). Give each service
a folder of its own in one of them, such as `/etc/hkdfguard/keys/com.company.orders/`; to keep key
files elsewhere, list that folder in the policy.

## Solution layout

| Project | Purpose |
|---|---|
| `HkdfGuard.Diagnostics` | Every library's telemetry, centralized: `HkdfGuardTelemetry` (one `ComponentTelemetry` per component - `ActivitySource`, `Meter`, `EnableSensitiveLogging`, `RecordException`, `RecordFailure`, `LoggedException`, `LogSensitiveOperation`), `ActivityNames`/`AttributeNames`/`EventNames`/`MetricNames` (OpenTelemetry semantic-convention-style names, e.g. `hkdfguard.cache.add`), `CacheMetrics`, and `HkdfGuardLoggerExtensions` (`[LoggerMessage]`-generated `ILogger` extensions). No dependency on any other project in this solution - the lowest layer, designed so its naming/shape can be ported identically into a Java/Node/Python/Go implementation. |
| `HkdfGuard.Abstractions` | Interfaces and pure data types only (`IKeyRing`, `ICryptoProvider`, `ICryptoProviderFactory`, `AeadAlgorithm`, `EphemeralKeyStorage`, `IDataEncryptionKey`, `IDataProtector`, `IProtectedCache`/`IProtectedReadOnlyCache` - the latter with `DecryptAsync`/`GetMaxDecryptedLengthAsync` defaulting to its synchronous members, `IEncryptedFormatProvider`, `IPipelineValueEncryptor`, `IPipelineDataProtector`, `ISecretPipelineWriter`, `KeyTrackingValue`, `ServiceNames`, `ArrayUtility`, `ProtectedCacheBase`, `EncryptionLimitReachedException`). Depends only on `HkdfGuard.Diagnostics`. |
| `HkdfGuard.Native.Interop` | Every call into the native HkdfGuard library, and every protection around loading it: the per-platform loaders and resolver (see [Where each platform's library comes from](#1-install-the-native-library-and-provision-a-service)), `HkdfGuardNative` (span-in, status-out methods for the library's AEAD, wrapped-key and protected-secret functions, and `Capabilities`), `NativeStatus` and its descriptions, and `NativeProcessHardening`. Depends on `HkdfGuard.Abstractions`. |
| `HkdfGuard.Native` | The native library's keys. `NativeCryptoProviderFactory` (an `ICryptoProviderFactory`) opens key files and native ephemeral keys in the library, which alone reads key files, and refuses to open one key file under two algorithms in a process; `NativeCryptoProvider` encrypts and decrypts through it in the value form, mapping every native status to the exception .NET code expects. `NativeSecretSource` is an `IProtectedReadOnlyCache` over passwords written by `hkdfguard protect` - for `CertificateOptionsLoader`'s password, say. `NativeLockedMemory.Reserve` raises a Windows process's working set for the memory the library locks (4 KiB plus 28 KiB a session). Depends on `HkdfGuard.Native.Interop`, `HkdfGuard.CryptoProvider.Managed` and `HkdfGuard.Diagnostics`. |
| `HkdfGuard.CryptoProvider.Managed` | Everything that encrypts in managed code, with no native library: the AES-256-GCM and ChaCha20-Poly1305 sessions (internal; ChaCha20-Poly1305 keyed by the same derived key as the native library's), `InMemoryCryptoProvider` (a managed ephemeral key), `ManagedCryptoProviderFactory` (an `ICryptoProviderFactory` for rings of managed ephemeral keys alone), `EncryptionBudget`, and `PipelineDataProtector` (an `IPipelineDataProtector` over one in-memory DEK, for protecting values in a pipeline - see below). Its `HkdfGuardTelemetry.CryptoProviderManaged` component keeps its own independent `EnableSensitiveLogging` flag rather than sharing `Root`'s. Depends on `HkdfGuard.Abstractions`/`HkdfGuard.Diagnostics`. |
| `HkdfGuard.CryptoProvider.PipelineAgent` | `PipelineAgent`, for a pipeline on Linux whose DEK never enters .NET: it drives the native library's `hkdfguard-pipeline` (0.9.5 or later), whose agent process generates the DEK in locked memory, encrypts each value (`Encrypt`, as an `IPipelineValueEncryptor`) and seals the DEK to each host pinned in `hosts.toml` (`ExportSealedAsync`). Loads no native library. Depends on `HkdfGuard.Abstractions`, `HkdfGuard.DataEncryptionKey` (for `DefaultFormatProvider`) and `HkdfGuard.Diagnostics`. |
| `HkdfGuard.SecureFile` | `TrustedFile.ReadAsync` (and `Read`, for a caller that can't await) and `KeyFileTrust`, for the files .NET does read - secrets files and certificates, never key files: it refuses a file unless it, and every folder above it, is owned and modifiable only by the operating system's administrators and the principals a `KeyFileTrust` adds (Windows ACLs and final-path check; Linux/macOS ownership and mode bits, following only trusted symbolic links), with a caller-chosen size limit, read at most one byte past whatever the file reports; its parser overload reads into pinned memory zeroed once the parser returns, for contents that are themselves secret. Depends on `HkdfGuard.Abstractions`. |
| `HkdfGuard.DataEncryptionKey` | The application-facing API: `KeyRing`/`KeyRingBuilder`, `IDataProtector`/`DataProtector`, `DataEncryptionKey` (the `IDataEncryptionKey` over an `ICryptoProvider` - output sizing and telemetry; disposing it disposes its provider), and the default `enc::v{version}::{base64}` wire format. Never references native code. Depends on `HkdfGuard.Abstractions`/`HkdfGuard.Diagnostics`. |
| `HkdfGuard.Cache` | `ProtectedCache` (an `IProtectedCache` backed by an `IKeyRing` - encrypts under the ring's current key on Add/AddOrUpdate and records its version, reveals under that version on Decrypt, so it follows key rotation; nothing held as plaintext beyond a single call; each value is bound to its name as AAD, so a ciphertext under any other name fails authentication, and names match ignoring ASCII case only) `ProtectedCacheCollection` (aggregates multiple `IProtectedReadOnlyCache` sources behind one read-only surface, checked in registration order), `FilePerSecretCache` (an `IProtectedReadOnlyCache` over a local folder of one already-encrypted file per secret, each read through `TrustedFile` on its first lookup and cached still encrypted, as the file holds it; each value bound to its file name through `ProtectedConfigurationPurpose`, and names that can't be a file name inside the folder reported missing), and `RemoteSecretCache` (the shared base of the secret-store caches below: fetch-on-miss of one named secret through a `SecretValueSink` bound to that name - its whole value and, by `secret#key`, the keys it holds, all from one fetch - one fetch per secret at a time, missing values not remembered, exact or ASCII-case-insensitive name matching, and telemetry - a subclass supplies only `IsValidName` and `Fetch`) with `SecretJsonBody` (takes a secret out of a JSON response body into pinned memory and returns the body with it blanked, for an SDK to parse). Depends on `HkdfGuard.Abstractions`, `HkdfGuard.Diagnostics` and `HkdfGuard.SecureFile`. |
| `HkdfGuard.Cache.JsonSecretsFile` | `JsonSecretsFileReadOnlyCache` - an `IProtectedReadOnlyCache` over one JSON file holding every secret, as `ISecretPipelineWriter.WriteJsonSecrets` writes it: a single object mapping each secret's name to its already-encrypted value. The whole file is read through `TrustedFile` on the first lookup, every value authenticated under its name (any failure refuses the whole file, which is read again next time), and the values kept still encrypted; names match ignoring ASCII case, and follow `FilePerSecretCache`'s name rule. Depends on `HkdfGuard.Cache`, `HkdfGuard.Diagnostics` and `HkdfGuard.SecureFile`. |
| `HkdfGuard.Pipeline` | `SecretPipelineWriter` (the shared base of the secret stores' `ISecretPipelineWriter`s: takes a fixed list of secret names - `name` or `name#key` - and an `IPipelineValueEncryptor`, reads each secret once however many of its keys are listed, encrypts every value at once bound to its file name (`/` and `#` become `__`; a name is refused if it holds `__`, has `_` beside `/` or `#`, has an empty part, or has `/` or `#` in its key, so a file name comes from only one secret name - see [Name the secrets](docs/how-to/deliver-a-dek.md#name-the-secrets)), keeps only the encrypted values, and writes them as one file per secret, the layout `FilePerSecretCache` reads (replacing a file already there, or with `replaceExisting: false` refusing to, for a folder runs share), or as one JSON file of them all (`WriteJsonSecrets`), the file `JsonSecretsFileReadOnlyCache` reads - each also to a stream, as a tar archive of the files or as the JSON, for a remote command's stdin such as `ssh -T host sudo -n tar -x …`; no key ring is involved - a store's writer supplies only `ReadSecretAsync`) and `PinnedBody` (reads a response body into pinned memory). Implemented in `HkdfGuard.Pipeline.HashiCorpVault`, `HkdfGuard.Pipeline.AwsSecretsManager`, `HkdfGuard.Pipeline.AzureKeyVault` and `HkdfGuard.Pipeline.GoogleSecretManager`, which never reference the runtime caches. A value that isn't UTF-8 text is refused, since the protector encrypts text. Depends on `HkdfGuard.Abstractions` and `HkdfGuard.Cache` (for `FilePerSecretCache`'s file-name rule). |
| `HkdfGuard.Pipeline.HashiCorpVault` | `HashiCorpVaultSecretPipelineWriter` (a `SecretPipelineWriter` over one HashiCorp Vault KV engine, version 1 or 2: `path` or `path#key`, a name without a key reading `HashiCorpVaultPipelineOptions.DefaultKey`; the token comes from an `IVaultTokenSource`, in pinned memory zeroed once sent, so no key ring is needed) and `HashiCorpVaultPipelineOptions`. Depends on `HkdfGuard.Pipeline` and `HkdfGuard.Integration.HashiCorpVault`. |
| `HkdfGuard.Pipeline.AwsSecretsManager` | `AwsSecretsManagerSecretPipelineWriter` (a `SecretPipelineWriter` over AWS Secrets Manager: `name` for the whole SecretString or `name#key` for a member of a key/value secret, read with `GetSecretValue` through the writer's own client, whose pipeline hands the response body to the writer from pinned memory and the SDK an empty object; credentials from the SDK's default chain - IRSA or EKS Pod Identity on EKS - or given; a SecretBinary is refused). Depends on `HkdfGuard.Pipeline` and `AWSSDK.SecretsManager`. |
| `HkdfGuard.Pipeline.AzureKeyVault` | `AzureKeyVaultSecretPipelineWriter` (a `SecretPipelineWriter` over one Azure Key Vault: `name` for a secret's whole value or `name#key` for a member of a JSON object value, read with Get Secret through the writer's own `SecretClient`, whose pipeline policy hands the response body to the writer from pinned memory and `SecretClient` an empty object; any `TokenCredential` - Workload Identity on AKS; several writers may share one `SecretClientOptions`, though a fresh one each is tidier). Depends on `HkdfGuard.Pipeline` and `Azure.Security.KeyVault.Secrets`. |
| `HkdfGuard.Pipeline.GoogleSecretManager` | `GoogleSecretManagerSecretPipelineWriter` (a `SecretPipelineWriter` over one Google Cloud project's Secret Manager: `id` for the latest version's whole payload or `id#key` for a member of a JSON object payload, read with AccessSecretVersion; each payload checked against its CRC32C and the secret it names, encrypted straight from the deserialized bytes and zeroed, as is gRPC's receive buffer; `Create` for a channel authorized by a `GoogleCredential` - Workload Identity on GKE - or the constructor for a caller's `CallInvoker`). Depends on `HkdfGuard.Pipeline` and `Google.Cloud.SecretManager.V1`. |
| `HkdfGuard.Cache.AzureKeyVault` | `AzureKeyVaultSecretCache` - a `RemoteSecretCache` over one Azure Key Vault's secrets: on a miss it reads just the requested secret with `GetSecret`, taking the value out of the response body in pinned memory (a pipeline policy) so `SecretClient` never holds it as a string, encrypts it under the ring's current key bound to its name, and caches the ciphertext. Never lists the vault (needs only `get` on secrets); names Key Vault can't hold are reported missing without a call. Depends on `HkdfGuard.Cache` and `Azure.Security.KeyVault.Secrets`. |
| `HkdfGuard.Cache.AwsSecretsManager` | `AwsSecretsManagerSecretCache` - a `RemoteSecretCache` over AWS Secrets Manager: on a miss it reads just the requested secret with `GetSecretValue`, taking the value out of the response body in pinned memory (a pipeline handler ahead of unmarshalling) so the SDK never holds it as a string, encrypts it under the ring's current key bound to its name, and caches the ciphertext. Never lists secrets (needs only `secretsmanager:GetSecretValue`); names match exactly, as Secrets Manager's do; names it can't hold are reported missing without a call. Depends on `HkdfGuard.Cache` and `AWSSDK.SecretsManager`. |
| `HkdfGuard.Cache.GoogleSecretManager` | `GoogleSecretManagerSecretCache` - a `RemoteSecretCache` over one Google Cloud project's Secret Manager: on a miss it reads just the requested secret's latest version with `AccessSecretVersion`, checks its CRC32C and that the response names that secret, encrypts it under the ring's current key bound to its name, zeroes the payload and gRPC's pooled receive buffer, and caches the ciphertext. Never lists secrets (needs only `secretmanager.versions.access`); IDs match exactly, as Secret Manager's do; names it can't hold are reported missing without a call. Depends on `HkdfGuard.Cache` and `Google.Cloud.SecretManager.V1`. |
| `HkdfGuard.Cache.HashiCorpVault` | `HashiCorpVaultSecretCache` - a `RemoteSecretCache` over one HashiCorp Vault KV secrets engine (version 2 or 1): on a miss it reads just the requested secret's path (`path#key` picks the key) over Vault's HTTP API, reading the unbuffered response body into pinned memory so the value is never a string, encrypts it under the ring's current key bound to its name, and caches the ciphertext. Never lists secrets (the token needs only `read`); paths match exactly, as Vault's do; names that aren't a path and key are reported missing without a call. Authentication is left to an `IVaultTokenProvider` (`StaticVaultToken` for a token you hold), both from `HkdfGuard.Integration.HashiCorpVault`, whose `VaultHttp` rules (address, retries, redirects, token handling) it follows. Depends on `HkdfGuard.Cache` and `HkdfGuard.Integration.HashiCorpVault`. |
| `HkdfGuard.Integration.HashiCorpVault` | `VaultClient` - a port of HashiCorp's vault-client-go: generic `Read`/`Write`/`List`/`Delete` on any path, plus 103 typed methods and 77 request/response models (`Schema`) generated from Vault's OpenAPI spec (`openapi.json`, Vault API 1.15.0) for the endpoints `generator.json` names: logins and tokens (`Auth`), the KV, cubbyhole and transit engines (`Secrets`), and health, seal status and wrapping (`System`). vault-client-go's retries, rate limiting, namespaces, MFA, response wrapping, read-your-writes replication, callbacks, TLS and unix sockets, with stricter defaults (https except loopback, redirects refused unless enabled). Tokens are held only protected by a key-ring `IDataProtector`, supplied by an `IVaultTokenProvider`, decrypted into the request header and zeroed once sent; login and wrapping tokens in responses are protected as they're read. Also home to what every HkdfGuard Vault package shares: the token types (`IVaultTokenProvider`/`StaticVaultToken`, protected by a key ring; `IVaultTokenSource`/`StaticVaultTokenSource`, plaintext in pinned memory, for code that runs before there is a key ring) and `VaultHttp` (address and path rules, the default handler, sending with a token and zeroing it, retry checks and backoff, Vault's error bodies). Depends on `HkdfGuard.Abstractions`, `HkdfGuard.SecureFile` (its TLS files are read through `TrustedFile`) and `Microsoft.Extensions.Logging.Abstractions`. See [Call Vault's API with the HashiCorp Vault client](docs/how-to/use-hashicorp-vault-client.md). |
| `HkdfGuard.Integration.HashiCorpVault.Generator` (`tools/`) | Generates `HkdfGuard.Integration.HashiCorpVault`'s `Generated/` folder from its `openapi.json`, as vault-client-go's openapi-generator templates do, for the operations its `generator.json` includes: `dotnet run --project tools/HkdfGuard.Integration.HashiCorpVault.Generator`. Not shipped. |
| `HkdfGuard.EncryptedConfiguration` | `ProtectedConfigurationRoot` (an `IProtectedConfigurationRoot`) - wraps an `IConfigurationRoot`, revealing values formatted as protected secrets via a `KeyRing`; configuration itself only ever holds ciphertext, and `Decrypt` reads fresh from the underlying root every time so `Reload` takes effect immediately. Each value is bound to its own configuration key (`ProtectedConfigurationPurpose`), so a value copied to another key fails to decrypt. A key with no value, or a plain one, reads as missing; a value marked as protected (`enc::v...`) that doesn't parse - cut short, edited - throws `FormatException` rather than reading as missing, so a lookup can't fall through to another source past a damaged secret (a custom `IEncryptedFormatProvider` opts in by implementing `HasFormatMarker`). |
| `HkdfGuard.Integration.ConfigurationResolver` | `ProtectedCacheValueProvider` - a [ConfigurationResolver](https://github.com/runsecure/configurationresolver-dotnet) value provider over any `IProtectedReadOnlyCache`, so `${name}` items in a template (a connection string, a config file) resolve from the protected caches and `IProtectedConfigurationRoot`: each value decrypted straight into the resolver's destination, or through a stack or pinned buffer zeroed afterwards, never a string (`TryGetValue` throws unless `AllowStringValues` is set). `PrefetchAsync` fetches a template's keys from a remote cache without blocking, so `Resolve` then reads only from memory; `AddProtectedCache` adds one to a `ConfigurationResolverBuilder`. `ResolvingProtectedCacheCollection` is a `ProtectedCacheCollection` whose values may be templates: on the first lookup of a value from a source added with `AddTemplateSource` that holds items, it resolves them from every source (then any added value providers), encrypts the result under the ring's current key bound to its name, and caches it until `Invalidate(name)`, `Clear()`, or the ring retires the key it is encrypted under. Values from a source added with `Add` are never templates and are answered unchanged, `${...}` or not - so a shared store others can write to can't make the application pull its own secrets into a value; values without items are answered by their source unchanged, and names match exactly. Depends on `HkdfGuard.Abstractions` and `ConfigurationResolver`. |
| `HkdfGuard.DependencyInjection` | `AddKeyRingAsync` - builds a `KeyRing` asynchronously at registration and registers it as a singleton in an `IServiceCollection`. |
| `HkdfGuard.Options` | `HkdfGuardOptions`/`HkdfGuardOptionsValidator`/`HkdfGuardOptionsExtensions.ApplyTo` - a plain-data mirror of `KeyRingBuilder`'s configuration surface (`ServiceName`, `Algorithm`, `EphemeralKeyStorage`, the ephemeral rotation and retention, key files - each a `Version`, `Path` and optional `Algorithm` - and ephemeral keys), for binding a `KeyRing`'s identity, policy and key files from configuration. `ApplyTo` doesn't run the validator - partial options are fine - but it throws `ArgumentException` when `DisableEphemeralKeyRotation` and `EphemeralKeyRotationHours` are both set, rather than let the later one win. Depends on `HkdfGuard.DataEncryptionKey`. |
| `HkdfGuard.Options.Certificate` | `CertificateOptions`/`CertificateOptionsValidator`/`CertificateOptionsLoader` - a plain-data description of where one `X509Certificate2` and its private key are opened from: exactly one of a Windows certificate store or a macOS keychain (an X509 `StoreLocation` and `StoreName`, and the certificate's subject distinguished name - so a renewal under the same subject needs no configuration change, and the one opened is the one valid now that expires last), an OpenSSL 3 provider on Linux (`tpm2` or `pkcs11`, the key's URI, and the certificate as a PEM file - .NET's own `X509Store` on Linux is unprotected key files, so it isn't offered), or a PKCS#12 or PEM file. A file's key must be password-protected, and the password is never in the options: `PasswordSecretName` names the secret it is read from, unless `AllowUnprotectedPrivateKey` is set for development. The validator refuses a native source on another operating system, a subject that isn't a distinguished name, and a thumbprint that isn't 40 or 64 hex digits. `CertificateOptionsLoader` (`Load`/`LoadAsync`) validates the options and opens the `X509Certificate2`: from a store, the certificate with that subject that is valid now - with its private key, when required - and expires last; from Linux, the PEM certificate with the OpenSSL provider key attached; from a file, with its password decrypted from an `IProtectedReadOnlyCache` into pinned memory, zeroed once the key is read, and the key imported non-exportable and not into the user's key store (a PEM key on Windows is moved out of the ephemeral key .NET imports it as, so SChannel can present it). Dispose the certificate: on Windows and macOS its key is held in a temporary key container or keychain file that only disposing it deletes. A certificate that isn't valid now, or lacks a required private key, is refused. `Thumbprint` (SHA-1 or SHA-256 hex, however it was copied) pins the one certificate to open: from a store it chooses only the certificate with that hash, with `Subject` then optional, so another certificate added under the same subject by whoever can write to the store is never picked; from a file or Linux certificate file the certificate read must have it, so a replaced file is refused. Every certificate and private key file is read through `TrustedFile` with the loader's `KeyFileTrust` (administrators only by default): refused unless only those principals could have written or replaced it and the folders above it, and read into pinned memory zeroed once parsed; a certificate file that also holds a private key (any `PRIVATE KEY` PEM block) is refused, so the key goes in its own file. Opening the OpenSSL provider key and the operating system's own store is excluded from coverage, as the native bindings are. Depends on `HkdfGuard.Abstractions`, `HkdfGuard.SecureFile` and `Microsoft.Extensions.Options`. |
| `HkdfGuard.Diagnostics.Test`, `HkdfGuard.Abstractions.Test`, `HkdfGuard.Native.Interop.Test`, `HkdfGuard.Native.Test`, `HkdfGuard.CryptoProvider.Managed.Test`, `HkdfGuard.CryptoProvider.PipelineAgent.Test`, `HkdfGuard.SecureFile.Test`, `HkdfGuard.DataEncryptionKey.Test`, `HkdfGuard.Cache.Test`, `HkdfGuard.Cache.JsonSecretsFile.Test`, `HkdfGuard.Cache.AzureKeyVault.Test`, `HkdfGuard.Cache.AwsSecretsManager.Test`, `HkdfGuard.Cache.GoogleSecretManager.Test`, `HkdfGuard.Cache.HashiCorpVault.Test`, `HkdfGuard.Pipeline.Test`, `HkdfGuard.Pipeline.AwsSecretsManager.Test`, `HkdfGuard.Pipeline.AzureKeyVault.Test`, `HkdfGuard.Pipeline.GoogleSecretManager.Test`, `HkdfGuard.Pipeline.HashiCorpVault.Test`, `HkdfGuard.Integration.HashiCorpVault.Test`, `HkdfGuard.EncryptedConfiguration.Test`, `HkdfGuard.Integration.ConfigurationResolver.Test`, `HkdfGuard.DependencyInjection.Test`, `HkdfGuard.Options.Test`, `HkdfGuard.Options.Certificate.Test` | xUnit test suites, maintained at full line/branch coverage for their respective projects. |

Requires **.NET 10** (`net10.0`).

## Getting started

### 1. Install the native library and provision a service

Key files, native ephemeral keys and protected secrets all need the native HkdfGuard library,
0.9.4 or later, and its tool, `hkdfguard`, on the host. A ring of managed ephemeral keys alone
needs neither: build it with `ManagedCryptoProviderFactory` from `HkdfGuard.CryptoProvider.Managed`.

No native library creates a KEK when it encrypts, decrypts or wraps. Provision each service once
with `hkdfguard provision --service-name <name>` (as root, or elevated on Windows), or every call
fails. A service name is 1-128 ASCII letters, digits or dots, never starts with a dot and never
contains `..`, so `my.service` rather than `my-service`. `ServiceNames` holds the rule.
`KeyRingBuilder.WithServiceName`, `NativeSecretSource` and the options validator all enforce it,
so a bad name fails with a message saying which rule it broke, before any native call.

Then deliver each key file to the host, as [Deliver a DEK](docs/how-to/deliver-a-dek.md) shows,
and protect any certificate password with `hkdfguard protect`, as
[Protect a certificate's password](docs/how-to/protect-a-certificate-password.md) shows.

`HkdfGuardNative.Capabilities` says which of the library's function groups the installed library
exports. Every 0.9.4 library exports all of them; one that lacks a group is older or broken, and a
feature that needs it throws `PlatformNotSupportedException`, saying what is missing and to install
0.9.4 or later.

Where each platform's library comes from:

| Platform | Library | How it is found |
|---|---|---|
| Windows | `HkdfGuard.dll` | Installed to `%ProgramFiles%\HkdfGuard\v1` and loaded only from there. Not shipped in the package. |
| macOS | `libhkdfguard.dylib` | Installed system-wide to `/Library/Application Support/HkdfGuard/v1`, or per user to `~/.hkdfguard/v1` (used only after `HkdfGuardNative.AllowMacUserInstall()`), and loaded only from there. Not shipped in the package. Requires Apple silicon and macOS 13 or later, with an arm64 .NET runtime (not an x64 one under Rosetta). |
| Linux | `libhkdfguard.so.1` | Installed by the `libhkdfguard1` package (`hkdfguard-libs` on RPM distributions) to `/usr/lib/<multiarch>` or `/usr/lib64`, and loaded only from there. Not shipped in the package. x64 and arm64. |

The NuGet package contains no native library. Each one is distributed and installed separately,
together with its provisioning tool, `hkdfguard`.

The library sees every DEK, so it is never located by a search path.

On **Windows**, before mapping it, `WindowsNativeLibraryLoader` requires all of the following:
- No folder on its path is a symlink or junction.
- The file and every parent folder below the drive root are owned and writable only by SYSTEM,
  Administrators or TrustedInstaller.
- The drive root has a trusted owner and lets no one else rename or delete a folder directly
  beneath it (delete-child, or the right to change its ACL or owner). Creating new folders there,
  which a default `C:\` allows every user, is permitted.
- The file has a valid, trusted Authenticode signature from the expected publisher. The chain
  WinVerifyTrust validated must end at the pinned Azure Artifact Signing root (Microsoft Identity
  Verification Root Certificate Authority 2020, matched by SHA-256, not by name). The signing
  certificate must carry the Code Signing EKU and the EKU of HkdfGuard's own Artifact Signing
  certificate profile. A matching subject from any other trusted root is refused, including a root
  a user added to their own certificate store. The leaf and intermediate certificates are not
  pinned, because Artifact Signing reissues them often. This verification makes no network calls.
- No certificate in the signer's chain has been revoked. Checked once per process, after every
  other check has passed, by a second verification that may fetch revocation information over the
  network. Only a definite "revoked" (`CERT_E_REVOKED` or `CRYPT_E_REVOKED`) refuses the load; if
  revocation servers can't be reached, or
  give no answer, the library loads, so a host with no network still starts. On a host whose
  network silently drops traffic rather than refusing it, the first load can stall once until the
  revocation lookup times out.
- The signed PE header marks the file as a DLL for the process's architecture. The publisher's
  other signed binaries, such as `hkdfguard.exe`, pass the signature checks, so
  this check is what refuses one renamed into place.
- Its version resource - also covered by the signature - is at least `MinimumLibraryVersion`
  (0.9.4). An older release, or one with no version resource, is refused even though it is
  genuinely signed.

Its dependencies are then loaded from System32 only (`LoadLibraryEx` with
`LOAD_LIBRARY_SEARCH_SYSTEM32`, called directly: `NativeLibrary.Load` drops that flag for an
absolute path), and after loading, the module Windows mapped
must be the verified file (`GetModuleFileNameW`), so neither a same-named DLL already in the process
nor loader redirection can stand in for it. Any failed check throws, with no fallback, so a DLL
planted on `PATH` or beside the application is never loaded.

The system libraries these checks themselves call (`wintrust.dll`, `version.dll` and `kernel32.dll`
on Windows, `libc.so.6` on Linux, libSystem and the Security and CoreFoundation frameworks on macOS)
are loaded by the package's own resolver from where the system keeps them, with no search. Left to
the runtime, each would first be looked for in the host's native search directories - in a
self-contained or single-file deployment, the application folder.

On **macOS**, `MacOsNativeLibraryLoader` uses the system install whenever it exists, and the
per-user install only when there is no system install and the application has called
`HkdfGuardNative.AllowMacUserInstall()` before first using the library. Without that call a per-user
install is refused, with an error that says so. Anything running as the user can write to
the user's home, so a per-user file must never be able to override a root-owned system one. The
home is the effective user's entry in the account database (`getpwuid_r`), never the `HOME`
environment variable, which whoever starts the process could point anywhere; with no usable entry,
only the system install is considered. If the
system install exists but fails a check, loading fails instead of falling back - and so does a
system install that merely can't be examined (say, a directory this process may not read): only
"nothing is there" counts as "not installed". Before loading, it requires all of the following:
- No component of the path, up to `/`, is a symbolic link.
- Every component of a system install is owned by root; of a user install, by root or the current
  user.
- No component is writable by anyone but its owner. The one exception is the system directories
  above an install (`/`, `/Library`, `/Library/Application Support`, `/Users`), which may also be
  writable by the `wheel` or `admin` group when root owns them and they are sticky: otherwise an
  administrator's process could, with no password, swap the install's folder while it is being
  loaded. If one is refused, run `sudo chmod g-w` on it. The install's own directories and the
  library file never are.
- No component has an extended ACL entry letting anyone but its trusted owners change it. An entry
  for a group is always refused, `admin` included; remove it with `chmod -a`.
- The file's code signature is valid, carries the identifier `libhkdfguard`, and was made with
  a Developer ID Application certificate issued through Apple's CA to the HkdfGuard team
  (`MFW3T8R8J3`). A development-signed build, or any other binary the team signs, is refused.
- The library's own version - its `LC_ID_DYLIB` current version, in the Mach-O header the
  signature covers - is at least `MinimumLibraryVersion` (0.9.4). An older release is refused even
  though it is genuinely signed, so it can't be put in place of a current one. A universal (fat)
  file is refused outright: releases are a single arm64 image, and the header that decides which
  slice dyld maps is covered by no signature.
- Nothing changed while it was being checked. Each check, and `dlopen`, looks the path up afresh,
  so the file and its two install directories are recorded before the first check (device, inode,
  size, modification time and inode change time) and compared again just before `dlopen` and just
  after it, when the signature is also checked a second time. Any difference refuses the load.

That last check detects a replacement; it cannot prevent one. A system install can only be changed
by root. A per-user install can be changed by anything running as the user, which can swap an
impostor in for the instant of the load and the genuine file back: the swap is noticed, but if it
lands just before `dlopen` the impostor's initializers have already run. **A per-user install is
therefore no defence against other code running as the same user**, which is why it has to be
allowed in code. Use the system install wherever that matters.

Certificate revocation is not checked on macOS. Apple's code-signing check can be told to require
it, but then a host that can't reach Apple's servers couldn't load the library, turning a network
outage into a service outage. What stands in for it: the signature must come from HkdfGuard's
Developer ID and team, the system install can only be written by an administrator, and the minimum
version refuses older genuine releases. The accepted risk is a stolen HkdfGuard signing
certificate: whoever holds it, and can also write an install location (an administrator for the
system install, the same user for a per-user one), could sign and plant a library of their own,
whatever version it claims. The answer to such a compromise is Apple revoking the certificate and a
new release; until consumers update, the system install's admin-only location is the barrier, so
prefer it to a per-user install in production.

`dlopen` of an absolute path does not load exactly that path: dyld first looks for the file's
name in every `DYLD_LIBRARY_PATH` directory, and the `dotnet` host honours `DYLD_*` variables
despite its hardened runtime. So the loader refuses, before loading, if a `DYLD_LIBRARY_PATH`
directory contains a `libhkdfguard.dylib`; and after loading it asks dyld which file it really
mapped, unloading and refusing anything but the verified path. dyld does the same for the
libraries the native library itself loads, absolute install names or not, so the loader reads
those from the library's signed load commands and refuses if a `DYLD_LIBRARY_PATH` directory holds
a file with one of their names. Only its direct dependencies are looked for, not what those load
in turn.

The loader also refuses while `DYLD_INSERT_LIBRARIES`, `DYLD_FRAMEWORK_PATH`,
`DYLD_VERSIONED_LIBRARY_PATH`, `DYLD_VERSIONED_FRAMEWORK_PATH` or `DYLD_IMAGE_SUFFIX` is set: each
makes dyld inject code or substitute a library the native library calls with every DEK. These
checks catch a misconfigured environment, not someone who controls it: dyld acts on the variables
when the process starts, so injected code has already run, and can hide, by the time the loader
looks. The real protection is a host signed with the Hardened Runtime, which makes dyld ignore them.

On **Linux**, `LinuxNativeLibraryLoader` uses the package's file in the Debian multiarch directory
(`/usr/lib/x86_64-linux-gnu` or `/usr/lib/aarch64-linux-gnu`) if it is there, otherwise the one in
`/usr/lib64`. Only "nothing is there" moves on; a location that can't be examined is refused.
Before loading, it requires all of the following:
- Every directory on the path, every symbolic link followed, and the file itself are owned by root,
  and no directory or file is writable by its group or by others. Links are followed one component
  at a time and each target is checked where it lies, so `/lib -> usr/lib` passes and a link into a
  user's directory does not.
- The dynamic linker's environment is checked. `dlopen` of an absolute path is
  never searched for, but the library's dependencies are found by name - and `libtss2-esys`
  receives every ECDH shared secret. So every `LD_LIBRARY_PATH` directory, and every path-named
  `LD_PRELOAD` or `LD_AUDIT` object, must pass the same path checks, and none may be relative,
  empty (the working directory) or use `$ORIGIN`-style tokens. Both the environment the process
  started with (`/proc/self/environ`) and the current one are checked.
  This check catches a misconfigured environment. It can't stop someone who controls the
  service's environment: whatever `LD_PRELOAD` or `LD_AUDIT` loads runs when the process starts,
  before the check, and can hide from it. Protect the service's environment (its unit file,
  container spec or launch configuration) as carefully as its binaries.
- The process's own dynamic linker (its `PT_INTERP`, which must pass the same path checks) is
  asked in list mode (`ld.so --list`, what `ldd` uses), under the `LD_LIBRARY_PATH` and
  `LD_PRELOAD` the process started with and nothing else, where it would find every library
  `libhkdfguard.so.1` pulls in. Each must pass the same path checks, so a dependency found
  somewhere writable is refused before any of its code runs; a dependency it can't find, or output
  it can't parse, refuses the load too.

After loading, `dladdr` must place the library's export in the verified file, and every object in
its dependency closure, read from each file's `DT_NEEDED` entries, must be bound to a file that
passes the path checks. That catches what list mode can't see: a dependency name the process had
already bound to some other object before the load; the library is then unloaded and the load
refused. Two things are outside
the loader's reach: the TPM transport module tpm2-tss loads at the first TPM call, which only the
environment check covers, and the .NET runtime's own injection points (startup hooks, CLR
profilers), which need a protected service environment on every platform.

Before loading, the library must be version 0.9.4 or later, as on the other platforms. From 0.9.5 on
it states its version in an ELF note, which the loader reads from the file, however it was installed: by
a package, from the container overlay image or from the tarball. 0.9.4 has no note, so its installed
package's version is used: `libhkdfguard1` in dpkg's database, or else the package that owns the file,
as `rpm` reports it. A library with neither is refused, and so is one without a note whose package is
recorded as 0.9.5 or later, since it can't be that package's file.

Linux has no platform code signature, and the loader does not pin the file's content. Verify a
native Linux release's Sigstore build-provenance attestation before installing its package; the
loader then relies on path integrity:

```bash
gh attestation verify <package file> \
    --repo runsecure/hkdfguard-native-linux \
    --signer-workflow runsecure/hkdfguard-native-linux/.github/workflows/release.yml \
    --source-ref refs/heads/main
```

0.9.4 was released from its tag: use `--source-ref refs/tags/v0.9.4` for it.

### Process hardening

DEKs pass through your process's memory, so a crash dump, or another process of the same user
attaching a debugger or reading that memory, could recover them. `NativeProcessHardening.Apply()`
calls the native library's `hkdfguard_harden_process_with_flags` to close that off, on every
platform:

| Platform | What it does |
|---|---|
| Windows | Crash reports leave out the heap, and the process's and its threads' access lists are replaced so only SYSTEM can read or write its memory, inject threads or duplicate its handles. Its own account keeps only query, synchronize and terminate. |
| Linux | Core dumps off (hard limit included), and the process marked non-dumpable, which also stops ptrace and `/proc/<pid>/mem` access by the same user. |
| macOS | Core dumps off and debugger attachment denied. Whether code can be injected depends on the host executable's code signature, which the library checks but can't change. |

Neither the native library nor any machine policy does this for you: it changes process-wide
state your application owns, so it is opt-in. Call it once, early in startup - before starting
worker threads on Windows, and after any privilege drop on Linux:

```csharp
NativeProcessHardening.Apply();   // throws InvalidOperationException if it fails: don't start
```

Debuggers, `dotnet-dump` and crash dumps stop working for the process. It is a same-user barrier:
it does not stop administrators, root, SYSTEM, `SeDebugPrivilege`, `CAP_SYS_PTRACE` or the kernel,
and it does not keep memory out of swap, the page file or hibernation files.

`NativeProcessHardening.Apply(ProcessHardeningOptions.RequireProtectedSignature)` is the strict
form the native command-line tools use: it fails unless no other process of the same user can
debug or inject into this one.

- **Windows:** it also closes threads started later, and everything else the process creates
  afterwards without its own security descriptor (child processes, named pipes, named events), to
  its own account. Use it in a service that shares no objects with other processes by name.
- **macOS:** it fails unless the host executable is signed with the Hardened Runtime and without
  the `get-task-allow` or `DYLD_*` entitlements, so unsigned hosts such as `dotnet` itself can't
  use it. Without it, a weak signature is only logged.
- **Linux:** it adds nothing; the plain call already guarantees it.

**.NET on Windows:** the plain call closes the threads that exist when it runs, and threads started
later keep the default access, which lets other processes of the same user read and change their
registers. A .NET application can't call it "before starting threads": the runtime starts threads of
its own before `Main` runs (the finalizer thread, for one), and keeps adding more whenever it needs
them - thread-pool workers for `async` I/O, timers and `Task.Run`. Calling it first thing in `Main`
covers the threads that exist then, not the ones the runtime adds later, so **use
`RequireProtectedSignature` for a Windows service**: it closes later threads too.

### 2. Build a `KeyRing`

`KeyRingBuilder` fluently collects a service name, an `ICryptoProviderFactory`, the ring's default
algorithm, and any number of keys - key files, one per version, and ephemeral keys. `BuildAsync`
then opens each one through the factory and wires it into a `DataEncryptionKey`:

- each key file with `OpenKeyFileAsync(serviceName, Path.GetFullPath(path), algorithm)`. The path
  is a string to .NET: the native library alone opens, reads and checks the file;
- each ephemeral key with `CreateEphemeral(algorithm)`, or, with
  `WithEphemeralKeyStorage(EphemeralKeyStorage.Native)`, `CreateNativeEphemeralAsync(serviceName,
  algorithm)`.

`BuildAsync` checks that a factory and at least one key were configured, that a service name was
given if any key file or native ephemeral key needs one, and that no key file is registered at
two versions. Opening a key file runs every check the library makes - the file's trust and
location, the KEK, the policy, memory locking - so a bad key file fails here, as a
`FileNotFoundException`, `UnauthorizedAccessException`, `InvalidDataException` or
`CryptographicException` naming the native status (see
[the CLI reference](docs/reference/cli.md#status-codes)). If anything fails or is cancelled partway
through, every key it already created is disposed.

Building is asynchronous only: a native ephemeral key is generated through the KEK, which on a TPM
takes tens to hundreds of milliseconds, and `BuildAsync` does it on the thread pool. There is no
synchronous `Build()` - await it at startup.

```csharp
var ring = await new KeyRingBuilder()
    .WithServiceName("com.company.orders")
    .WithCryptoProviderFactory(new NativeCryptoProviderFactory(logger)) // logger: ILogger<NativeCryptoProvider>, optional
    .WithKeyFile(version: 1, pathToFile: "/etc/hkdfguard/keys/com.company.orders/v1.key")      // AES-256-GCM, the default
    .WithKeyFile(version: 2, pathToFile: "/etc/hkdfguard/keys/com.company.orders/v2.key",
        AeadAlgorithm.ChaCha20Poly1305)                                                         // as its pipeline wrote it
    .WithEphemeralKey(version: 3)
    .BuildAsync(cancellationToken);
```

Registering additional key files at higher version numbers (e.g. during a rotation) is all that's
needed to advance `ring.CurrentVersion` - existing ciphertext tagged with older versions continues
to decrypt correctly as long as those files stay registered.

**Every registered version is trusted for every purpose.** A value's AAD is its purpose name only;
the version in `enc::v<n>::` picks the key but isn't itself authenticated. So whoever holds the DEK
of any version still in the ring can make values the ring accepts for any purpose. A pipeline DEK
that leaked, left registered after its release, stays usable that way. Authenticating the version
wouldn't change this, since that holder would simply make values under their own version. The
control is what you register: give the ring only the key files for the configuration it actually
reads, normally just the current release's, and drop an old version once nothing under it is
read.

The ring owns its keys: disposing it disposes every key. A managed key's DEK is zeroed, and a
native ephemeral key's session is released. A key file's native session is the library's: it
wipes it after `idle_seconds` without a call, or at process exit. Prefer
`await ring.DisposeAsync()` (or `await using`); `Dispose()` remains for `IDisposable` callers.

`NativeCryptoProviderFactory` remembers, for the life of the process, the algorithm each key file
was opened with. Opening the same key file under the other algorithm, from any ring in the
process, throws `InvalidOperationException`: one DEK is used with one algorithm.

Or via `HkdfGuard.DependencyInjection`'s `AddKeyRingAsync`. The DI container can't construct a
service asynchronously, so the ring is built eagerly, at registration - before the container
exists - and then registered as a singleton. If a `KeyRing` is already registered, the call does
nothing and the configure delegate is never run, so no keys are opened for a ring that would be
thrown away. Once the ring has been resolved, the container owns it and disposes it at shutdown:

```csharp
await builder.Services.AddKeyRingAsync(ring => ring
    .WithCryptoProviderFactory(new NativeCryptoProviderFactory(logger))
    .WithServiceName("com.company.orders")
    .WithKeyFile(1, "/etc/hkdfguard/keys/com.company.orders/v1.key")           // AES-256-GCM
    .WithKeyFile(2, "/etc/hkdfguard/keys/com.company.orders/v2.key", AeadAlgorithm.ChaCha20Poly1305));
```

`HkdfGuard.Options`' `HkdfGuardOptions` holds the same settings for binding from configuration
(`ServiceName`, `Algorithm`, `EphemeralKeyStorage`, the rotation and retention, `KeyFiles` - each a
`Version`, `Path` and optional `Algorithm` - and `EphemeralKeys`), and `ApplyTo` applies them to a
builder. The algorithm and storage are named as their enum members: `"ChaCha20Poly1305"`,
`"Native"`.

Bind these options, and `CertificateOptions`, with `ErrorOnUnknownConfiguration` set. The binder
otherwise drops a key it doesn't know without a word, so a misspelled setting is the same as an
absent one: `"Thumbprnt"` for `Thumbprint` removes the certificate's pin, and the loader opens
whichever certificate has the subject.

```csharp
var options = builder.Configuration.GetSection("HkdfGuard")
    .Get<HkdfGuardOptions>(binder => binder.ErrorOnUnknownConfiguration = true)!;
```

On Linux every key file must sit beneath a `[key_files]` root; a folder per service inside
`/etc/hkdfguard/keys` or `/var/lib/hkdfguard/keys` needs no policy change. A key file anywhere else
fails `BuildAsync` with `FileOutsideRoots` (-40).
### 3. Encrypt and decrypt

```csharp
IDataProtector protector = ring.CreateProtector("cookie-auth"); // "cookie-auth" becomes this protector's AAD

string encrypted = protector.Encrypt("secret value".AsSpan());
// e.g. "enc::v1::AbCdEf..."

Span<char> buffer = new char[protector.GetMaxDecryptedLength(encrypted.AsSpan())];
int written = protector.Decrypt(encrypted.AsSpan(), buffer);
string decrypted = new string(buffer[..written]);
```

A value encrypted by one protector name can never be decrypted by a protector created with a
different name, even from the same `KeyRing` - the name is bound in as AAD on every operation.
The name must be non-empty.
An empty value is a legitimate input here: it produces an authenticated, empty message. The one
place empty values are refused is `IProtectedCache.Add`/`AddOrUpdate`, because its `Decrypt`
reports a missing name as 0 bytes and an empty value would be indistinguishable from no value.

### Ephemeral, in-memory-only keys

For runtime encryption that doesn't need a key file at all, `WithEphemeralKey` registers a version
whose key is generated when the ring is built, never written anywhere, and lasts only as long as
the process - and so does everything encrypted under it.

By default it is a managed key: `InMemoryCryptoProvider`, a random 32-byte DEK in pinned memory,
zeroed on dispose. No native library is needed, so a ring of managed ephemeral keys alone works
anywhere:

```csharp
await using var ring = await new KeyRingBuilder()
    .WithCryptoProviderFactory(new ManagedCryptoProviderFactory())
    .WithEphemeralKey(version: 1)
    .BuildAsync();
```

A managed key is protected only by the process's memory: a crash dump or a debugger that can read
the process can read its DEK. Where that matters, make the ring's ephemeral keys native. The
library then generates and wraps each one under the service's KEK and keeps its DEK in protected
memory; the ring holds only the wrapped payload:

```csharp
await using var ring = await new KeyRingBuilder()
    .WithServiceName("com.company.orders")
    .WithCryptoProviderFactory(new NativeCryptoProviderFactory())
    .WithEphemeralKeyStorage(EphemeralKeyStorage.Native) // every ephemeral version, rotated ones included
    .WithEphemeralKey(version: 1)
    .BuildAsync();
```

It needs a KEK for the service on the host, and a library that exports the wrapped-key functions
(every 0.9.4 library does); without them `BuildAsync` throws, and never falls back to managed keys.
See [Key concepts](#key-concepts) for what a native ephemeral key does and doesn't protect against,
and [Key rotation](#key-rotation) for the session limit.

A key can also be created outside a ring, through the factory, and wrapped in a
`DataEncryptionKey`:

```csharp
await using var key = new DataEncryptionKey(InMemoryCryptoProvider.Create(AeadAlgorithm.Aes256Gcm));
```

`DataEncryptionKey` shares its name with its namespace, so code that itself lives inside another
`HkdfGuard.*` namespace must write it fully qualified (`HkdfGuard.DataEncryptionKey.DataEncryptionKey`);
application code outside `HkdfGuard.*` can use the short name with
`using HkdfGuard.DataEncryptionKey;`.

### Reading secrets from a folder, one file per secret

`FilePerSecretCache` (package `HkdfGuard.Cache`) is an `IProtectedReadOnlyCache` over a local
folder holding one file per secret: the file named `Db-Password` holds that secret's value, already
encrypted and formatted (`enc::v3::...`). Nothing is read up front: the first lookup of a name
reads that one file, checks its value authenticates, and caches it in memory still encrypted,
exactly as the file holds it. Every later lookup is served from memory:

```csharp
var deployers = new KeyFileTrust { WindowsPrincipals = ["S-1-5-21-...-1005"] }; // the account that deploys secrets
var secrets = new FilePerSecretCache(@"C:\HkdfGuardSecrets\myapp", deployers, ring, new DefaultFormatProvider());

Span<char> buffer = stackalloc char[256];
int written = secrets.Decrypt("Db-Password", buffer); // 0 if there's no such file
```

Each file must be encrypted for its own name, with the purpose
`ProtectedConfigurationPurpose.For(name)`. That is what
[pipeline protection](#pipeline-protection---encrypt-now-wrap-on-the-host) writes for the secret
identifier `name`, and what `ring.CreateProtector(ProtectedConfigurationPurpose.For(name))`
writes. A file copied under another name fails with a `CryptographicException` when it is
loaded, and isn't cached, so a corrected file is read on the next lookup.

Every file is read through `TrustedFile`, so it is refused, with an `UnauthorizedAccessException`,
unless it and every folder above it are owned and modifiable only by the operating system's
administrators and the principals the `KeyFileTrust` adds. Add the account that deploys secrets,
never the one the application runs as: one that can rewrite its own secrets can be made to roll
one back. On Windows, also let only the application's account and administrators read the files:
any account that can read one can hold it open with no sharing, and every load then fails until
it lets go (a load retries a sharing violation only briefly).

A name is a file name: 1-255 ASCII letters, digits, `-`, `_` and `.`, neither starting nor ending
with `.`, and not a Windows device name (`CON`, `PRN`, `AUX`, `NUL`, `COM0`-`COM9`, `LPT0`-`LPT9`,
with or without an extension), so it can't reach outside the folder or open something else. Any other name (for example `ConnectionStrings:Admin`), a missing
or empty file and a missing folder all return 0, so the cache can sit in a
`ProtectedCacheCollection` beside other sources; a missing secret isn't remembered, so a file
added later is found. A file over 64 KB throws `InvalidDataException`; any other read failure
throws the I/O exception. `Decrypt` blocks while a file is loaded; `DecryptAsync` doesn't. A cached value isn't refreshed: a changed file is picked up by a new
cache instance.

### Caching Azure Key Vault secrets

`AzureKeyVaultSecretCache` (package `HkdfGuard.Cache.AzureKeyVault`) is an
`IProtectedReadOnlyCache` over the secrets in one vault. Nothing is fetched up front: the first
`Decrypt` or `TryGetMaxDecryptedLength` for a name reads that one secret with `GetSecret`,
encrypts it under the ring's current key, and caches only the ciphertext; later lookups never call
Key Vault. It never lists the vault, so the application needs only the **Key Vault Secrets User**
role (`get` on secrets), never `list`:

```csharp
var secrets = new AzureKeyVaultSecretCache(
    new Uri("https://myvault.vault.azure.net/"), new DefaultAzureCredential(), ring);

Span<char> buffer = stackalloc char[256];
int written = secrets.Decrypt("Db-Password", buffer); // 0 if the secret doesn't exist
```

A missing secret (Key Vault's own 404, whose error code is `SecretNotFound`) or an empty one returns 0, and is remembered as missing for `MissLifetime` (5
seconds by default, zero to turn it off, at most 1,024 names at once) so repeated lookups of it don't
each call Key Vault - the same holds for every remote cache here; any other failure
(access denied, a disabled secret, the vault unreachable, a 404 from anything else) throws the Azure exception. A name Key
Vault can't hold (anything but 1-127 ASCII letters, digits and hyphens, e.g.
`ConnectionStrings:Admin`) returns 0 without a call, so the cache can go last in a
`ProtectedCacheCollection` behind other sources. Put it last: a collection asks its sources in
order and a source that throws fails the lookup, so a remote cache in front of a local one makes a
network call for every local-only name, which can be throttled into failing every lookup. A cached value isn't refreshed: a new secret
version is picked up by a new cache instance. The one exception is key retirement. Cached values
are encrypted under the ring's current key, usually an ephemeral one, and once the ring retires
that key a value under it can't be decrypted. The first lookup that finds one drops every cached
value under a retired key and fetches that secret again; the others are fetched again on their
own next lookup. So a long-running process reads each secret again about once per rotation plus
retention (two days with the defaults). A secret deleted from the store in the meantime is then
reported missing, and the same holds for every remote cache here.

**A secret never becomes a `string`.** Every SDK here would hand a secret over as a `string` (Key
Vault, Secrets Manager) or leave it in a pooled buffer (gRPC, HttpClient's buffered responses),
none of which can be zeroed. So each cache makes its own client and takes the value out below the
SDK: Key Vault and Secrets Manager responses are read off the network into pinned memory by a
pipeline policy or handler, the value is passed to the cache as bytes (`SecretJsonBody`), and the
SDK parses a copy of the response with the value blanked; Vault's unbuffered response is read the
same way, with no SDK above it; Google's protobuf payload is encrypted from the bytes it was deserialized into,
and both those bytes and gRPC's pooled receive buffer are zeroed. Every buffer that held a value is
zeroed once it is encrypted. Google's two are the exception to "pinned": they are gRPC's and
protobuf's own managed arrays, so a garbage collection between deserializing and zeroing can move
one and leave a copy that is never zeroed. What no library above the HTTP stack can reach are that stack's own
buffers (TLS decryption, socket reads). For the same reason, the Key Vault cache refuses client
options that log response content.

To use your own transport, retries or timeouts, pass them in the options each cache takes
(`SecretClientOptions`, `AmazonSecretsManagerConfig`, or a gRPC `CallInvoker`) rather than a
ready-made client. The Key Vault cache adds its capture policy to the `SecretClientOptions`
instance you pass, since the SDK can't copy one. The policy acts only on the cache's own fetches,
so another `SecretClient` built from the same options is unaffected; still, prefer a fresh options
instance per cache, as each cache built from it adds the policy again.

### Caching AWS Secrets Manager secrets

`AwsSecretsManagerSecretCache` (package `HkdfGuard.Cache.AwsSecretsManager`) does the same over
AWS Secrets Manager: the first lookup of a name calls `GetSecretValue` for that one secret
(`AWSCURRENT`), and only the ciphertext is cached. It never calls `ListSecrets` or
`BatchGetSecretValue`, so the application needs only `secretsmanager:GetSecretValue` on the
secrets it reads (plus `kms:Decrypt` on a customer managed key that encrypts them):

```csharp
using var secrets = new AwsSecretsManagerSecretCache(ring); // region and credentials from the SDK's defaults

Span<char> buffer = stackalloc char[256];
int written = secrets.Decrypt("prod/Db-Password", buffer); // 0 if the secret doesn't exist
```

Names are matched exactly, as Secrets Manager matches them, so `prod/Db` and `prod/db` are separate
secrets and separate entries. Look secrets up by name, not ARN: anything but 1-512 ASCII letters,
digits and `/_+=.@-` returns 0 without a call. A `SecretString` is cached as UTF-8 bytes and a
`SecretBinary` as its bytes. The AWS SDK is async-only and the cache interface is synchronous, so a
first lookup blocks until AWS answers; set timeouts on the `AmazonSecretsManagerConfig` the cache
takes. The cache owns its client, so dispose it. Missing, empty, failure and refresh behavior are
as for Key Vault above.

### Caching Google Cloud Secret Manager secrets

`GoogleSecretManagerSecretCache` (package `HkdfGuard.Cache.GoogleSecretManager`) does the same over
one project's Secret Manager: the first lookup of a name calls `AccessSecretVersion` for that one
secret's `latest` version, and only the ciphertext is cached. It never lists secrets or versions,
so the application needs only the **Secret Manager Secret Accessor** role
(`secretmanager.versions.access`):

```csharp
using var secrets = GoogleSecretManagerSecretCache.Create(
    "my-project", await GoogleCredential.GetApplicationDefaultAsync(), ring);

Span<char> buffer = stackalloc char[256];
int written = secrets.Decrypt("Db-Password", buffer); // 0 if the secret doesn't exist
```

Secret IDs are matched exactly, as Secret Manager matches them, so `Db` and `db` are separate
secrets and separate entries; anything but 1-255 ASCII letters, digits, hyphens and underscores
returns 0 without a call. The payload is cached as its bytes. `Create` makes and owns a channel;
to use your own, pass its `CallInvoker` to the constructor instead, and make that channel with
`GrpcChannelOptions.CompressionProviders` set to an empty list as `Create` does: gRPC reads a
compressed response into a pooled buffer the cache can't zero. A payload whose
CRC32C doesn't match the checksum Google returns, or that comes without one, or a response naming a
different secret, is refused with a `CryptographicException`. A secret that doesn't exist or has no versions returns 0;
a disabled or destroyed latest version, like any other failure, throws the gRPC `RpcException`.
Refresh behavior is as for Key Vault above.

### Caching HashiCorp Vault secrets

`HashiCorpVaultSecretCache` (package `HkdfGuard.Cache.HashiCorpVault`) does the same over one KV
secrets engine: the first lookup of a name reads that one secret's path (for KV version 2, its
latest version), and only the ciphertext is cached. It never lists, so the token's policy needs
only `read` on the paths it reads. A Vault secret holds several keys, so a name is the secret's
path with the key after `#`, and a name without one reads `DefaultKey` (`value` unless set). One
read caches every key the secret holds (see [Secrets holding several keys](#secrets-holding-several-keys)):

```csharp
var tokenProtector = ring.CreateProtector(HashiCorpVaultSecretCache.TokenPurpose);
using var secrets = new HashiCorpVaultSecretCache(
    new Uri("https://vault.example.com:8200"),
    StaticVaultToken.Protect(tokenProtector, vaultToken), // HkdfGuard.Integration.HashiCorpVault; the Vault token, held encrypted
    tokenProtector,
    ring,
    new HashiCorpVaultSecretCacheOptions { MountPath = "secret" }); // KV version 2 unless KvVersion says 1

Span<char> buffer = stackalloc char[256];
int written = secrets.Decrypt("myapp/db#password", buffer); // 0 if there's no such secret or key
```

Authentication isn't the cache's: every fetch asks its `IVaultTokenProvider` for a token, so a
provider can log in (AppRole, Kubernetes, a certificate) and renew or replace its token however it
likes. The provider hands the token over protected - encrypted by the token protector, a protector
on the key ring created with `HashiCorpVaultSecretCache.TokenPurpose`, as
`tokenProtector.Encrypt(token)` - and a fetch given a token that isn't protected so (plain text,
another purpose, another ring, a key version the ring no longer holds) fails with
`InvalidOperationException`, without calling Vault or quoting what it was given. The cache decrypts
the token only as each request is built, into stack or pinned memory, then into the one string the
`X-Vault-Token` header needs - an HTTP header can only be a string - and zeroes that string's
memory as soon as the request has been sent, so the token's plaintext lives for one request.
What's beyond reach is the HTTP stack's own write and TLS buffers. `StaticVaultToken.Protect`
holds a token you already hold only in that protected form; nothing renews it, so once it expires
every fetch fails with 403. The cache keeps a `StaticVaultToken` encrypted under the ring's current
key as the ring rotates, so it outlives an ephemeral key's retirement; a provider of your own must
protect afresh, or re-encrypt, on rotation (`IKeyRing.AddRotationCallback`). The address must be https except on loopback, and the cache's own HTTP
handler follows no redirects, which would carry the token elsewhere. To trust a private CA or
present a client certificate, set `Tls` (`VaultTlsOptions`: PEM, or a password-protected PKCS#12
key store whose password the key ring encrypts; every file it names is read through `TrustedFile`
with its `FileTrust`, administrators only by default), the same options `VaultClient` takes; to
use a proxy other than the system's, pass a handler in the options (the cache's own handler
uses the system proxy or `HTTPS_PROXY`, but always reaches a loopback address directly). A `SocketsHttpHandler` or `HttpClientHandler` follows
redirects by default, and .NET drops only the `Authorization` header when it does, so the cache
refuses one with `AllowAutoRedirect` still on - set it to `false`, or set the cache's
`AllowRedirects` if every redirect target may see the token. `Namespace` sets
`X-Vault-Namespace` for Vault Enterprise.

Paths match exactly, as Vault's do. A name whose path segments aren't ASCII letters, digits, `-`,
`_` and `.` - or that holds a `.`/`..` segment, e.g. `ConnectionStrings:Admin` - returns 0
without a call. A secret that doesn't exist (404 with no errors), whose latest version is deleted
or destroyed, or that lacks the key or holds no value there that is cached, returns 0 and is
remembered as missing for `MissLifetime` (5 seconds by default), then looked up again. Any other answer (403, a 404 naming an error such as a missing
mount, a sealed Vault) throws an `HttpRequestException` carrying Vault's status and errors, never
the token. A request that fails transiently - no answer (connection refused or reset, DNS), a
connection lost mid-response, an attempt that took longer than `Timeout`, or 429 or a 5xx other than
501 (Vault answers 503 while sealed or electing a leader) - is retried `RetryCount` times (3 to 10,
default 3). The first retry waits `RetryDelay` (default 200 ms), each after it twice as long, up to
10 seconds, and every wait adds a random 0-100 ms, so many devices reconnecting at once after an
outage don't retry in lockstep. Anything else, the token provider's failures and your own
cancellation included, isn't retried. Dispose the cache to release its connections. Refresh behavior is as for Key Vault above.

### Secrets holding several keys

A secret often holds a set of credentials rather than one: an AWS Secrets Manager key/value
secret (stored as a JSON object in its `SecretString`), a JSON object kept in a Key Vault secret or
a Google payload by convention, or any Vault KV secret. Every cache reads one key of such a secret
by name, as `secret#key`:

```csharp
// The AWS secret "prod/app" holds {"api-credential-21":"...","test-credential-1":"...","port":5432}.
int written = secrets.Decrypt("prod/app#api-credential-21", buffer);
written = secrets.Decrypt("prod/app#port", buffer);  // "5432"
written = secrets.Decrypt("prod/app", buffer);       // the whole JSON text, as before
```

The first lookup of any of a secret's keys fetches the secret once and caches its whole value and
every key it holds, each encrypted on its own and bound to its own name; the rest are served from
the cache, and concurrent lookups of different keys share that one fetch. Each value is unescaped
into pinned memory and zeroed once encrypted, like a whole value - never a string. A string member
is cached as its UTF-8 bytes; a number, `true` or `false` as its JSON text; `null`, an object, an
array, an empty string, or a member whose name isn't a key (1-256 printable ASCII characters other
than space, `!` and `#`) is left out. A value that isn't exactly one JSON object (plain text, an
array, malformed JSON) is cached whole only; an object naming a member twice is refused with
`InvalidDataException`. An AWS `SecretBinary` is never split.

Keys match exactly, even in Key Vault, whose secret names ignore case: `App-Login#user` and
`app-login#user` are the same key, `App-Login#User` is another. A key the secret doesn't hold
returns 0 and costs a fetch each time it is asked for. A later fetch of a secret adds keys that
weren't cached yet but never replaces one that was; as for whole values, a new secret version is
picked up by a new cache instance, or once the key the cached values are under is retired.

### Reading asynchronously

Every `IProtectedReadOnlyCache` also has `DecryptAsync` (into a `Memory<byte>` or `Memory<char>`)
and `GetMaxDecryptedLengthAsync`. On a secret-store cache they fetch a missing secret without
blocking a thread - with `GetSecretAsync`, `GetSecretValueAsync`, `AccessSecretVersionAsync`, or
Vault's HTTP API, the response body read asynchronously into the same pinned memory - where
`Decrypt` and `TryGetMaxDecryptedLength` block until the store answers. In ASP.NET Core and other
async code, prefer them for anything that may miss:

```csharp
var max = await secrets.GetMaxDecryptedLengthAsync("prod/app#api-key", cancellationToken); // 0 if missing
var buffer = ArrayUtility.AllocatePinned<char>(max);
try
{
    var written = await secrets.DecryptAsync("prod/app#api-key", buffer.AsMemory(), cancellationToken);
    Use(buffer.AsSpan(0, written));
}
finally
{
    ArrayUtility.ZeroMemory(buffer.AsSpan());
}
```

An async method can't take a `Span`, so the plaintext lands in memory the caller provides: pass a
pinned array, never a pooled one, and zero it once used. Decryption itself is the same as
`Decrypt`'s; only the fetch is asynchronous. `ProtectedCacheCollection` awaits each source in turn,
so a secret-store cache in a collection doesn't block either. Every other cache - `ProtectedCache`,
`IProtectedConfigurationRoot`, any implementation written before these members existed - gets them
from the interface, where they simply call the synchronous members.

Synchronous and asynchronous lookups of the same uncached secret share one fetch. The token
cancels a lookup's wait, and the fetch itself only if that lookup started it; a lookup whose fetch
was cancelled by another caller starts a new one rather than failing.

All four derive from `RemoteSecretCache` (in `HkdfGuard.Cache`), which owns fetching, caching,
encryption, name matching and telemetry. Another secret store needs only a subclass that says which
names it can hold and reads one secret by name - and, if its client is asynchronous, how to read it
without blocking:

```csharp
public sealed class MySecretStoreCache(MyClient client, IKeyRing ring)
    : RemoteSecretCache(ring, SecretNameMatching.Exact)
{
    protected override bool IsValidName(string name) => name.All(char.IsAsciiLetterOrDigit);

    // Hand the value to the sink, or return without doing so if the secret doesn't exist.
    protected override void Fetch(string name, SecretValueSink value)
    {
        if (client.TryGet(name, out var secret))
            value.SetText(secret);
    }

    // Optional: without it, DecryptAsync calls Fetch. Hand values over between awaits.
    protected override async ValueTask FetchAsync(string name, SecretValueSink value, CancellationToken cancellationToken)
    {
        if (await client.GetAsync(name, cancellationToken) is { } secret)
            value.SetText(secret);
    }
}
```

### Pipeline protection - encrypt now, wrap on the host

`IPipelineDataProtector` (in Abstractions) is for the deployment pipeline, which has no native
library, TPM or policy, and must encrypt secrets before any key file exists. It deliberately
diverges from `IDataProtector`: rather than binding one purpose at construction, every
`Encrypt`/`Decrypt` takes a `secretIdentifier` - the configuration key the value will be stored
under, as its full path (`"ConnectionStrings:Admin"`). One instance - one key - protects many
secrets, each bound to its own identifier, and a value moved to a different key fails
authentication. Implementations bind the identifier as Additional Authenticated Data through
`ProtectedConfigurationPurpose`, which every AEAD cipher supports, so the interface isn't tied to
one algorithm.

`PipelineDataProtector` (in `HkdfGuard.CryptoProvider.Managed`) implements it: a random 32-byte
DEK generated in memory, one algorithm for its whole lifetime, and every value stamped with the
key version the DEK's key file will be registered under. Once the DEK is wrapped on the host and
registered at that version, with that algorithm, `ProtectedConfigurationRoot.Decrypt(secretIdentifier)`
reveals each value (or, directly,
`ring.CreateProtector(ProtectedConfigurationPurpose.For(secretIdentifier))`).

```csharp
using var protector = new PipelineDataProtector(new DefaultFormatProvider(), keyVersion: 3,
    AeadAlgorithm.Aes256Gcm);                                                      // or ChaCha20Poly1305
string formatted = protector.Encrypt("secret value", "ConnectionStrings:Admin");   // "enc::v3::..."

// At the end of the pipeline, pipe the DEK to hkdfguard: wrap --dek-stdin on the host, or
// seal-dek --dek-stdin here for signed delivery.
await protector.WriteDekAsync(tool.StandardInput.BaseStream);
```

**The DEK exists in memory only, and is persisted only on the host.** The protector generates it,
and no public API accepts one: no public constructor, method or option supplies a DEK, so every
pipeline run, and every protector, has its own. (That is a property of the API, not a barrier
against code already running in your process, which can reach any assembly's internals by
reflection.) It leaves the process only through `WriteDekAsync` or
`GetKeyAsBase64`, to the `hkdfguard` tool, and must never be written to a secret store, a pipeline
variable, an artifact, a cache or a log. Both hand over the DEK itself; for ChaCha20-Poly1305 the
host derives the cipher's key from it, as the protector did.

The host must register the key file at `KeyVersion`, with the same `Algorithm`: neither the key
file nor the DEK records the algorithm. So have the pipeline emit the key file's configuration (the
host's `KeyFiles` entry: `Version`, `Path`, `Algorithm`) along with the values, rather than set it
by hand. [Deliver a DEK from a pipeline to a host](docs/how-to/deliver-a-dek.md) shows a whole
pipeline: reading a secret store, signed and plaintext delivery, and that entry.

The secret stores' pipeline writers (`HkdfGuard.Pipeline.AwsSecretsManager`, `.AzureKeyVault`,
`.GoogleSecretManager` and `.HashiCorpVault`) take any `IPipelineValueEncryptor`, which every
`IPipelineDataProtector` is, and write each secret's encrypted value in the layout
`FilePerSecretCache` or `JsonSecretsFileReadOnlyCache` reads.

**On Linux, the DEK can stay out of .NET altogether.** `PipelineAgent` (in
`HkdfGuard.CryptoProvider.PipelineAgent`) is an `IPipelineValueEncryptor` too. It drives
`hkdfguard-pipeline`, the native library's pipeline tool (0.9.5 or later): `StartAsync` has the tool
generate the DEK in an agent process, in locked memory, `Encrypt` sends it one value at a time, and
`ExportSealedAsync` has it seal the DEK, signed, to each host pinned in `hosts.toml`, and end. The
values are the same as `PipelineDataProtector`'s.

```csharp
await using var agent = await PipelineAgent.StartAsync(new PipelineAgentOptions
{
    ServiceName = "com.company.orders", HostsFile = "deploy/hosts.toml",
    KeyVersion = 3, Algorithm = AeadAlgorithm.Aes256Gcm,
}); // disposing it ends the agent, unless ExportSealedAsync already has
```

Secret values still pass through .NET, and each secret's name is an argument of the tool's, which
other accounts on the machine may be able to read. Elsewhere than Linux, `StartAsync` throws
`PlatformNotSupportedException`: use `PipelineDataProtector`. [Keep the DEK out of the pipeline's
process](docs/how-to/deliver-a-dek.md#keep-the-dek-out-of-the-pipelines-process-linux) shows a whole
run.

`ProtectedConfigurationRoot` reads each value back with the same purpose the pipeline derived from
its secret identifier, so the value only decrypts under the key it was written for - an attacker
who can edit the configuration file can't move an admin connection string into a less-privileged
setting.

The purpose is `HkdfGuard.EncryptedConfiguration:` plus the key with ASCII letters `a-z`
upper-cased and every other character left as it is; its UTF-8 bytes are the AAD. A key that isn't
valid UTF-16 (one holding an unpaired surrogate) is refused, as protector and cache names are,
because encoding it would substitute U+FFFD and give different keys the same AAD. Every language
port implements this same rule, so a value encrypted by one decrypts in another. Keys differing only
in ASCII case share a purpose, as they do in configuration. Keys differing in non-ASCII case, such
as `café` and `CAFÉ`, never do: reading such a value under the other spelling fails authentication
instead of revealing it. Use the same spelling to write and read any key with non-ASCII letters.
Values written under the earlier rule, which followed .NET's own case table, decrypt unchanged when
their keys are ASCII; any with non-ASCII letters must be re-encrypted, which the
fresh-key-per-deployment model does anyway.

`WriteDekAsync` writes base64 of the DEK, with no line ending, from pinned memory it zeroes
afterwards. `GetKeyAsBase64` returns a span over a buffer the protector owns, for a caller that
must write the DEK itself; never copy it into a `string`. Disposing the protector zeroes the DEK,
the ChaCha20-Poly1305 key derived from it, and that buffer.

Hand the DEK to the tool on **standard input** with `--dek-stdin`, never as a command-line argument
or environment variable. Process listings, shell history, CI logs and crash reports capture those;
a pipe is visible only to the two processes on either end. Every platform's tool also accepts
`--dek-file <path>`. Prefer stdin: a file leaves the key on disk until it is securely deleted.

## Diagnostics

All telemetry lives in `HkdfGuard.Diagnostics`. `HkdfGuardTelemetry` exposes one
`ComponentTelemetry` per component (`Root`, `Cache`, `DataProtection`, `EncryptedConfiguration`,
`CryptoProviderManaged`), each with its own `ActivitySource`/`Meter` and an
`EnableSensitiveLogging` flag - `Root`/`Cache`/`DataProtection`/`EncryptedConfiguration` share one
flag; `CryptoProviderManaged` keeps its own, independent flag. When enabled, operations emit a
fixed-name `hkdfguard.sensitive_operation` debug event. Raw key, plaintext, and ciphertext bytes
are never logged, regardless of this setting, but what the event does carry is not nothing -
decide before turning it on in production whether your tracing backend may hold it:

- **Identifiers**: cache entry names, configuration keys, and protector purposes
  (`hkdfguard.name`). These often say what a secret is ("ConnectionStrings:Admin"). With a logger,
  `ProtectedCache` also writes each name to a debug log entry.
- **Lengths**: plaintext, ciphertext, AAD, and formatted-value lengths. A plaintext length tells
  an observer how long a secret is - enough to distinguish a 16-character password from a
  64-character API key.
- **Key versions**: which version encrypted a value, and whether an added version became current.

Failures are different: an operation that fails is logged at Error with its exception, and the
exception recorded on its activity, whether or not the flag is on. While it is off, every
occurrence of the secret's name in what is logged or recorded - the message, inner exceptions and
stack trace, with the name as written or as a URL or JSON escapes it - is replaced with
`[redacted]`; the exception's type stays visible. The exception your code catches is unchanged and
may name the secret, so a logger of your own that writes it writes the name. A cache or provider of
your own gets the same from `ComponentTelemetry.LoggedException` and `RecordFailure`, given the
names a failure could quote. A remote cache's failure message names the secret it asked for - a
name that passed the cache's name rule - and never quotes what the store sent back: a name, an id
or a body from the response is any text, line breaks included.

Activities come from `HkdfGuard.Abstractions` (`ProtectedCacheBase`, on `Root`), `HkdfGuard.Cache`
(`Cache`), `HkdfGuard.DataEncryptionKey` (`DataProtection`), `HkdfGuard.CryptoProvider.Managed`
(the `HkdfGuard.CryptoProvider.Managed` source, `CryptoProviderManaged`, and `DataProtection` for
`PipelineDataProtector`) and `HkdfGuard.EncryptedConfiguration` (`EncryptedConfiguration`). Each
key's encrypt and decrypt activity carries the key's `algorithm`, and the ring's
`hkdfguard.data_protection.key_ring.rotate_ephemeral` activity a `trigger`, `schedule` or `limit`.
`HkdfGuard.Native` records no activities of its own: a native encrypt or decrypt shows up inside
the key's activity.

**What the native library reports instead.** Key file sessions - refreshes, suspensions,
resumptions, encryption budget warnings and age limits - are the native library's, and it writes
them to its own audit log (on Linux, the systemd journal): events 1008-1011 and 2009-2011 for
sessions, 2014 when a DEK reaches an age limit. Point operators there. `NativeCryptoProviderFactory`
takes an optional `ILogger<NativeCryptoProvider>`, to which each key logs, once per change, what
its callers will see: critical when key access is suspended and information when it resumes, an
error when it reaches its encryption limit, and critical when its DEK is past the policy's
`encrypt_max_age_seconds` or `max_age_seconds`.

Independently of this flag, failures are always recorded on the current activity
(`RecordException`), and an exception message can name the entry involved - for example a
duplicate `ProtectedCache.Add` names the existing entry. None includes key or plaintext bytes.

Span, event, attribute, and metric names all follow OpenTelemetry semantic-convention style -
lowercase, dot-separated (e.g. `hkdfguard.cache.add`, attribute `hkdfguard.plaintext_length`) - see
`ActivityNames`/`AttributeNames`/`EventNames`/`MetricNames`. This naming is the part of the design
meant to translate identically into each Java/Node/Python/Go port's own OpenTelemetry SDK.

`ProtectedCache` is the pattern class for this project's newer metrics/logging extension points:
it accepts an optional, nullable `ILogger<ProtectedCache>` (via `HkdfGuardLoggerExtensions`'
source-generated `[LoggerMessage]` methods) alongside its existing `Activity` telemetry, and
increments `CacheMetrics.Operations` (a `Counter<long>` on `HkdfGuardTelemetry.Cache.Meter`) on
every Add/AddOrUpdate, on every Decrypt (`success`, `not_found` or `error`), and on each
re-encryption after a rotation (`hkdfguard.cache.re_encrypt`). Rolling the same optional-logger/metrics pattern out to every other
component is deliberate future work, not yet done everywhere.

## Testing

Each library has a corresponding xUnit test project, measured on its own (each library by its own
test project only) via `coverlet`:

```bash
dotnet test test/HkdfGuard.DataEncryptionKey.Test --collect:"XPlat Code Coverage"
```

Every library is at 100% line and branch coverage, with two documented exceptions:

- **Native bindings** (`FunctionPointerApi`, the native library's own function table, the
  `WinTrust` signature check, the system calls in `MacOsNative` and `LinuxNative`, and the thin
  members over them, such as `NativeAead` in `HkdfGuard.Native`) are marked
  `[ExcludeFromCodeCoverage]`. They are thin P/Invoke
  bindings that can only run on their own operating system. The loaders' decisions are covered
  everywhere: the Windows checks run against the real installed DLL on Windows, the macOS and
  Linux checks run against simulated filesystems on every platform, and the Linux checks also run
  against the real filesystem and the installed package on Linux. `NativeProcessHardening.Apply()`
  hardens the whole test host, so its tests (Windows and Linux) run only when a runsettings file
  sets `HKDFGUARD_TEST_PROCESS_HARDENING` to `1`.
- **`KeyRing`'s ephemeral rotation loop** has one unreachable branch: the loop's exit when its
  `PeriodicTimer` reports it has been disposed. The timer is local to its loop and disposed only
  after it, so this never happens; the check stays as a guard against a future busy loop.

`HkdfGuard.Native.Test` covers `HkdfGuard.Native` with a fake native library on every platform:
every native status's exception, the plaintext zeroed on every path, and bad lengths from the
library refused. The compatibility corpus in `HkdfGuard.DataEncryptionKey.Test`, generated from
0.9.2 before the value form changed and never edited, checks that values written then still read
back through every cache and `ProtectedConfigurationRoot`.

### Pipeline agent tests

`HkdfGuard.CryptoProvider.PipelineAgent.Test` runs `PipelineAgent` against a fake tool, on Linux. Its
`RealToolTests` run it end to end against the real `hkdfguard-pipeline`. They need no installed library
or provisioned service, only a checkout of `hkdfguard-native-linux` and Rust to build it with:

```bash
scripts/check-pipeline-agent.sh ../hkdfguard-native-linux
```

CI runs that script against a commit of `hkdfguard-native-linux` pinned in `build.yml`. Nothing moves
that commit automatically: when `hkdfguard-pipeline` changes, update it there, so that CI tests the
agent against the new tool.

### Native integration tests

The native integration tests make real calls against an installed native library (0.9.4 or later)
and a provisioned service. They are reported as skipped, never passed, where their platform,
library or service isn't there. `HKDFGUARD_TEST_SERVICE` names the service. On Windows and macOS it
defaults to `com.hkdfguard.integration.test.221`, which every HkdfGuard port shares, when the
installed library reports that service provisioned; on Linux it must be set.
`HKDFGUARD_TEST_SERVICE_OTHER` names a second one, for the cross-service checks. Set them in a
runsettings file, which `dotnet test` applies to the test process only; `.gitignore` excludes
`*.runsettings`. Create `native.runsettings` in the repository root:

```xml
<?xml version="1.0" encoding="utf-8"?>
<RunSettings>
  <RunConfiguration>
    <EnvironmentVariables>
      <HKDFGUARD_TEST_SERVICE>com.hkdfguard.integration.test.221</HKDFGUARD_TEST_SERVICE>
      <HKDFGUARD_TEST_SERVICE_OTHER>com.hkdfguard.integration.test.221.other</HKDFGUARD_TEST_SERVICE_OTHER>
      <!-- Linux, where the library enforces key file roots: -->
      <!-- <HKDFGUARD_TEST_KEY_FILE_ROOTS>1</HKDFGUARD_TEST_KEY_FILE_ROOTS> -->
      <!-- <HKDFGUARD_TEST_PROCESS_HARDENING>1</HKDFGUARD_TEST_PROCESS_HARDENING> -->
    </EnvironmentVariables>
  </RunConfiguration>
</RunSettings>
```

```bash
dotnet test test/HkdfGuard.Native.Interop.Test --settings native.runsettings
dotnet test test/HkdfGuard.Native.Test --settings native.runsettings
```

- **`HkdfGuard.Native.Interop.Test`** checks the loaders and the binding against the real library:
  `LinuxNativeLibraryLoaderSystemTests`, `WindowsNativeLibraryLoaderTests` (installed-library
  cases), `NativeInteropIntegrationTests` (the exact status codes, the library's own name and
  length checks, outputs zeroed on failure, tampering refused) and `NativeProcessHardeningTests`.
- **`HkdfGuard.Native.Test`** checks the runtime end to end:
  - `NativeKeyFileIntegrationTests`: the shared AEAD vectors' DEK, delivered with
    `hkdfguard wrap`, decrypts every vector under both algorithms; round trips; wrong AAD,
    flipped bits and truncation refused; missing, untrusted and pre-0.9.4 key files; and, with
    `HKDFGUARD_TEST_KEY_FILE_ROOTS=1`, a key file outside every root refused with -40.
  - `PipelineToHostIntegrationTests`: `PipelineDataProtector`, under each algorithm, writes values
    and pipes its DEK to `hkdfguard wrap`, and a ring over the key file reads every value back.
  - `NativeEphemeralKeyIntegrationTests`: a ring of native ephemeral keys round-trips under each
    algorithm, two keys don't read each other's values, and a service with no KEK fails
    `BuildAsync`.
  - `NativeSecretSourceIntegrationTests`: a password written by `hkdfguard protect` reads back as
    text and bytes, and is refused under another secret name or service.
  - `NativePolicyIntegrationTests`: `max_wrapped_sessions` and `encrypt_max_age_seconds` enforced,
    for key files and native ephemeral keys.
    They need the policy changed first, so they run only when `HKDFGUARD_TEST_MAX_WRAPPED_SESSIONS`
    or `HKDFGUARD_TEST_ENCRYPT_MAX_AGE_SECONDS` says it was, and only on their own
    (`--filter FullyQualifiedName~NativePolicyIntegrationTests`).

The tests use six key files at once, within the library's default `max_sessions` of 8.

**Linux.** The package installs no policy, so nothing can be provisioned until root adds one.
`scripts/provision-linux-test-key.sh` does that for a test host running hkdfguard 0.9.4 or later:
run it with `sudo` from the account that runs the tests (which must be in the `tss` group and the
TPM key directory's group, `hkdfguard`). It writes a policy that requires the TPM, provisions the
test service and `<service>.other` as root, pins the TPM's storage root key and both keys' Names,
makes each key's authValue file readable by the test account's own group, and confirms that account
can use both keys. It also creates `/var/lib/hkdfguard/keys/<test user>-tests`, owned by the test
account, mode 0700: the library reads key files only beneath its key file roots, and only root can
make a folder there, so the tests write every key file in it, one subfolder per run. Re-running the
script keeps the keys and their pins. It never replaces a policy it didn't write; `--reprovision`
replaces both test keys, and `--remove` retires them and removes its policy.

```bash
sudo scripts/provision-linux-test-key.sh
dotnet test test/HkdfGuard.Native.Test --settings native.runsettings
```

**Windows.** `scripts/provision-windows-test-key.ps1` provisions `com.hkdfguard.integration.test.221`
(elevated). It also retires the legacy per-platform test KEK `com.hkdfguard.native.windows.test`,
after asking (`-KeepLegacyKey` keeps it), and `-Remove` retires the test KEKs instead - each only
after `hkdfguard status` confirms its fingerprint (`-WhatIf` shows what would be deleted). The
installed-library cases need `%ProgramFiles%\HkdfGuard\v1\HkdfGuard.dll`. The library reads key
files only beneath its key file roots (`KeyRootPaths`, by default `%SystemDrive%\HkdfGuardKeys`),
so the script also creates `<first root>\<test user>-tests` (and the default root, writable by
SYSTEM and Administrators only, if it is missing), and the tests write every key file there, one
subfolder per run; the key-file tests are skipped until it exists. The library trusts the test
account's own key files only under the developer security model (`SecurityModel` = 1) or, under
the production model, when the account is a direct member of `HkdfGuardDeployers`: the script
offers to add it, after asking. It never changes `KeyRootPaths` or `SecurityModel`, and `-Remove`
also removes the test folder.

```powershell
./scripts/provision-windows-test-key.ps1   # elevated
dotnet test test/HkdfGuard.Native.Test     # as the test account
```

**macOS.** The installed-library cases need `libhkdfguard.dylib` at
`/Library/Application Support/HkdfGuard/v1` (or `~/.hkdfguard/v1`, which the tests allow) and `hkdfguard` beside it. The
first call under the test service from a freshly built test host can raise a keychain dialog
("Always Allow"); if nobody answers it within 60 seconds the tests fail and say so, rather than
hang.

`NativeProcessHardeningTests` harden the test host itself, so they also need
`HKDFGUARD_TEST_PROCESS_HARDENING` set to `1` in the runsettings file, and are best run one at a
time.

The secret-store caches and pipeline writers have integration tests of their own against real
stores (`HKDFGUARD_TEST_AWS_*`, `HKDFGUARD_TEST_AZURE_*`, `HKDFGUARD_TEST_GOOGLE_*`,
`HKDFGUARD_TEST_VAULT_*`), skipped unless their variables are set.

Native release artifacts are never committed: `.gitignore` excludes every `runtimes/` folder.

## Signing and releases

### What is signed

Every assembly built from this repository (`HkdfGuard.*.dll`, for every target framework) is
Authenticode-signed through Azure Artifact Signing before it is packed. That is the same account
and certificate profile (`RunSecureSigning` / `runsecure-release`) that signs the native
`HkdfGuard.dll`, so the publisher is `CN=Torin Blair, O=Torin Blair, L=Littleton, S=co, C=US`.
Artifact Signing certificates are valid for about three days, so every signature is RFC 3161
timestamped. That keeps it valid after the certificate expires.

**The NuGet packages themselves are not author-signed.** The assemblies inside them are signed;
the `.nupkg` and `.snupkg` files are not. nuget.org can't yet accept Artifact Signing's
short-lived certificates without registering each new certificate by hand
([NuGet/NuGetGallery#10027](https://github.com/NuGet/NuGetGallery/issues/10027)). nuget.org adds
its own repository signature to every package it accepts.

Third-party and framework assemblies are never signed by this repository. Signing is separate
from strong naming, which these assemblies don't use.

### Cutting a release

1. Open a pull request to `main` that sets `<Version>` in `Directory.Build.props` and adds a
   `## <version>` heading with the release's notes to `docs/release-notes.md`. Merge it once CI
   passes.
2. Start the **Release** workflow from `main`, on GitHub (Actions > Release > Run workflow) or with:

   ```bash
   gh workflow run release.yml --ref main -f version=0.9.4
   ```

3. Approve the `release` environment when asked, to sign the assemblies.
4. Approve the `nuget` environment when asked, to publish. Check the version and commit first:
   nothing after this can be undone.

Never create the `v<version>` tag or the `release/<version>` branch by hand: the workflow creates
both. The version is `MAJOR.MINOR.PATCH`, optionally with a pre-release suffix (`1.2.0-rc.1`). The
run refuses a version other than the one in `Directory.Build.props`, one without release notes, and
one that already has a tag or a package on nuget.org. The workflow
(`.github/workflows/release.yml`) then:

1. **build** (the shared `build.yml`, the same one CI runs): restores the locked dependency
   graph, builds Release and uploads the unsigned output, with its SHA-256 digest; a separate job
   on its own runner builds again and runs the tests, so test code never shares a runner with what
   gets signed. It holds no signing access.
2. **sign** (Windows x64, in the `release` environment): signs each project's assembly. It runs no
   `dotnet` and no package or test code while signed in to Azure.
3. **pack**: packs with `--no-build`, so the packages carry the signed assemblies. Package build
   logic runs here, so this job has no environment, no OIDC token and no secrets.
4. **verify**: opens every package and checks that it holds only what `dotnet pack` puts there
   for its project (no `build/`, `buildTransitive/`, `tools/`, `analyzers/` or `contentFiles/`
   entries, no other assembly), that its nuspec names its own id, this version and this commit and
   depends only on sibling packages at this version or the project's locked direct dependencies,
   that each assembly in it is validly signed by the publisher above (subject, Artifact Signing
   profile and root) and timestamped, and that each package's own assembly is byte-identical to
   what **sign** signed. Then it writes `release-manifest.json`, which names the commit and every
   package's SHA-256, and attests build provenance of the packages, the manifest and the
   assemblies. It runs no `dotnet`. Any failure fails the release; there is no unsigned fallback.
   Jobs hand artifacts on by id, never by name, and each download is checked against the digest
   the uploading job computed, so no job can replace another's output under the same name.
5. **publish** (in the `nuget` environment): checks the packages again, against the digest, the
   manifest and their attestations. It then creates the signed tag `v<version>` and the branch
   `release/<version>`, both on the released commit and in one push, so there is never one without
   the other. Last, it pushes the packages to nuget.org, signing in with
   [NuGet Trusted Publishing](https://learn.microsoft.com/nuget/nuget-org/trusted-publishing)
   (OIDC), so no API key is stored.
6. **github-release**: publishes a GitHub Release with every `.nupkg`, `.snupkg` and `.sha256`, the
   manifest, and `release-record.json`: the tag, the branch, who approved the run and what happened
   to each package. Versions `0.x`, and any with a pre-release suffix, are published as GitHub
   pre-releases.
7. **verify-published**: waits for nuget.org to serve every package and checks that each is the
   one built here, all but the signature nuget.org adds.

The `release/<version>` branch marks what was released, and is a place to prepare a fix for it.
Releases themselves are only ever cut from `main`, so bring the fix there to publish it.

#### If a release fails

Use **Re-run failed jobs** on the same run. That keeps the packages already built and approved.
Don't start a new run for the same version once its tag exists; it is refused.

| Failed in | What exists | What to do |
|---|---|---|
| version, build, sign, pack, verify | Nothing public | Re-run the failed jobs, or fix `main` and start a new run. |
| publish, before the tag | Nothing public | The same. If GitHub refuses the tag because `main`'s workflows have changed since the run started, start a new run. |
| publish, after the tag | The tag, the branch, perhaps some packages; the run's summary lists each one | Re-run the failed jobs and approve again. A tag, branch or package already there is checked and kept, never replaced. |
| github-release | Everything on nuget.org | Re-run the failed jobs. |
| verify-published | Everything | If it timed out, re-run it later. If a package differs, unlist it on nuget.org and investigate. |

A run's failed jobs can be re-run for 30 days. If a tagged version can't be completed, leave its tag
and release a new version.

The **CI** workflow (`ci.yml`) runs on every push to `main` and every pull request. It builds,
tests and packs exactly as a release does, but unsigned, with no secrets, no `release` environment
and no Azure sign-in.

Every build uses the SDK `global.json` names (`rollForward: latestPatch`); the workflows install
it from there. Dependabot (`.github/dependabot.yml`) proposes NuGet and GitHub Actions updates
weekly, as pull requests that update the lock files and keep the actions pinned to full SHAs.

A package's dependencies - on the other HkdfGuard packages and on third-party ones - are minimum
versions, NuGet's default: an application can take a later one, as it needs to for a security fix
in a dependency, and resolves the lowest that satisfies every package unless it asks for more. So
an application decides what it runs: restore it with a lock file (`RestorePackagesWithLockFile`
and `--locked-mode`, as this repository does), and keep the HkdfGuard packages it references at
one version, since a newer package may need a newer sibling than an older one does.

### One-time setup

These are Azure and GitHub settings, not code:

1. **Federated credential.** On the Entra app registration that `hkdfguard-native-windows` signs as
   (or a new app with the same role), add a federated credential for this repository's `release`
   environment, with subject `repo:runsecure/hkdfguard-dotnet:environment:release`. A credential for
   a branch doesn't match a job that runs in an environment.
2. **Role.** The app holds **Artifact Signing Certificate Profile Signer** on the `RunSecureSigning`
   account or the `runsecure-release` profile. This is already true if you reuse the native repo's app.
3. **Repository secrets:** `AZURE_CLIENT_ID`, `AZURE_TENANT_ID` and `AZURE_SUBSCRIPTION_ID`. There is no
   client secret; sign-in is OIDC only.
4. **Environment.** Create a `release` environment (Settings > Environments) with **deployment
   branches limited to `main`** and no tags, you as a **required reviewer**, and administrators
   not allowed to bypass. All three are required: see step 8.

The signing account, profile and endpoint are in `build/signing/metadata.json`, which holds no
secrets.

Pushing to nuget.org needs three more:

5. **Trusted Publishing policy.** On nuget.org (profile menu > Trusted Publishing), add a policy
   for repository owner `runsecure`, repository `hkdfguard-dotnet`, workflow file `release.yml` and
   environment `nuget`. The policy's owner must own the `HkdfGuard.*` packages, or be able to
   create them.
6. **Repository secret** `NUGET_USER`: the nuget.org profile name (not the email address) of the
   account that owns the policy.
7. **Environment.** Create a `nuget` environment set up exactly as `release` is in step 4.

And these decide who can release at all:

8. **Main ruleset.** Add a ruleset (Settings > Rules > Rulesets) for `main` that requires a pull
   request and CI's status checks, and blocks force pushes and deletion, with an empty bypass list.
   The Azure credential, the nuget.org policy and the release app trust the environment and
   workflow file *names*, not the file's contents. What makes that safe is that both environments
   accept only `main`, and `main` accepts only pull requests that pass CI.
9. **Release app.** In the organization's settings (Developer settings > GitHub Apps), register an
   app that can be installed only on this account, with no webhook and one repository permission:
   Contents, read and write. Install it on this repository only. Under Credentials > Workload
   federation, add a policy for this repository, workflow file `.github/workflows/release.yml`,
   branch `main`, event `workflow_dispatch`, and the extra claim `environment` = `nuget`. Then set
   the repository variable `RELEASE_APP_CLIENT_ID` to its client ID. Don't create a private key: the
   workflow signs in without one. (Workload federation is in public preview, and needs the app to
   belong to an organization.)
10. **Tag rulesets.** Add two for `v*` tags: one that restricts creations, with the release app alone
    on its bypass list, and one that restricts updates and deletions and blocks force pushes, with
    an empty bypass list. A bypass covers a whole ruleset, so with only one the app could also move
    or delete a tag.
11. **Release branch ruleset.** Add a ruleset for `release/**` branches that blocks force pushes and
    deletion, with an empty bypass list.
12. **Immutable releases.** Turn on Settings > General > Releases > **Enable release immutability**,
    so a published release's tag and files can't be changed. GitHub then attests each release too.

**With a sole maintainer**, GitHub doesn't let you approve your own pull requests, and nobody else
can approve your releases. So leave the main ruleset's required approvals at 0 and **Prevent
self-review** off on both environments. That still stops a mistake, a stray tag, an edited workflow
that was never merged and a replaced artifact. It does not stop someone who takes over the
maintainer's account, so protect that account with a passkey or hardware security key. When a second
maintainer joins, require one approval and code owner review (`.github/CODEOWNERS`) on `main`, add
them as a reviewer on both environments, and turn on **Prevent self-review**.

### Signing on a developer machine

```powershell
scripts\build-signed.bat -Version 0.1.0
```

This checks the signing setup first, then cleans, builds, tests, signs, packs into
`artifacts\packages`, and verifies the assemblies inside every package. It needs:

- Windows x64, with the Windows SDK signing tools 10.0.22621 or newer (`signtool.exe`);
- the Artifact Signing client tools: `winget install -e --id Microsoft.Azure.ArtifactSigningClientTools`
  (the script refuses a signing plugin that isn't validly signed by Microsoft);
- the Azure CLI, signed in (`az login`) as an account holding the Signer role above.

The signing helpers are `scripts/ArtifactSigning.ps1` (ported from `hkdfguard-native-windows`) and
`scripts/HkdfGuardPackaging.ps1`.

### Verifying a package

A `.nupkg` is a zip file. Extract it and check the assembly:

```powershell
Expand-Archive HkdfGuard.DataEncryptionKey.1.0.0.nupkg -DestinationPath pkg   # rename to .zip first on Windows PowerShell 5.1
Get-AuthenticodeSignature pkg\lib\net10.0\HkdfGuard.DataEncryptionKey.dll |
    Format-List Status, SignerCertificate, TimeStamperCertificate
```

`Status` must be `Valid`, the signer `CN=Torin Blair, ...`, and `TimeStamperCertificate` set.

Check the package came from this repository's release workflow, run from `main`:

```bash
gh attestation verify HkdfGuard.DataEncryptionKey.1.0.0.nupkg \
    --repo runsecure/hkdfguard-dotnet \
    --signer-workflow runsecure/hkdfguard-dotnet/.github/workflows/release.yml \
    --source-ref refs/heads/main
```

`--repo` alone would accept an attestation made by any workflow in the repository, run from any
branch. `--signer-workflow` and `--source-ref` pin it to the release workflow on `main`. Add
`--source-digest <commit>` to pin it to the commit the version's tag points at. (Versions up to
0.9.2 were released from their tag: use `--source-ref refs/tags/v<version>` for those.)

The attestation covers the `.nupkg` as the release workflow made it, which is the file attached to
the GitHub Release. nuget.org adds its repository signature (`.signature.p7s`) to the package it
serves, so a package downloaded from nuget.org has a different digest and fails the check above.
For one from nuget.org, verify the assembly inside it, which is attested too and which nuget.org
doesn't change:

```bash
gh attestation verify pkg/lib/net10.0/HkdfGuard.DataEncryptionKey.dll \
    --repo runsecure/hkdfguard-dotnet \
    --signer-workflow runsecure/hkdfguard-dotnet/.github/workflows/release.yml \
    --source-ref refs/heads/main
```

Attestations need a public repository, or GitHub Enterprise Cloud for a private one.

The version's tag is signed by the release workflow's own identity, through Sigstore. GitHub may
label it "Unverified", because it doesn't check Sigstore signatures. Check it with
[gitsign](https://github.com/sigstore/gitsign):

```bash
gitsign verify-tag v1.0.0 \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity https://github.com/runsecure/hkdfguard-dotnet/.github/workflows/release.yml@refs/heads/main
```

`dotnet nuget verify --all <package>.nupkg` reports a package downloaded from nuget.org as
repository-signed by nuget.org. A package taken from a GitHub Release is unsigned at the NuGet
level, as described above.

## License

HkdfGuard is licensed under the [Mozilla Public License 2.0](LICENSE) (MPL-2.0), and every NuGet
package declares `MPL-2.0` as its license. The MPL applies file by file: you can combine these
libraries with code under other licenses, including proprietary code, but changes you make to
HkdfGuard's own source files must be made available under the MPL 2.0 when you distribute them.
