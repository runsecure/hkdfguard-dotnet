# Specification: native-only key handling in .NET, version 1

**Status:** Draft for review · **Date:** 2026-12-16, revised 2026-12-19 (the native source as of
`hkdfguard-native-linux` `b3f5cfc`, 2026-12-18: key file roots and status -40, the budget
registry's 2^16 rule; early rotation, order of work, §17)
**Builds on**, in `hkdfguard-native-linux` (the canonical native repository):
[ADR-0003](../../../hkdfguard-native-linux/docs/adr/0003-native-aead-sessions.md) and
[aead-sessions-v1](../../../hkdfguard-native-linux/docs/specs/aead-sessions-v1.md) (native encrypt
and decrypt; "native §n" below), [ADR-0004](../../../hkdfguard-native-linux/docs/adr/0004-signed-ml-kem-dek-delivery.md)
(DEK delivery to the host), and `hkdfguard_wrap_secret` / `hkdfguard protect` in
`include/hkdfguard.h`.
**Replaces:** the draft `native-crypto-provider-v1.md` (never merged).

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in RFC 2119.

---

## 1. Purpose and scope

Three things have changed in the native libraries:

1. **They encrypt and decrypt.** `hkdfguard_encrypt` / `hkdfguard_decrypt` reveal a key file's DEK
   into protected native memory, cache it, re-check it against the KEK on a timer, and do the
   AEAD. The DEK never reaches the caller (ADR-0003).
2. **Every DEK is delivered to the host's native library.** A DEK from any source, including the
   AWS, Google, Azure and HashiCorp pipelines, reaches the host through `hkdfguard wrap`, either in
   plaintext or in a signed ML-KEM envelope (ADR-0004). It becomes a native key file. No .NET
   process unwraps a DEK through a cloud KMS any more.
3. **They protect small secrets (Linux only).** `hkdfguard protect` wraps a password (1–256
   bytes) under the service's KEK, bound to a secret name, into a file that
   `hkdfguard_open_secret_file` and `hkdfguard_unwrap_secret` read back. It exists for certificate
   files' passwords; on macOS and Windows a certificate lives in the keychain or the certificate
   store, which need no password, so those libraries have no `protect` and no secret functions.

All three libraries (Linux, macOS, Windows) add these with one aligned C ABI: the same
functions, constants, status codes and buffer rules. Linux ships them in 0.9.4; macOS and
Windows are nearly complete. Nothing in this spec is platform-specific above the loaders.

So in .NET:

- every `IKeyWrapper`, and every `KeyWrapping` package, is removed (§4);
- one new package, `HkdfGuard.Native.Interop`, owns all native library integration and keeps
  every load protection `HkdfGuard.KeyWrapping.V1` has today (§5);
- the runtime encrypts and decrypts through the native library (§6);
- the pipeline writers still encrypt in managed code, with AES-256-GCM as today and now
  ChaCha20-Poly1305 too (§7, §9);
- `HkdfGuard.SystemdCredentials` is removed. A certificate's password comes from a file written by
  `hkdfguard protect` (§10);
- ephemeral keys stay as plain in-memory keys (§8.4), and can instead be native: a DEK the library
  generates and wraps, whose wrapped payload the ring holds only in memory, used like a key file's
  key but with no file (ADR-0005, §8.5).

Out of scope for v1:

- a .NET implementation of `seal-dek`. The pipeline hands the DEK to the `hkdfguard` CLI, which
  seals it (§9.3).

---

## 2. The model after this change

| Stage | Where | What happens | .NET component |
|---|---|---|---|
| Pull and encrypt | Pipeline runner (no native library) | Generate a DEK in memory; read each secret from the store; encrypt it with AES-256-GCM or ChaCha20-Poly1305 under the DEK; write `enc::v<n>…` values | `HkdfGuard.Pipeline.*`, `PipelineDataProtector` (§9) |
| Deliver the DEK | Pipeline → host | The DEK goes to `hkdfguard wrap --dek-stdin` on the host, or to `hkdfguard seal-dek --dek-stdin` in the pipeline and then `wrap --dek-envelope-*` on the host | `IPipelineDataProtector.WriteDekAsync` (unchanged) |
| Protect a password | Host, at deploy | `hkdfguard protect -sn <svc> -sid <name> --secret-stdin -kf <path>` | none (CLI) |
| Run | Host, application | The ring encrypts and decrypts through the native library, by key file path; certificate passwords are read through the native library | `HkdfGuard.Native` (§6, §10) over `HkdfGuard.Native.Interop` (§5) |

A DEK exists in managed memory only in the pipeline, where it is generated and leaves only for the
host (§9.1), and in a process that uses managed ephemeral keys (§8.4). Native ephemeral keys
(§8.5), whose DEKs stay in the library, remove that second case. On a host, every other DEK exists only inside the native library.

---

## 3. Decisions

**D1. One assembly owns every native call.** `HkdfGuard.Native.Interop` holds every
`[LibraryImport]` of the HkdfGuard library, the per-platform loaders and the resolver. A
`DllImport` resolver is set once per assembly, so keeping every import in one assembly means
one resolver, registered before any native call, with no path to an unverified load (§5.1).

**D2. The interop package has a small public API.** Other packages call the library through
public, managed methods that take spans and return a status (§5.3). The loaders, resolver,
WinTrust, ELF reader and raw P/Invokes stay internal. No `InternalsVisibleTo` crosses a package
boundary, so packages may version independently.

**D3. No key wrapping in .NET.** `IKeyWrapper`, `NativeHkdfKeyWrapperV1`, every cloud KMS wrapper,
and the bindings to `hkdfguard_wrap_dek`, `hkdfguard_unwrap_dek`,
`hkdfguard_generate_and_wrap_dek` and `hkdfguard_open_file` are removed. A DEK reaches the host
through the CLI (ADR-0004) and is used only inside the native library.

**D4. A key file is identified by (service, absolute path).** The native session is keyed by the
caller's identity, the service and the path *as spelled* (native §5.1). `KeyRingBuilder`
resolves each path once with `Path.GetFullPath`, so every call uses one spelling.

**D5. The native policy alone governs refresh.** The refresh interval, failure limit and
fail-open come from the machine policy (native §9). `WithKeyRefreshInterval`,
`WithMaxRefreshFailures`, `WithFailOpenOnRefreshFailure` and their options are removed.

**D6. The value format doesn't change.** Values stay `enc::v<n>::<base64>`, for both algorithms.
Nothing in the stored output says which algorithm made it, as native §3.1 already has it.

**D6a. A ciphertext is held in its value form, everywhere.** Inside .NET, a ciphertext is the
native value: the canonical base64 of `nonce ‖ ciphertext ‖ tag`, as ASCII bytes (§8.1). Every
provider produces and consumes that form, so the library's output goes into `enc::v<n>::` as it
is, and a parsed value goes back to the library as it is. There is no raw-bytes path and no
second, optional one: .NET does no base64 work on a host's encrypt or decrypt.

**D7. The algorithm belongs to the key.** Each data encryption key is built with one algorithm,
which it uses for every encrypt and every decrypt. `KeyRingBuilder.WithAlgorithm` sets the ring's
default (AES-256-GCM unless set), and `WithKeyFile` and `WithEphemeralKey` can override it per
key (§8.3). A value's key version therefore decides its algorithm. Switching algorithms means a
new key version with a new DEK, which is how a key is rotated anyway.

**D8. ChaCha20-Poly1305 is keyed by the native library's derived key everywhere.** Managed code
derives `K_chacha` from the DEK exactly as native §3.2 does, with .NET's
`SP800108HmacCounterKdf`. A value from a pipeline decrypts on the host, and a value from the host
decrypts in any managed implementation of the same rule.

**D9. The pipeline stays managed.** Pipeline runners have no native library, TPM or policy. The
pipeline generates the DEK, encrypts with it in .NET, and hands the raw DEK, never `K_chacha`,
to the CLI.

**D10. Each check runs once, before native code.** Sizes, lengths, names and disposal are
checked in .NET first, so a caller mistake never reaches the library, uses encryption budget, or
opens a session.

**D11. Same exceptions as today for the same failures.** Code that catches
`CryptographicException`, `AuthenticationTagMismatchException`,
`EncryptionLimitReachedException`, `ArgumentException` or `ObjectDisposedException` around
encrypt and decrypt today catches the same things (§11).

**D12. Certificate passwords come from `hkdfguard protect` files, on Linux.** `NativeSecretSource`,
an `IProtectedReadOnlyCache`, replaces `SystemdCredentialSource` for `CertificateOptionsLoader`
(§10). On macOS and Windows the certificate comes from the keychain or the certificate store
(`CertificateOptions.MacOS` / `.Windows`), and `NativeSecretSource` can't be constructed.

**D13. Only the native library reads a key file.** .NET handles a key file's path as a string
and nothing more. No .NET code opens, reads, stats, watches, checks the trust of, or tests the
existence of a key file, in any package. The library does all of that on every open and refresh
(native §5), and reports every problem with the file as a status (§11). That includes where a
key file may be: the library opens one only if its folder, every symlink resolved, lies beneath
a folder the policy allows, and refuses any other with `FileOutsideRoots` (-40) without opening
it. Linux: `[key_files] roots`, by default `/etc/hkdfguard/keys` and `/var/lib/hkdfguard/keys`.
macOS: `KeyFileRoots`, by default `/Library/Application Support/HkdfGuard/keys`, and also
`~/.hkdfguard` in development mode (no policy installed). Windows: `KeyRootPaths`, by default
`%SystemDrive%\HkdfGuardKeys`. .NET does not check the roots, resolve the path's links, or warn about a path
outside them; it passes `Path.GetFullPath(path)` and reports the library's answer. The three
kinds of file on a host, and who reads each:

| File | Holds | Read by |
|---|---|---|
| Key file | A wrapped DEK, from `hkdfguard wrap` | The native library only |
| Protected-secret file | A wrapped password, from `hkdfguard protect` | The native library, through `hkdfguard_open_secret_file` (§10) |
| Secrets file | `enc::v<n>::` values: one per file for `FilePerSecretCache`, or a JSON document for `JsonSecretsFileReadOnlyCache` | .NET, as today, with `KeyFileTrust` / `TrustedFile`; each value is decrypted through the ring, and so the native library |

---

## 4. What is removed

| Item | Fate |
|---|---|
| `src/HkdfGuard.KeyWrapping.AwsKms`, `.AzureKeyVault`, `.GoogleKms`, `.HashiCorpVault` and their test projects | Deleted |
| `src/HkdfGuard.KeyWrapping.V1` and its tests | Interop and loaders moved to `HkdfGuard.Native.Interop` (§5); `NativeHkdfKeyWrapperV1` deleted; loader tests moved with the loaders |
| `src/HkdfGuard.SystemdCredentials` and its tests | Deleted; replaced by `NativeSecretSource` (§10) |
| `IKeyWrapper`, `WrappedKeyLimits`, `RefreshFailurePolicy` (Abstractions) | Deleted |
| `TrustedKeyFile` (SecureFile) | Deleted; only the cloud wrappers used it. `KeyFileTrust` and `TrustedFile` stay, for secrets files and certificates, and are never applied to a key file (D13). The docs for `KeyFileTrust` say which files it is for |
| `AesGcmCryptoProvider`, `AesGcmCryptoProviderFactory` and their refresh loop | Deleted; replaced by `NativeCryptoProvider` and the in-memory provider (§8.4) |
| Every `FakeKeyWrapper` / `TestKekWrapper` test helper | Replaced by a fake `ICryptoProviderFactory` |
| Key file age in .NET: `KeyRingBuilder.WithKeyFileMaxAgeDays` and `KeyFileMaxAgeDays`, `DefaultKeyFileMaxAgeDays`, `MinKeyFileMaxAgeDays`, `MaxKeyFileMaxAgeDays`; `HkdfGuardOptions.KeyFileMaxAgeDays` and its validation and `ApplyTo` line; `EncryptionDeadline`; `DataEncryptionKey`'s deadline constructor parameter and `Deadline`; the `KeyFileAgeWarning` (event 11) and `KeyFileExpired` (event 12) log messages | Deleted; key age is the native policy's `[payloads]` limits, measured from the DEK's authenticated creation time (§8.3). Event IDs 11 and 12 are not reused. The XML documentation that cites the setting (`EncryptionLimitReachedException`, `DataEncryptionKey`, `HkdfGuardOptions.EphemeralKeyRetentionHours`) is reworded |
| `NativeKeyWrapperBenchmarks` | Deleted; `NativeCryptoProviderBenchmarks` added (§14.5) |
| `docs/how-to/use-aws-kms.md`, `use-azure-key-vault.md`, `use-google-kms.md`, `use-hashicorp-vault-transit.md` and the four `run-*-integration-tests.md` | Deleted; replaced by a how-to on delivering a DEK (§15) |
| `scripts/provision-vault-transit-test-key.sh` | Deleted |
| `HkdfGuard.sln` entries for all of the above | Removed |

`HkdfGuard.Integration.HashiCorpVault` stays: the Vault cache and pipeline writer use it. Its
transit endpoints were used only by the deleted wrapper; trimming them is optional and not part
of this spec.

`HkdfGuard.CryptoProvider.AesGcm256` is renamed **`HkdfGuard.CryptoProvider.Managed`**: it now
holds both managed ciphers, the pipeline protector and the in-memory provider, none of which
touches native code.

---

## 5. `HkdfGuard.Native.Interop`

### 5.1 Load protections (normative)

Every protection the `HkdfGuard.KeyWrapping.V1` loaders implement today MUST be kept, moved
unchanged in behaviour, with its tests. Each class's documentation states the full rule. In
summary:

**All platforms**

- The resolver is registered before any native call, idempotently, and a failed verification
  throws. There is never a fallback to the runtime's default search, and no override
  (`NativeLibraryResolver`, `RegistrationGate`).
- The system libraries the checks themselves call are loaded by name from where the system
  keeps them, never from the application directory (`SystemLibraryPath`).
- The library is resolved once per process (`NativeHost`).

**Linux** (`LinuxNativeLibraryLoader`, `ElfDependencies`, `LinuxNative`)

- Location: the package's install path only (Debian multiarch, else `/usr/lib64`). Only
  "nothing is there" moves on; a path that can't be examined is refused.
- Path integrity: every directory, every symlink followed component by component, and the file
  are root-owned and not group- or other-writable.
- Version: 0.9.4 or later, read before loading. The library's ELF version note decides if it has one
  (owner `HKDFGuard`, type 1, the version as text; every release from 0.9.5 on). Malformed notes, two
  version notes, and a version that can't be read are refused. Without a note, the version is that of
  the installed `libhkdfguard1` package in dpkg's status database, else of the package that owns the
  file by `/usr/bin/rpm`. No record, or one of 0.9.5 or later, is refused.
- Environment: every `LD_LIBRARY_PATH` directory and every path-named `LD_PRELOAD` / `LD_AUDIT`
  object passes the same checks, in both the start-up environment (`/proc/self/environ`) and the
  current one. Relative, empty and `$ORIGIN` entries are refused.
- Before `dlopen`: the process's own dynamic linker (its `PT_INTERP`, itself path-checked), in
  list mode, reports where every dependency would come from, and each must pass.
- After `dlopen`: `dladdr` places the export in the verified file, and every `DT_NEEDED`
  object in the closure is bound to a file that passes. Otherwise unload and refuse.
- libc imports omit `AssemblyDirectory`, and the resolver answers for `libc.so.6` itself.

**macOS** (`MacOsNativeLibraryLoader`, `MacOsNative`)

- The system install wins whenever it exists; the per-user install is used only when there is
  none and `HkdfGuardNative.AllowMacUserInstall()` was called before the library loaded, and is
  otherwise refused. Home comes from `getpwuid_r`, never `HOME`. A failed or unexaminable system install
  never falls back.
- No symlinks on the path; ownership and writability rules, with the stated exception for
  root-owned system directories.
- The code signature satisfies the pinned code requirement.
- `LC_ID_DYLIB` version ≥ `MinimumLibraryVersion`; universal (fat) files refused.
- `DYLD_LIBRARY_PATH` shadowing of the library or its dependencies is refused before `dlopen`,
  and `dladdr` must report the verified file after it.
- The file and its directories are snapshotted (device, inode, size, mtime, ctime), and compared
  before and after `dlopen`, with the signature checked again afterwards.

**Windows** (`WindowsNativeLibraryLoader`, `WinTrust`, `WindowsRevocationPolicy`)

- Path from the Program Files known folder (registry), never the environment variable.
- No reparse points on the path; every component owned and writable only by SYSTEM,
  Administrators or TrustedInstaller; the drive root held to the stated rename rule.
- Authenticode valid, issued to the pinned publisher under the pinned Artifact Signing profile
  EKU, chaining to the pinned root.
- PE header: a DLL for this process's architecture.
- Version resource ≥ `MinimumLibraryVersion`.
- Revocation checked last, refusing only on a definite revocation.
- Dependencies from System32 only; the mapped module must be the verified file.

The loaders' XML documentation explains *why* in terms of DEKs being unwrapped in-process. That
rationale changes (the library now holds every DEK and receives every plaintext), and the
documentation MUST be updated to say so. The checks don't change.

### 5.2 Versions and capabilities

- **0.9.4 is the minimum on every platform.** It is the first release, on Linux, macOS and
  Windows alike, with native encrypt and decrypt, wrapped-key sessions, protected secrets and the
  current wrapped-payload format, and it ships with this pre-release. On Windows and macOS
  `MinimumLibraryVersion` is 0.9.4 (`new Version(0, 9, 4)`; Mach-O `0x0000_0904`), and the loader
  refuses anything older before loading it. Linux libraries carry no version the loader can
  read, so there the export probe below is the check.
- At first load, the library records which function groups it exports, with
  `NativeLibrary.TryGetExport` on the verified handle. That is Linux's only version signal; on
  Windows and macOS it backs up the version check. Because the ABI is the same everywhere, a
  missing group on a library that passed the version check means a broken install, and the
  message says so.
  - `Aead`: `hkdfguard_encrypt` and `hkdfguard_decrypt`.
  - `Secrets`: `hkdfguard_open_secret_file` and `hkdfguard_unwrap_secret`.
  - `Hardening`: `hkdfguard_harden_process_with_flags`.
  - `Wrapped`: `hkdfguard_encrypt_wrapped`, `hkdfguard_decrypt_wrapped` and
    `hkdfguard_wrapped_key_release` (ADR-0005), with `hkdfguard_generate_and_wrap_dek`. Only
    native ephemeral keys need it (§8.5).

  Every 0.9.4 library exports `Aead`, `Hardening` and `Wrapped`; the Linux library also exports
  `Secrets`, which macOS and Windows never do (protected secrets are Linux only, D12). So a
  missing group means an older or broken install, except `Secrets` off Linux. Calls into a
  missing group return `NotSupported`; only the features that need it fail. Their message says
  to install 0.9.4 or later, except `NativeSecretSource` off Linux, which names the OS
  certificate stores instead.
- A call into a group the library lacks returns `NativeStatus.NotSupported` without calling
  native code. The higher-level packages turn that into `PlatformNotSupportedException`, naming
  the library path, its version where known, and what is needed.

Native status: Linux, macOS and Windows all release these functions as 0.9.4, with the same
ABI, deployed with this pre-release (§16).

ADR-0005 (`Wrapped`) is accepted, and Linux 0.9.4 implements it: the 0.9.4-1 package
(`libhkdfguard1`, built 2026-12-16) exports all four `Wrapped` functions and
`hkdfguard_rewrap_dek`, 20 functions in all, and is the reference build for this spec. The
same release changes the wrapped-payload format in place (ADR-0005 decision 11): every payload
now records when its DEK was created, so payloads grow by 8 bytes (`HKDFGUARD_WRAPPED_MAX_LEN`
284, `HKDFGUARD_SECRET_WRAPPED_MAX_LEN` 510), and key files and protected-secret files written by earlier
builds must be wrapped again. Such a file is 8 bytes shorter than its header now declares, so
the reference build refuses it with `FileTooShort` before parsing it (an old payload held in
memory fails with `PayloadMalformed`). Linux
development builds made before that change also report 0.9.4 but lack `Wrapped`; the export
probe tells them apart, and none of them was released. The messages for `FileTooShort`,
`FileMalformed` and `PayloadMalformed` add: "a file written by an hkdfguard build before 0.9.4's
payload change must be wrapped again".

The 2026-12-18 source (`b3f5cfc`), still 0.9.4-1, changes behaviour without changing an export
or the version:

- **Key file roots.** Key files, protected-secret files and sessions are read only beneath the
  policy's `[key_files] roots` (D13), with status -40 `FILE_OUTSIDE_ROOTS` otherwise. The
  packages create `/etc/hkdfguard/keys` and `/var/lib/hkdfguard/keys`, `root:root 0755`. A build
  without roots refuses a policy that has the `[key_files]` table (`PolicyInvalid`). The macOS
  and Windows libraries enforce roots too (`KeyFileRoots`; `KeyRootPaths`), with the defaults in
  D13, and return -40 the same way.
- **The encryption-budget registry** keeps a key's count past the end of its last session only
  once it has reached 2^16 (native §8, amended).
- **Age limits** read by a refresh apply even when that refresh fails; `hkdfguard rewrap` gains
  `--fingerprint` and a no-op rule; delivery refuses an envelope older than the newest accepted
  one (dek-delivery §5.3).

.NET needs no way to tell these builds apart: the first two are the library's decisions,
reported through statuses .NET maps whichever build answers (§11), and the rest are host-side.

### 5.3 Public API

```csharp
namespace HkdfGuard.Native.Interop;

/// Every HKDFGUARD_OK / HKDFGUARD_ERR_* code, by the shared header's numbers, plus NotSupported.
public enum NativeStatus
{
    Ok = 0, InvalidArgument = -1, BufferTooSmall = -2, /* … every code in hkdfguard.h …, */
    FileUntrusted = -39,
    FileOutsideRoots = -40,   // the key file is not beneath a key file root of the policy (D13)
    SessionSuspended = -112, SessionLimitReached = -113, EncryptionLimitReached = -114,
    AlgorithmUnsupported = -115, CiphertextMalformed = -116, CiphertextAuthFailed = -117,
    MemoryProtectionFailed = -118,
    KeyRotationRequired = -119, PayloadExpired = -120,   // ADR-0005 decision 11
    NotSupported = int.MinValue,   // .NET only: this library lacks the function group
}

[Flags] public enum NativeCapabilities { None = 0, Aead = 1, Secrets = 2, Hardening = 4, Wrapped = 8 }

public static class HkdfGuardNative
{
    // Constants from the header.
    public const int AeadOverhead = 28;
    public const int AeadMaxPlaintextLength = 1_610_612_705;
    public const int SecretMaxLength = 256;
    public const int SecretNameMaxLength = 64;
    public const int SecretWrappedMaxLength = 510;
    public const int WrappedMaxLength = 284;
    public static int AeadValueLength(int plaintextLength);   // 4 * ((n + 28 + 2) / 3), no NUL

    /// Loads and verifies the library (§5.1) on first use; throws as the loaders do today.
    public static NativeCapabilities Capabilities { get; }
    public static string LibraryPath { get; }
    public static Version? LibraryVersion { get; }            // null on Linux

    /// hkdfguard_encrypt. `value` receives the base64 value as ASCII bytes plus a NUL; on Ok,
    /// `written` is the character count without the NUL.
    public static NativeStatus Encrypt(string service, string keyFilePath, AeadAlgorithm algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> plaintext, Span<byte> value, out int written);

    /// hkdfguard_decrypt. `value` is the base64 value as ASCII bytes, no NUL.
    public static NativeStatus Decrypt(string service, string keyFilePath, AeadAlgorithm algorithm,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> value, Span<byte> plaintext, out int written);

    /// hkdfguard_generate_and_wrap_dek. `payload` should be WrappedMaxLength bytes. The DEK
    /// never crosses the ABI; the payload is not secret.
    public static NativeStatus GenerateAndWrapDek(string service, Span<byte> payload, out int written);

    /// hkdfguard_encrypt_wrapped: Encrypt with the DEK in `payload` (§8.5).
    public static NativeStatus EncryptWrapped(string service, ReadOnlySpan<byte> payload,
        AeadAlgorithm algorithm, ReadOnlySpan<byte> aad, ReadOnlySpan<byte> plaintext,
        Span<byte> value, out int written);

    /// hkdfguard_decrypt_wrapped: Decrypt with the DEK in `payload`.
    public static NativeStatus DecryptWrapped(string service, ReadOnlySpan<byte> payload,
        AeadAlgorithm algorithm, ReadOnlySpan<byte> aad, ReadOnlySpan<byte> value,
        Span<byte> plaintext, out int written);

    /// hkdfguard_wrapped_key_release: ends this identity's session for the payload now.
    public static NativeStatus ReleaseWrappedKey(string service, ReadOnlySpan<byte> payload);

    /// hkdfguard_open_secret_file.
    public static NativeStatus OpenSecretFile(string path, Span<byte> wrapped, out int written);

    /// hkdfguard_unwrap_secret. `secret` must be at least SecretMaxLength bytes.
    public static NativeStatus UnwrapSecret(string service, string secretName,
        ReadOnlySpan<byte> wrapped, Span<byte> secret, out int written);

    /// What a status means, with the platform's own advice where it has one (today's DescribeStatus).
    public static string? Describe(NativeStatus status);
}

public static class NativeProcessHardening { /* moved unchanged from KeyWrapping.V1 */ }
```

Rules for every method:

- Arguments the header calls invalid (a null or NUL-containing string, a negative length) are
  refused in .NET with `ArgumentException` before the call.
- The capacity passed is the span's length, and `written` is copied back. A `written` outside
  `0..span.Length` on `Ok` is a broken native contract. The method zeroes the output span and
  throws `CryptographicException`, as `IsWrittenWithinCapacity` does today.
- No method allocates a managed copy of plaintext or a secret. Callers own those buffers.
- `AeadAlgorithm` is defined in `HkdfGuard.Abstractions` (§7.1), which this package references.

---

## 6. `HkdfGuard.Native`: the runtime

A new package over `HkdfGuard.Native.Interop` holds the runtime's crypto provider and the
certificate password source (§10).

### 6.1 `NativeCryptoProviderFactory`

```csharp
namespace HkdfGuard.Native;

public sealed class NativeCryptoProviderFactory(ILogger<NativeCryptoProvider>? logger = null)
    : ICryptoProviderFactory
{
    /// Opens the key file's native session (§6.2) and returns a provider bound to it.
    public ValueTask<ICryptoProvider> OpenKeyFileAsync(string serviceName, string keyFilePath,
        AeadAlgorithm algorithm, CancellationToken cancellationToken = default);

    /// A new native ephemeral key (§8.5): a DEK the library generates and wraps, held as its
    /// payload in memory only, probed as §6.2 probes a key file.
    public ValueTask<ICryptoProvider> CreateNativeEphemeralAsync(string serviceName,
        AeadAlgorithm algorithm, CancellationToken cancellationToken = default);

    /// A managed in-memory key: delegates to HkdfGuard.CryptoProvider.Managed (§8.4).
    public ICryptoProvider CreateEphemeral(AeadAlgorithm algorithm);
}
```

`OpenKeyFileAsync`:

- validates `serviceName` with `ServiceNames.ThrowIfInvalid`, and `algorithm` as a defined
  `AeadAlgorithm` (`ArgumentOutOfRangeException`);
- refuses a `keyFilePath` that is null, empty, contains NUL, or is not fully qualified
  (`ArgumentException`);
- throws `PlatformNotSupportedException` if `Capabilities` lacks `Aead`;
- checks `cancellationToken` before the native call, which itself can't be cancelled;
- never touches the file itself (D13). A missing, unreadable or untrusted key file, or one
  outside the policy's key file roots, is reported by the probe (§6.2), through §11.

### 6.2 Opening a session

The factory encrypts an empty plaintext under the key's algorithm and the AAD
`"HkdfGuard.Native:open"`, and discards the value. That runs every check a first call runs (key
file trust, KEK access, policy, memory locking, and the algorithm's availability), so a bad key
file fails `BuildAsync`, not the first `Encrypt`. It uses one unit of that algorithm's
encryption budget out of 2^31.

### 6.3 `NativeCryptoProvider`

```csharp
public sealed class NativeCryptoProvider : ICryptoProvider
{
    public string ServiceName { get; }
    public string KeyFilePath { get; }
    // ICryptoProvider (§8.1), including Algorithm, fixed at creation; no public constructor.
}
```

Every native call passes the provider's `Algorithm`.

**Encrypt(plaintext, aad, value).** The plaintext MUST be zeroed before this returns or
throws, on every path, including the ones that never reach native code.

1. Disposed → `ObjectDisposedException`.
2. `plaintext.Length > AeadMaxPlaintextLength` → `ArgumentException`.
3. `value.Length < GetValueBufferLength(n)` → `ArgumentException("Value buffer too small.")`.
4. `HkdfGuardNative.Encrypt` straight into `value`, then zero `plaintext` in a `finally`.
5. Not `Ok` → §11.
6. `written` MUST equal `AeadValueLength(n)`; otherwise zero `value` and throw
   `CryptographicException`. The library's NUL, at `value[written]`, is not part of the value.

**Decrypt(value, aad, result).** `value` is never modified.

1. Disposed → `ObjectDisposedException`.
2. `value.Length` not a multiple of 4, or below `AeadValueLength(0)` (40) →
   `ArgumentException("Value malformed.")`. The format provider has already refused anything
   that isn't canonical base64 (§8.3), so this is a backstop.
3. `result.Length < GetMaxPlaintextLength(value.Length)` → `ArgumentException("Result buffer
   too small.")`.
4. `HkdfGuardNative.Decrypt` from `value` straight into `result`. The library zeroes `result` on
   failure.
5. Not `Ok` → §11. On `Ok`, `written` MUST be at most `GetMaxPlaintextLength(value.Length)`;
   otherwise zero `result` and throw `CryptographicException`.

No step rents a buffer, copies the value, or encodes or decodes base64.

**Sizes** (§8.1), for both algorithms: `GetValueBufferLength(n) = AeadValueLength(n) + 1`, the
one byte being room for the library's NUL; `GetMaxPlaintextLength(m) = max(0, m / 4 * 3 − 28)`.

**Dispose.** Marks the provider disposed; later calls throw `ObjectDisposedException`, with the
plaintext zeroed. It is idempotent and never blocks. It releases nothing native, by design: the
key lives in the native library's protected memory, and that library owns its cleanup. It wipes
the session after `idle_seconds` without a call (default 900 s), when the key file changes, when
refreshes fail closed, and at process exit (native §5.5). .NET adds no call to end a session.

**Blocking.** A call that has to reopen the session (after an idle eviction or a key file change)
does the full open on the calling thread, which for a TPM takes tens to hundreds of
milliseconds; concurrent callers wait for it. Every other call is in-memory AEAD.

**Thread safety.** Stateless apart from the disposed flag and the logging state of §12, so safe
for concurrent use.

---

## 7. Algorithms and the value format

### 7.1 `AeadAlgorithm` (new, `HkdfGuard.Abstractions`)

```csharp
public enum AeadAlgorithm
{
    Aes256Gcm = 1,          // HKDFGUARD_AEAD_AES_256_GCM; keyed by the DEK
    ChaCha20Poly1305 = 2,   // HKDFGUARD_AEAD_CHACHA20_POLY1305; keyed by K_chacha (§7.3)
}
```

The values are the native constants, so the interop passes them through unchanged.

### 7.2 One DEK, one algorithm

A DEK is used with exactly one algorithm, for its whole life, everywhere:

- **The value.** It stays `enc::v<n>::<base64>`, with `<base64>` = `nonce(12) ‖ ciphertext ‖
  tag(16)` (native §3.1), for both algorithms, byte for byte as today. The key version names
  the DEK, and the DEK's algorithm decides the rest.
- **A ring.** Each version holds one key with one algorithm (§8.3). `BuildAsync` refuses the same
  key file (by full path) at two versions, since that would put one DEK under two version numbers
  and, possibly, two algorithms.
- **A process.** `NativeCryptoProviderFactory` keeps a process-wide map from (service, full key
  file path) to algorithm. Opening a key file that some ring in the process already opened under
  the other algorithm throws `InvalidOperationException`, naming both. The entry lasts for the
  life of the process, outliving the provider and the ring: a DEK's algorithm never changes,
  whatever the native library remembers. (The native budget count is a separate matter, which
  the library keeps past a session's end only once it has reached 2^16, native §8.)
- **The pipeline.** A `PipelineDataProtector` has one algorithm, fixed at construction, for the
  one DEK it generates (§9.1). The DEK is never reused by another run or protector, so the
  algorithm the run emits with its key file (§9.3) is the only one that DEK has ever had.
- **Across processes and hosts** nothing can check it at run time: the key file holds no
  algorithm, and the native library will use a DEK with either. What makes it hold is that a DEK
  has one producer, a single pipeline run, which delivers the key file and its algorithm together
  (§9.1, §9.3). The docs MUST say that every consumer of a key file configures the algorithm that
  came with it.

A key configured with the wrong algorithm never decrypts anything wrongly: every value fails
authentication. The `AuthenticationTagMismatchException` message names the key version and its
configured algorithm, so that cause is easy to check (§11).

### 7.3 Keys

- AES-256-GCM: the DEK itself.
- ChaCha20-Poly1305: `K_chacha`, derived as in native §3.2. In managed code:

  ```csharp
  SP800108HmacCounterKdf.DeriveBytes(dek, HashAlgorithmName.SHA256,
      label: "hkdfguard-aead-v1"u8, context: [0x02], destination: kChacha); // 32 bytes
  ```

  .NET's encoding (`[1]_32 ‖ label ‖ 0x00 ‖ context ‖ [256]_32`) is the 27-byte input native
  §3.2 specifies. A test MUST confirm it against the vectors' `chachapoly_key` before anything
  relies on it (§14.2). `K_chacha` lives in pinned memory beside the DEK and is zeroed with it.

### 7.4 Availability

- Native: both algorithms on every supported platform (native §4.6).
- Managed: `AesGcm.IsSupported` and `ChaCha20Poly1305.IsSupported` are checked when a managed
  session is created. An unsupported algorithm throws `PlatformNotSupportedException` there, not
  at the first encrypt.

---

## 8. Abstractions and the key ring

### 8.1 `ICryptoProvider`

**The value form.** A ciphertext's value is `base64(nonce(12) ‖ ciphertext ‖ tag(16))`:
standard alphabet, padded, canonical (native §3.4), as ASCII bytes with no NUL and no
whitespace. For n bytes of plaintext it is `AeadValueLength(n) = 4 * ((n + 30) / 3)` bytes. It is
exactly the text after `enc::v<n>::`, so formatting and parsing a value only copy it, widening
or narrowing each byte. Every member below takes or gives this form; none takes raw ciphertext.

```csharp
public interface ICryptoProvider : IDisposable, IAsyncDisposable
{
    /// The one algorithm this provider's key is used with; fixed when it is created.
    AeadAlgorithm Algorithm { get; }

    /// Encrypts plaintext, bound to aad, and writes its value. Zeroes plaintext before it returns
    /// or throws. Returns the value's length, AeadValueLength(plaintext.Length).
    int Encrypt(Span<byte> plaintext, ReadOnlySpan<byte> aad, Span<byte> value);

    /// Authenticates and decrypts a value bound to aad. Never modifies value. Returns the
    /// plaintext's length; on failure result is zeroed.
    int Decrypt(ReadOnlySpan<byte> value, ReadOnlySpan<byte> aad, Span<byte> result);

    /// The buffer Encrypt needs for n bytes of plaintext: AeadValueLength(n), plus any working
    /// room the provider needs (one byte, for the native NUL).
    int GetValueBufferLength(int plaintextLength);

    /// An upper bound on the plaintext in a value of m bytes: max(0, m / 4 * 3 − 28).
    int GetMaxPlaintextLength(int valueLength);
}
```

This replaces today's members: the raw-ciphertext `Encrypt` and `Decrypt`, their no-AAD
overloads (callers pass an empty `aad`, which is what those did), and
`GetEncryptedAllocationLength` / `GetDecryptedAllocationLength`. The plaintext-zeroing rule in
today's XML documentation is kept word for word.

### 8.2 `ICryptoProviderFactory`

```csharp
public interface ICryptoProviderFactory
{
    ValueTask<ICryptoProvider> OpenKeyFileAsync(string serviceName, string keyFilePath,
        AeadAlgorithm algorithm, CancellationToken cancellationToken = default);
    ValueTask<ICryptoProvider> CreateNativeEphemeralAsync(string serviceName,
        AeadAlgorithm algorithm, CancellationToken cancellationToken = default);
    ICryptoProvider CreateEphemeral(AeadAlgorithm algorithm);
}
```

`HkdfGuard.DataEncryptionKey` keeps no reference to native code. Tests use a fake factory. A
factory with no native library throws `PlatformNotSupportedException` from
`CreateNativeEphemeralAsync`.

### 8.3 Keys, values and the ring

Every layer above the provider moves to the value form (D6a). None of them learns the
algorithm, which they reach only through the key a version resolves to.

- **`IDataEncryptionKey`** gains `AeadAlgorithm Algorithm { get; }`, its provider's.
  - `byte[] Encrypt(Span<byte> plaintext, ReadOnlySpan<byte> aad)` returns the value, sized
    exactly. `Encrypt(Span<byte>)` stays, as an empty AAD.
  - New: `int Encrypt(Span<byte> plaintext, ReadOnlySpan<byte> aad, Span<byte> value)` and
    `int GetValueBufferLength(int plaintextLength)`, for callers that format from a buffer.
  - `Decrypt(ReadOnlySpan<byte> value, …)` takes a value. The parameter is renamed from
    `ciphertext`.
  - Values written through `IDataProtector`, the caches and the pipeline are unaffected.
  - `DataEncryptionKey` loses its age deadline (§4). Its only constructor takes the provider.
- **`KeyTrackingValue.Value`** holds the value. Entries held by `ProtectedCacheBase`,
  `FilePerSecretCache`, `JsonSecretsFileReadOnlyCache` and `RemoteSecretCache` are therefore
  about a third larger in memory than today. Their `TryGetMaxDecryptedLength` and
  `GetMaxDecryptedLengthAsync` use `GetMaxPlaintextLength(entry.Value.Length)`, the same bound
  as today.
- **`IEncryptedFormatProvider`**:
  - `string Format(int keyVersion, ReadOnlySpan<byte> value)` replaces
    `Format(KeyTrackingValue)`. `DefaultFormatProvider` checks the length limit, then widens the
    bytes into the string after `enc::v<n>::`. It doesn't validate the value it is handed:
    providers produce only canonical values.
  - `Parse` still returns a `KeyTrackingValue`. `DefaultFormatProvider` validates the base64
    segment as today, and adds native §3.4's canonical rule (padding present, unused trailing
    bits zero), so every value the library would call malformed throws `FormatException` here,
    as malformed values do today. It then narrows the segment into `Value`, with no decode.
  - `GetMaxDecryptedLength` and `HasFormatMarker` keep their meaning. The bound is now
    `segment.Length / 4 * 3 − 28` (never negative), no looser than today's in practice.
- **`DataProtector`** encrypts with the span overload into a buffer from `ArrayPool<byte>`
  (stack-allocated when small), formats from that buffer, and clears it. Decrypt is `Parse`,
  then `key.Decrypt(value.Value, …)`.

`KeyRingBuilder`:

| Kept | Removed | Added |
|---|---|---|
| `WithServiceName` (now required when any key file is registered), `WithKeyFile`, `WithEphemeralKey` and its rotation and retention settings, `WithLogger`, `WithFormatProvider`, `WithCryptoProviderFactory` | `WithKeyWrapper`, `WithKeyRefreshInterval`, `WithMaxRefreshFailures`, `WithFailOpenOnRefreshFailure`, `WithKeyFileMaxAgeDays`, the properties and constants behind them | `WithAlgorithm(AeadAlgorithm)`: the ring's default, `Aes256Gcm` unless set. `WithKeyFile(version, path, AeadAlgorithm? algorithm = null)` and `WithEphemeralKey(version, AeadAlgorithm? algorithm = null)`: null takes the ring's default. `WithEphemeralKeyStorage(EphemeralKeyStorage)`: `Managed` (the default) or `Native` (§8.5) |

Each key's algorithm is resolved once, at `BuildAsync`, and never changes. A scheduled ephemeral
rotation creates its key with the ring's default.

**Early rotation (new).** Today the ring rotates only on its timer; a key that can no longer
encrypt just throws until the next interval. With native ephemeral keys an age limit can stop
the current key long before that (§8.5), so the ring gains an early rotation:

- **Trigger.** An `Encrypt` on the ring's *current* version fails with
  `EncryptionLimitReachedException` (from `EncryptionLimitReached` or `KeyRotationRequired`,
  §11, or a managed key's `EncryptionBudget`), and that version is ephemeral, of either storage.
  `DataEncryptionKey` reports it to its ring through an internal callback; nothing else does.
- **The failing call.** It still throws `EncryptionLimitReachedException`. It does not wait for
  the rotation or retry on the new key: creating a native ephemeral key is a KEK operation (tens
  to hundreds of milliseconds on a TPM) that MUST NOT run inside a caller's `Encrypt`. Callers
  that retry after a short delay find the new key current.
- **The rotation.** The ring starts one rotation on the thread pool, the same
  `RotateEphemeralKeyAsync` the timer runs, with the same key creation, retention and logging.
  Reports are merged: while one early rotation runs, further reports are ignored, and a new early
  rotation starts at most once per minute (`EarlyRotationMinimumGap`, internal, settable by
  tests). A report about a version that is no longer current is ignored.
- **Failure.** As a scheduled rotation's: the current key stays, the failure is logged
  (`EphemeralKeyRotationFailed`), and the next report or interval tries again.
- **The timer** is not reset: scheduled rotations keep their cadence.
- **Key files never rotate.** A key file's `EncryptionLimitReachedException` only throws; the
  remedy is a new key file at a higher version (§12).
- **A ring without rotation** (`WithoutEphemeralKeyRotation`) still rotates early: the alternative
  is a ring that can't encrypt until restart.

**Key age.** .NET no longer limits a key file's age. A file's last write time stopped meaning
the DEK's age once `hkdfguard rewrap` could rewrite a file without changing its DEK (ADR-0005
decision 12). The native policy's `[payloads] encrypt_max_age_seconds` and `max_age_seconds`
replace it, measured from the DEK's authenticated creation time, for key files and native
ephemeral keys alike. They surface as `KeyRotationRequired` and `PayloadExpired` (§11, §12).
Managed ephemeral keys have no age limit, as today; rotation bounds them. A host that wants an
age limit sets `encrypt_max_age_seconds` in its policy.

`BuildAsync`, for each key file: `fullPath = Path.GetFullPath(path)`, then
`OpenKeyFileAsync(ServiceName, fullPath, algorithm)`. `Path.GetFullPath` works on the string
alone; nothing else is done with the path (D13). Today's read of the file's last write time is
removed with the age deadline. For each ephemeral version: `CreateEphemeral(algorithm)`, or
`CreateNativeEphemeralAsync(ServiceName, algorithm)` when the storage is `Native` (§8.5). Validation: a factory
is required; a service name is required if there are key files or native ephemeral keys; at least one key; no full path
at two versions (§7.2). Everything else is unchanged.

`HkdfGuardOptions`: remove `KeyRefreshInterval`, `MaxRefreshFailures`,
`FailOpenOnRefreshFailure` and `KeyFileMaxAgeDays`; add `Algorithm` (`"Aes256Gcm"` / `"ChaCha20Poly1305"`, the ring's
default). `KeyFileOptions` gains an optional `Algorithm`, and `HkdfGuardOptions` gains an
optional `EphemeralKeyStorage` (`"Managed"` / `"Native"`) for §8.5. `HkdfGuardOptionsValidator` and
`ApplyTo` follow. The DI example becomes:

```csharp
await builder.Services.AddKeyRingAsync(ring => ring
    .WithCryptoProviderFactory(new NativeCryptoProviderFactory(logger))
    .WithServiceName("com.company.orders")
    .WithKeyFile(1, "/etc/hkdfguard/keys/com.company.orders/v1.key")           // AES-256-GCM
    .WithKeyFile(2, "/etc/hkdfguard/keys/com.company.orders/v2.key", AeadAlgorithm.ChaCha20Poly1305));
```

On Linux every key file sits beneath a `[key_files]` root (D13); a folder per service inside
`/etc/hkdfguard/keys` or `/var/lib/hkdfguard/keys` needs no policy change.

### 8.4 Ephemeral keys (managed)

Decided: existing ephemeral keys stay, as plain in-memory keys, so protected in-memory caches
keep working everywhere, with or without a native library. An ephemeral key is now a random 32-byte DEK generated in pinned managed memory, with no KEK and
no refresh. It is `InMemoryCryptoProvider` in `HkdfGuard.CryptoProvider.Managed`, over the same
sessions the pipeline protector uses. It has the one algorithm it was created with, counts its budget with
`EncryptionBudget`, and zeroes the DEK and `K_chacha` on dispose. Rotation and retention work as
today, plus early rotation when the budget runs out (§8.3). Like every provider it speaks the value form (§8.1): it seals into a pinned scratch buffer
and encodes that into `value`, and on decrypt it decodes `value` (strictly, as native §3.4) into
pinned scratch before opening it. The scratch is zeroed after each call. The base64 work that
leaves the host path lives here, and in the pipeline (§9.1), where the key is managed anyway. The docs MUST say that, unlike a key file, a managed ephemeral key is protected only by the
process's memory, and point to native ephemeral keys (§8.5) where that matters. These are the default
(`EphemeralKeyStorage.Managed`), and the only kind where no native library is installed.

### 8.5 Native ephemeral keys (ADR-0005)

**What it is.** An ephemeral key whose DEK the native library generates, wraps and keeps. The
ring holds only the wrapped payload, in memory, and passes it on every call. The library reveals
the DEK into protected memory on the first call and runs a session for it exactly as for a key
file: refresh, suspension, idle eviction, the encryption budget and the age limits (ADR-0005
decisions 3, 4, 8, 11). So it behaves like a key file's key whose file is a buffer in the ring.
The DEK never crosses the ABI and is never in managed memory, unlike a managed ephemeral key
(§8.4).

**Turning it on.** `WithEphemeralKeyStorage(EphemeralKeyStorage.Native)`. It applies to every
ephemeral version of the ring, the ones registered with `WithEphemeralKey` and the ones a
scheduled rotation creates, so rotation and retention work exactly as they do for managed
ephemeral keys (§8.4). It needs `WithServiceName`, and a KEK for that service on the host.
`BuildAsync` throws `PlatformNotSupportedException` if `Capabilities` lacks `Wrapped`. It never
falls back to managed keys.

**The provider.** `NativeCryptoProvider`, with `KeyFilePath` null and an internal payload: a
pinned array of the payload's length, never exposed through a public member, never logged and
never written anywhere. The payload isn't secret, since it opens only through the service's KEK as
the same identity, but a key whose only copy is in the ring's memory is what makes it ephemeral:
values under it can't be read once the ring is gone. The docs MUST say that a copy of the payload
(from a memory dump, say) still opens while the KEK exists, and that a service whose keys must
not survive the process at all should use a KEK from the native ephemeral provider.

**Creating one.** `CreateNativeEphemeralAsync(serviceName, algorithm)`:

1. validates as `OpenKeyFileAsync` does (§6.1), with no path;
2. `GenerateAndWrapDek` into a `WrappedMaxLength` buffer, then copies the payload into the
   provider's pinned array. This is a KEK operation (tens to hundreds of milliseconds on a TPM),
   so it runs on the thread pool, never inside a caller's `Encrypt`;
3. runs the §6.2 probe through `EncryptWrapped`, which opens the session.

Failures map as §11, so a service with no KEK, or one this identity can't use, fails `BuildAsync`.
At a scheduled or early rotation (§8.3), a failure leaves the current key in place and is
logged, as a failed managed rotation is today.

**Encrypt and decrypt.** The steps of §6.3, calling `EncryptWrapped` and `DecryptWrapped` with the
provider's payload. Sizes are §6.3's. Every call hashes the payload (SHA-256 over at most 284
bytes), which the benchmarks measure (§14.5).

**Dispose.** Unlike a key file's provider (§6.3), this one calls `ReleaseWrappedKey`, as ADR-0005
expects of a binding: retention retiring a version, and disposing the ring, wipe its native key
at once instead of after `idle_seconds`. Release never reaches a provider; it returns after
calls already using the session finish. Then the payload array is zeroed. A failed release is
logged and ignored: idle eviction ends the session anyway, and the payload is gone.

**Sessions.** Native ephemeral keys count against the policy's `[session] max_wrapped_sessions`
(default 16, at most 256), not `max_sessions`. A ring holds one per retained version; with
rotation, that is about retention ÷ interval + 1. The docs MUST say to keep the total across the
process's rings under the limit. Past it, creating a key fails with
`SessionLimitReached`, naming `max_wrapped_sessions`.

**One DEK, one algorithm.** Each payload is generated by one provider, for one algorithm, and never
leaves it, so the rule of §7.2 holds by construction. The process-wide map isn't needed.

**Age limits.** The policy's `[payloads] encrypt_max_age_seconds` and `max_age_seconds` apply
(§11). A current native ephemeral key reaching `encrypt_max_age_seconds` or its budget starts an
early rotation (§8.3); the `Encrypt` that found it still fails. The docs MUST say to set the
rotation interval below the policy's limit, so early rotation stays the exception, and retention
below `max_age_seconds`.

**Not in the pipeline.** The pipeline has no native library, and its DEK must outlive the run
(§9.1).

---

## 9. Pipeline

### 9.1 `PipelineDataProtector`

`AesGcmPipelineDataProtector` becomes `PipelineDataProtector` in
`HkdfGuard.CryptoProvider.Managed`:

```csharp
public sealed class PipelineDataProtector : IPipelineDataProtector
{
    public PipelineDataProtector(IEncryptedFormatProvider formatProvider, int keyVersion,
        AeadAlgorithm algorithm = AeadAlgorithm.Aes256Gcm);
    public AeadAlgorithm Algorithm { get; }
    // IPipelineDataProtector members, unchanged.
}
```

- It generates one DEK, pinned, for its lifetime, and uses it with `Algorithm` alone. For
  ChaCha20-Poly1305 it derives `K_chacha` (§7.3) into a second pinned buffer.
- **The DEK exists in memory only, and is persisted only on the host.** The protector generates it
  and no public API accepts one: there is no public constructor, method or option that supplies
  a DEK, and none may be added. (An internal constructor taking one exists for the tests, reached
  through `InternalsVisibleTo`; internals are no barrier against code already in the process,
  which can reach them by reflection, so this is a guarantee of the API, not an isolation
  boundary.) It leaves the process only through `WriteDekAsync` or `GetKeyAsBase64`, to the
  `hkdfguard` CLI that wraps it on the host or seals it for the host (§9.3). It MUST NOT be written
  to a secret store, a pipeline variable, an artifact, a cache or a log. The docs and the writers'
  XML examples say so.
- So every pipeline run makes a new DEK, and no DEK is ever shared by two runs or two protectors.
  The run's values and its key file are deployed together, at a new key version or replacing a
  version's key file and every value under it in the same deployment (§13).
- It encrypts and decrypts every value with `Algorithm`, bound to
  `ProtectedConfigurationPurpose` as today, formatted `enc::v<n>::<base64>` as today, through the
  same managed sessions and value form as `InMemoryCryptoProvider` (§8.4) and the
  `Format(int, ReadOnlySpan<byte>)` / `Parse` of §8.3.
- The host must register this DEK's key file, at `KeyVersion`, with the same `Algorithm`
  (§7.2, §9.3).
- `GetKeyAsBase64` and `WriteDekAsync` hand over the **DEK**, never `K_chacha`. The host derives
  `K_chacha` itself. Handing over `K_chacha` would make every ChaCha20-Poly1305 value fail on the
  host.
- Dispose zeroes the DEK, `K_chacha` and the base64 buffer.

### 9.2 Writers

`ISecretPipelineWriter`, `SecretPipelineWriter` and the four store writers are unchanged apart
from their XML examples, which show the algorithm argument. They already take any
`IPipelineDataProtector`.

### 9.3 Delivering the DEK

`WriteDekAsync` writes base64 of the DEK, with no line ending, which is exactly what each of
these reads on standard input:

- `hkdfguard wrap -kf <path> -sn <svc> --dek-stdin` on the host (plaintext delivery);
- `hkdfguard seal-dek -sn <svc> --to <ek> --to-fingerprint <fp> --expires-in <d> --dek-stdin
  --out <envelope> …` in the pipeline, followed by `hkdfguard wrap … --dek-envelope-file
  <envelope>` on the host (signed delivery, ADR-0004).

The how-to MUST show both, and recommend signed delivery wherever the host supports it. It MUST
also say:

- `wrap` writes the key file only beneath a `[key_files]` root (D13): the examples use a folder
  per service, such as `/etc/hkdfguard/keys/com.company.orders/`.
- After an envelope dated ahead of the host's clock (within the allowed skew) is accepted, a
  correctly dated one is refused as `ENVELOPE_REPLAYED` until the host's clock passes the
  earlier one's `created_at`, and accepted after (dek-delivery §5.3); the refusal names when.
  A pipeline that retries delivery waits at least that long.

The DEK travels without its algorithm, which neither the key file nor the envelope records.
The pipeline MUST deliver it alongside the key file's deployment settings: the key version
(`KeyVersion`) and the algorithm (`PipelineDataProtector.Algorithm`), written as the host's
`KeyFiles` entry (`Version`, `Path`, `Algorithm`). The how-to shows a pipeline emitting that
entry, so the two can't be set by hand and drift apart.

---

## 10. Certificate passwords

### 10.1 `NativeSecretSource` (`HkdfGuard.Native`)

```csharp
public sealed class NativeSecretSource : IProtectedReadOnlyCache
{
    /// <param name="serviceName">The service whose KEK protected the secrets.</param>
    /// <param name="protectedSecretFiles">Each secret's name, as given to `hkdfguard protect -sid`, and
    /// the fully qualified path of the file it wrote.</param>
    public NativeSecretSource(string serviceName, IReadOnlyDictionary<string, string> protectedSecretFiles);
}
```

- Construction validates the service name, each secret name against the native rule (1–64 bytes
  of `[a-z0-9._-]`; uppercase is refused, as the library refuses it), and each path as fully
  qualified. It throws `PlatformNotSupportedException` if `Capabilities` lacks `Secrets`: on
  Linux, saying to install 0.9.4 or later; on macOS and Windows, which never have `Secrets`,
  saying protected secrets are Linux only and naming `CertificateOptions.MacOS` / `.Windows`.
- A name not in the map is reported missing, exactly as `SystemdCredentialSource` reports one:
  `Decrypt` returns 0 and `TryGetMaxDecryptedLength` returns false.
- `TryGetMaxDecryptedLength` for a known name: `SecretMaxLength` (256). A secret's UTF-8 byte
  count is an upper bound on its character count.
- `Decrypt(name, Span<char> result)`:
  1. `OpenSecretFile(path, wrapped)` into a 510-byte buffer (`SecretWrappedMaxLength`), which
     holds the wrapped payload, not a secret.
  2. `UnwrapSecret(service, name, wrapped, secret)` into a pinned 256-byte buffer.
  3. Strict UTF-8 decode (throw on invalid bytes) into `result`.
  4. Zero the secret buffer in a `finally`.
- `Decrypt(name, Span<byte> result)`: steps 1, 2 and 4, copying the secret's bytes into `result`
  as they are, with no UTF-8 decoding. `result` shorter than the secret → `ArgumentException`,
  with `result` zeroed and the secret buffer zeroed.
- Nothing is cached: every lookup reads the file and unwraps again, as `SystemdCredentialSource`
  does today, so a re-protected password is picked up at the next load.
- The async members complete synchronously.

### 10.2 Deployment

On Linux, the only platform with `hkdfguard protect`:

```sh
printf '%s' "$PFX_PASSWORD" | sudo hkdfguard protect -sn com.company.orders \
    -sid tls-pfx-password --secret-stdin \
    -kf /etc/hkdfguard/keys/com.company.orders/tls-pfx-password.secret -g orders
```

```csharp
var passwords = new NativeSecretSource("com.company.orders",
    new Dictionary<string, string>
    {
        ["tls-pfx-password"] = "/etc/hkdfguard/keys/com.company.orders/tls-pfx-password.secret",
    });
var loader = new CertificateOptionsLoader(passwords);
```

`CertificateFileOptions.PasswordSecretName` names the secret as before. A name with uppercase
letters must be renamed, because the native library binds the exact lowercase name into the key.

`hkdfguard protect --stdout` (a base64 payload for the caller to store) is not supported in v1.
Only a file gets the library's ownership and trust checks.

A protected-secret file is held to the key file roots as a key file is (D13): `protect -kf`
writes one only beneath a root, and `hkdfguard_open_secret_file` refuses any other with
`FileOutsideRoots`. The certificate itself is not a key file: `CertificateOptionsLoader` reads it
with `KeyFileTrust`, wherever it is.

---

## 11. Error mapping

"Open" is `OpenKeyFileAsync`; "operation" is `Encrypt` or `Decrypt`; "secret" is
`NativeSecretSource.Decrypt`. Every message names the service and the file, and adds
`HkdfGuardNative.Describe`. No message contains plaintext, AAD, ciphertext or a secret.

| Status | Open | Operation | Secret |
|---|---|---|---|
| `FileNotFound` (-32) | `FileNotFoundException` | `CryptographicException`, inner `FileNotFoundException` | `FileNotFoundException` |
| `FileAccessDenied` (-33), `FileUntrusted` (-39) | `UnauthorizedAccessException` | `CryptographicException`, inner the same | `UnauthorizedAccessException` |
| `FileOutsideRoots` (-40) | `UnauthorizedAccessException`: "the file is not beneath a folder the native policy allows key files in; move it beneath one, or add its folder to the policy", then the platform's description, which names its setting and default folders (D13) | `CryptographicException`, inner the same (the policy's roots changed under an open session) | `UnauthorizedAccessException`, same message |
| `FileTooShort`..`FileMalformed` (-35..-38) | `InvalidDataException` | `CryptographicException`, inner the same | `InvalidDataException` |
| `FileIo` (-34) | `IOException` | `CryptographicException`, inner the same | `IOException` |
| `PayloadAuthFailed` (-11) | `CryptographicException` | same | `CryptographicException`: "wrong service or secret name, or the file was altered" |
| `SessionSuspended` (-112) | `CryptographicException` | `CryptographicException("Key access is suspended: …")`, today's wording, plus "see the native audit log" | — |
| `SessionLimitReached` (-113) | `CryptographicException`, naming `max_sessions`, or `max_wrapped_sessions` for a native ephemeral key | same | — |
| `EncryptionLimitReached` (-114) | `EncryptionLimitReachedException` | same (encrypt only) | — |
| `AlgorithmUnsupported` (-115) | `PlatformNotSupportedException` | `CryptographicException` | — |
| `CiphertextMalformed` (-116) | — | `CryptographicException` (the provider's own encoding was refused: a bug) | — |
| `CiphertextAuthFailed` (-117) | — | `AuthenticationTagMismatchException`, naming the key version and its configured algorithm: "the value was altered, its AAD differs, or it was encrypted under another algorithm or DEK" | — |
| `KeyRotationRequired` (-119) | `EncryptionLimitReachedException`, naming `encrypt_max_age_seconds` | same (encrypt only; decrypt still works) | — |
| `PayloadExpired` (-120) | `CryptographicException`, naming `max_age_seconds`, or a DEK dated in the future | same | — |
| `PayloadMalformed`, `PayloadUnsupported` (-10, -12), `KekFingerprintMismatch` (-16) | `CryptographicException` (native ephemeral keys only; a payload the ring generated: a bug, or the KEK rotated under it) | same | as today |
| `KekNotFound` (-17), `KekAccessDenied` (-18) | `CryptographicException`, naming the service | same | same |
| `MemoryProtectionFailed` (-118) | `CryptographicException`, naming the platform's settings (`require_locked_memory` / `use_secretmem`; `SessionRequireLockedMemory`; `SessionRequireLockedMemory` / `SessionUseVbsEnclave`). On Windows it also says to raise the process's minimum working set, since the library locks 28 KiB per session with `VirtualLock` and never raises the working set itself; the test projects raise their own at load (`WindowsLockedMemory`) | same | — |
| `NotSupported` | `PlatformNotSupportedException` | same | `PlatformNotSupportedException` |
| `InvalidArgument`, `BufferTooSmall` | `CryptographicException` (pre-checks make these binding bugs) | same | same |
| any other | `CryptographicException` | same | same |

A file status during an operation comes from a reopen, so it is wrapped. Code that catches
`CryptographicException` around `Encrypt` keeps working.

---

## 12. Telemetry and logging

- `DataEncryptionKey` already records an activity per encrypt and decrypt, and gains an
  `algorithm` attribute. The provider adds no activity per call.
- `NativeCryptoProvider` keeps one `int`, whether its last call was suspended, and logs through
  the factory's logger, each call made quietly as `AesGcmCryptoProvider.Quietly` does:
  - critical on the first `SessionSuspended` after a success;
  - informational on the first success after that;
  - error on the first `EncryptionLimitReached`, once per provider;
  - critical on the first `KeyRotationRequired`, once per provider, naming the version and
    "deploy a new key file at a higher version" (for a native ephemeral key, the ring rotates);
  - critical on the first `PayloadExpired`, once per provider.

  These replace `KeyFileAgeWarning` and `KeyFileExpired`. There is no early warning in .NET,
  since it can't read the DEK's creation time; the library audits event 2014 when a limit is
  reached (ADR-0005), and the docs point operators to it.
- Refreshes are the library's: it writes audit events 1008–1011 and 2009–2011 (native §10).
  The docs point operators there.
- `KeyRefreshFailed`, `KeyAccessSuspended` (refresh-loop form) and `KeyAccessResumed` in
  `HkdfGuardLoggerExtensions`, and the `CryptoProviderAesGcm256` activity source's background
  refresh activity, are removed with the refresh loop.
- **Renamed with the package.** The activity source `HkdfGuard.CryptoProvider.AesGcm256` becomes
  `HkdfGuard.CryptoProvider.Managed` (`HkdfGuardTelemetry.CryptoProviderManaged`), and its
  activity names move from `CryptoProviderAesGcm256.*` to `CryptoProviderManaged.*`, with an
  `algorithm` attribute. No alias is kept.
- **Early rotation (§8.3)** logs `EphemeralKeyRotationStarted` (new, informational: the version
  that could no longer encrypt and why) when one starts, then the existing `EphemeralKeyRotated`
  or `EphemeralKeyRotationFailed`. The `KeyRingRotateEphemeral` activity gains a `trigger`
  attribute, `schedule` or `limit`.

---

## 13. Security considerations

- On a host, no DEK, `K_chacha` or AES key schedule is ever in managed memory. Plaintext and AAD
  still are; the provider zeroes the plaintext it is given, and callers own what `Decrypt` returns.
- In the pipeline, the DEK is in managed memory by design, as today. Signed delivery (§9.3)
  keeps it off the wire and out of intermediate stores.
- The load protections (§5.1) now guard every key the application uses, not only the ones
  unwrapped in-process. They are kept in full, with their tests.
- Disposing a ring doesn't wipe a key file's native key; the native library does, on its own
  schedule (§6.3). The key never leaves protected memory in the meantime, and an administrator
  who wants it gone sooner shortens `idle_seconds` in the policy. A native ephemeral key is
  released, and so wiped, at once (§8.5).
- Sessions belong to the caller's identity (native §5.1). A Windows service that impersonates
  per request holds one session per user, against `max_sessions` (≤ 64).
- Revocation can no longer be weakened from code: fail-open needs `allow_fail_open` in the root-
  or administrator-owned policy.
- A key file replaced in place: the library switches to the new DEK at its next refresh. Values
  written under that version by the old DEK then fail to decrypt. Rotate by adding a version.
  Replace a version's file only in the same deployment that replaces every value under that
  version with a new pipeline run's output (§9.1). The docs MUST say so.
- One DEK has one algorithm (§7.2). A key configured with the wrong one fails authentication on
  every value and never yields wrong plaintext. The value format is unchanged, so readers in
  every port keep working, and a port that can't do ChaCha20-Poly1305 simply can't be configured
  for a key that uses it.
- Key files are read only by the native library (D13), with its ownership, permission,
  directory and plaintext-key checks. No .NET check runs beside it, so there is one set of rules
  to keep right, and none that a weaker managed check could appear to satisfy.
- Certificate passwords: the secret is bound to its service and its secret name, and is read
  into pinned memory only for the length of the load, as with systemd credentials today. Unlike
  `LoadCredentialEncrypted=`, the service decrypts it itself, so it needs only what it needs for
  its key files: to read the file and reach the provider.
- The session-opening probe's AAD, `"HkdfGuard.Native:open"`, matches no purpose a protector or
  cache produces, and its value is discarded.

---

## 14. Testing

### 14.1 `HkdfGuard.Native.Interop.Test`

- Every existing loader, resolver, ELF, WinTrust and revocation test from
  `HkdfGuard.KeyWrapping.V1.Test`, moved unchanged apart from namespaces. None may be dropped. A
  test that no longer applies (one about wrap or unwrap) is removed in a separate, reviewed
  commit that names it.
- Capabilities: a fake export table, covering each group present and missing, and the
  `NotSupported` short-circuit (no native call made).
- `written` out of range on `Ok` zeroes the output and throws, for every method.

### 14.2 Vectors

Copy `aead-sessions-v1-vectors.json` from `hkdfguard-native-linux` into the managed provider's
test project, with a note naming its source commit, and never edit it (native §1.1). Then:

- `SP800108HmacCounterKdf` reproduces `chachapoly_key` (KDF input and output) exactly;
- every `valid` vector, for both algorithms, decrypts with the managed sessions under the
  vector's DEK and AAD;
- every byte-level `invalid` vector fails there.

### 14.3 Unit tests (every OS, no native library)

- A fake `ICryptoProviderFactory` and fake native table cover: the plaintext-zeroing contract on
  every path of §6.3 for both algorithms; every row of §11; pre-checks never reaching native
  code; bad `written` counts and value lengths refused with the output zeroed; the native
  provider passes the caller's spans straight to the library (no rent, no copy).
- `DefaultFormatProvider`: `Format` then `Parse` round-trips a value byte for byte; a value
  written today, under each algorithm, parses and decrypts unchanged, and the new code writes
  values identical in form; every non-canonical base64 segment (missing padding, non-zero
  trailing bits, whitespace, URL alphabet) throws `FormatException` at `Parse`;
  `GetMaxDecryptedLength` is never below the real plaintext length.
- Compatibility: a fixed corpus of values reads back through every cache and
  `ProtectedConfigurationRoot`.
  - **The .NET corpus** is generated from the code as it is before any change (§17, step 0): a
    generator test run once writes, for a fixed DEK, values of several lengths (including empty
    and the format provider's limit) through `DataProtector`, each cache's purpose and
    `AesGcmPipelineDataProtector`, with their names and AADs, to
    `test/HkdfGuard.DataEncryptionKey.Test/Compatibility/corpus-dotnet-0.9.2.json`. The file is
    committed with the commit it came from, and never edited; the generator is then deleted, so
    later code can't regenerate it.
  - **The ports' corpora** (Go, Java, Node, Python) are added beside it, in the same shape, as
    each port supplies one. They don't block a .NET release; until one arrives, that port's
    compatibility rests on the shared native vectors (§14.2).
- `IDataEncryptionKey`: the byte-array and span overloads give the same value; a value from one
  key's `Encrypt` decrypts through the caches' `KeyTrackingValue` path.
- `KeyRingBuilder`: full paths reach the factory; a service name is required with key files;
  the ring default and each per-key override reach the factory; rotated ephemeral keys get the
  ring default; the same key file at two versions is refused; a ring with an AES-256-GCM v1 and a
  ChaCha20-Poly1305 v2 reads values under both and writes under v2.
- No .NET file access to key files (D13): with a fake factory, `BuildAsync` over key file paths
  that don't exist, or sit in a directory the test can't read, succeeds and hands the factory
  the full paths unchanged. An architecture test fails if `HkdfGuard.DataEncryptionKey`,
  `HkdfGuard.Native` or `HkdfGuard.Options` passes a key file path to `System.IO.File`,
  `FileInfo`, `FileStream`, `FileSystemWatcher`, `KeyFileTrust` or `TrustedFile`.
- The factory's process-wide map: the same key file opened under the other algorithm, by another
  ring, throws; under the same algorithm, it succeeds.
- A key configured with the wrong algorithm: every value fails with
  `AuthenticationTagMismatchException` naming the version and the configured algorithm.
- `ProtectedCacheBase` and `DataProtector` round-trip with keys of each algorithm.
- `PipelineDataProtector`: each algorithm; `WriteDekAsync` writes the DEK and never
  `K_chacha` (compare against an independent derivation); every buffer zeroed on dispose.
- `PipelineDataProtector` has no public way to take a DEK (a reflection test over its public
  surface), and two protectors never share one.
- Native ephemeral keys (§8.5), with the fake table: `Native` storage reaches
  `CreateNativeEphemeralAsync` for registered and rotated versions; needs a service name;
  `Wrapped` missing gives `PlatformNotSupportedException` at `BuildAsync`, with no fallback;
  every call passes the same payload; dispose and retention call `ReleaseWrappedKey` once and
  zero the payload; no public member, log line or exception message carries the payload;
  `KeyRotationRequired` rotates early; a failed rotation keeps the current key.
- Early rotation (§8.3), with fake providers: the failing `Encrypt` still throws and never waits;
  exactly one rotation starts for a burst of failures; none within the minimum gap; a report
  about a superseded version, or from a key file, starts none; a ring without scheduled rotation
  still rotates early; the timer's cadence is unchanged; a managed key's exhausted budget (with a
  small test limit) triggers it too.
- `NativeStatus` and `StatusDescriptions` cover -40, and §11's `FileOutsideRoots` row.
- `NativeSecretSource`: name rules, a missing name returns 0, strict UTF-8, zeroing, and every
  secret row of §11.

### 14.4 Native integration (Linux, macOS and Windows)

On Linux, key files and protected-secret files must lie beneath a key file root (D13).
`scripts/provision-linux-test-key.sh` creates `/var/lib/hkdfguard/keys/<test user>-tests`, owned
by the test account, mode 0700 (and `/var/lib/hkdfguard/keys`, `root:root 0755`, if the package
didn't). That folder is inside a default root, so the test policy needs no `[key_files]` table,
which a build without roots would refuse. `TestDirectories` writes every key file there, one
subfolder per test run, and removes it afterwards. On macOS it uses private (0700) folders in
`~/.hkdfguard/dotnet-tests`, inside the development-mode root (a Mac with a policy installed must
list `~/.hkdfguard` in `KeyFileRoots`). On Windows they go in `<first root>\<test user>-tests`,
by default `C:\HkdfGuardKeys\<test user>-tests`, which `scripts/provision-windows-test-key.ps1`
creates (with the root, if missing) with an ACL granting SYSTEM, Administrators and the test
account full control and nobody else anything; a test that needs it is skipped while it is
missing. The library trusts the test account's own folders and key files only under the
developer security model (`SecurityModel` = 1) or, under the production model, when the account
is a direct member of `HkdfGuardDeployers`, which the script offers to arrange; and under the
production model a key file must carry a protected ACL, which `TestDirectories.WriteKeyFileAsync`
gives it, as `hkdfguard wrap` does. A test asserts that a key file outside every root (on macOS
and Windows, the temporary folder) fails with `FileOutsideRoots`. On Windows it always runs:
every library the loader accepts enforces `KeyRootPaths`. On Linux and macOS it runs when
`HKDFGUARD_TEST_KEY_FILE_ROOTS=1` is set, and is skipped with that reason otherwise; it never
decides from the library's answer, which can't tell a build without roots from a broken one. CI
sets it on every host whose library enforces roots.

The same suite runs on all three platforms, since the ABI is the same. On each, on a host
provisioned like the existing native tests (`HKDFGUARD_TEST_SERVICE`; key files written owner-only
through `TestDirectories.WriteKeyFileAsync`: 0600 on Linux and macOS, a protected ACL granting
only the test account on Windows):

- the vectors' DEK, delivered with `hkdfguard wrap --dek-stdin` into a key file, decrypts every
  vector through `NativeCryptoProvider`, for both algorithms;
- pipeline-to-host, end to end: `PipelineDataProtector` (each algorithm) writes values and pipes
  its DEK to `hkdfguard wrap`; a ring over the resulting key file reads every value back through
  `FilePerSecretCache`;
- round trip, wrong AAD, flipped bit, truncation, missing and untrusted key files, wrong service;
- on Linux, `NativeSecretSource` reads a password written by `hkdfguard protect`, and refuses it
  under another secret name or service; on macOS and Windows, it refuses to be constructed and
  names the OS certificate stores;
- with a fake export table (unit level, §14.1): a library missing a group gives
  `PlatformNotSupportedException`;
- with a build that exports `Wrapped`: a ring with `Native` storage round-trips through each
  algorithm; rotation and retention open and release sessions (checked against
  `max_wrapped_sessions = 1` failing a second concurrent key); a service with no KEK fails
  `BuildAsync`; with `[payloads] encrypt_max_age_seconds = 60`, a key file and a native ephemeral
  key both refuse to encrypt after a minute and still decrypt;
- key files and protected-secret files written by a build before the payload change fail with the
  "wrap it again" message.

CI runs this suite on a provisioned host for each platform; a platform's run can't be skipped
for a release.

Suspension, refresh and idle eviction are the library's, and its own tests cover them.

### 14.5 Benchmarks

`NativeCryptoProviderBenchmarks` (32 B, 1 KiB, 64 KiB; both algorithms; single-threaded and
contended; key file and native ephemeral) beside the managed session benchmarks, plus a
`DataProtector` round trip over each.
The `DataProtector` round trip records a host's cost (the native call plus formatting and
parsing) and the managed providers' cost, which includes the base64 work.

---

## 15. Documentation

- **New:** `docs/how-to/deliver-a-dek.md`: from a pipeline (any store) to a host, plaintext and
  signed (§9.3). It replaces the four KMS how-tos and four integration-test how-tos.
- **New:** `docs/how-to/protect-a-certificate-password.md` (§10.2).
- **Updated:** README (key concepts: where the DEK lives; the package list), `getting-started.md`,
  `reference/cli.md` (`protect`, `decrypt`, `seal-dek`, and `rewrap` with `--fingerprint` and its
  no-op rule), and the map in `docs/README.md`.
- **Where key files go** (Linux): every page that shows a key file or protected-secret file path
  uses a folder per service beneath a key file root, and says that a path elsewhere fails with
  `FileOutsideRoots` (-40) unless the policy's `[key_files] roots` lists its folder (D13).
- **Telemetry:** the renamed activity source (§12) in every page that names it.
- Every page that names `IKeyWrapper`, a KMS wrapper, `SystemdCredentials`, or a removed builder
  setting is updated or deleted. Search for each name before publishing.

---

## 16. Open questions for maintainers

None at present.

Resolved:

- **Key file age.** `WithKeyFileMaxAgeDays` is removed (§4, §8.3). The native `[payloads]`
  limits are the only age control.

- **The string-level path.** It is the only path (D6a, §8.1): a ciphertext is held as its
  base64 value everywhere, so a host does no base64 work, and there is no optional interface or
  fallback to keep in step.

- **Ephemeral keys.** Kept as plain in-memory keys (§8.4), the default. Native ephemeral keys
  (ADR-0005's caller-held wrapped DEKs), which behave like a key file's key without the file, are
  an option (§8.5). The ring owns their rotation, as ADR-0005 leaves it to the bindings, so the
  earlier question of carrying a native key identifier no longer arises.

- **An existing DEK in the pipeline.** Not supported. A pipeline's DEK is generated in memory and
  persisted only on the host (§9.1), so no DEK is ever shared by two runs. That removes the risk
  of one DEK being delivered under two algorithms or versions, and of its nonces and budget being
  split across runs that can't see each other's counts.

- **Wiping a key on dispose.** Left to the native library, which keeps the key in protected
  memory and owns its cleanup (§6.3). No "forget this key file" call is needed.

- **How a reader knows a value's algorithm.** Not from the value: there is no marker, and the
  format is unchanged. Each DEK has exactly one algorithm, set when the key ring is built
  (§7.2, §8.3). This differs from native §13, which expects a marker at the `enc::v<n>::`
  layer; that bullet should be updated in `hkdfguard-native-linux` to match.

- **Platform reach and minimum version.** Linux, macOS and Windows all ship these functions, with
  the same C ABI, as 0.9.4, deployed with this pre-release. 0.9.4 is the minimum on every
  platform; this .NET release supports all three from its first version (§5.2).
- **Certificate passwords are Linux only.** `NativeSecretSource` and `hkdfguard protect` exist on
  Linux alone. On Windows and macOS the certificate comes from the OS certificate stores
  (`CertificateOptions.Windows` / `.MacOS`), which need no password.
- **Key file roots** (native 2026-12-18). The library enforces them; .NET only maps -40 and
  moves its examples and tests beneath a root (D13, §5.2, §11, §14.4). No .NET setting.
- **Early rotation.** Designed in §8.3: the failing `Encrypt` throws, one rotation starts on the
  thread pool, merged and rate-limited. It replaces the earlier text's claim that the ring
  already rotated early.
- **Telemetry name.** Renamed with the package, no alias (§12).
- **Order of work.** §17. The KeyWrapping projects are deleted in step 1, not step 5.

---

## 17. Order of work

Each step is one or more commits that build the whole solution and pass its tests. The native
integration tests run on the Linux test host at every step that touches native code.

0. **Corpus.** Before any other change, generate and commit the .NET compatibility corpus from
   the current code (§14.3), with the commit it came from.
1. **Abstractions, managed keys and the ring** (§7, §8.1–§8.4, §12 for the managed package, and
   the removals of §4 these force):
   - `ICryptoProvider`, `ICryptoProviderFactory`, `IDataEncryptionKey`, `IEncryptedFormatProvider`
     and `KeyTrackingValue` in the value form; `EphemeralKeyStorage`.
   - `HkdfGuard.CryptoProvider.AesGcm256` renamed `HkdfGuard.CryptoProvider.Managed`, with the
     ChaCha20-Poly1305 session, `K_chacha` (checked against the vectors, §14.2) and
     `InMemoryCryptoProvider`. `AesGcmCryptoProvider`, its factory and the refresh loop deleted.
   - `DataEncryptionKey`, `KeyRingBuilder` (§8.3's table, early rotation), `DefaultFormatProvider`,
     `DataProtector`, the caches, `HkdfGuardOptions` and DI.
   - `AesGcmPipelineDataProtector` changed only as far as the new `Format` requires; it becomes
     `PipelineDataProtector` in step 3.
   - **Deleted now, not in step 5:** the four cloud KeyWrapping projects and `KeyWrapping.V1`
     with their tests, `IKeyWrapper`, `WrappedKeyLimits`, `RefreshFailurePolicy`,
     `TrustedKeyFile`, `NativeKeyWrapperBenchmarks`, the KMS how-tos and
     `provision-vault-transit-test-key.sh`. Their tests exercise the API this step removes.
   - `NativeStatus.FileOutsideRoots` and its description in `HkdfGuard.Native.Interop` (§5.3).

   Between this step and step 2 no shipped code can open a key file; rings of ephemeral keys
   work. Steps 1 and 2 are released together.
2. **`HkdfGuard.Native`** (§6, §8.5, §11, §12): `NativeCryptoProviderFactory` and
   `NativeCryptoProvider` for key files and native ephemeral keys, with the process-wide
   algorithm map; the key file roots in `TestDirectories` and the provisioning script (§14.4);
   the native integration suite.
3. **Pipeline** (§9): `PipelineDataProtector` with both algorithms; the writers' examples.
4. **Certificate passwords** (§10): `NativeSecretSource`; `HkdfGuard.SystemdCredentials` and its
   tests deleted.
5. **Documentation and release** (§15): the remaining removals of §4, the how-tos, and release
   notes for the 0.9.4 pre-release: what it contains and what a host needs (the native library
   0.9.4, key files wrapped by it, key file roots).
