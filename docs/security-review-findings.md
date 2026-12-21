# Security review findings

Open findings from a security review of this repository, written so they can be resolved without access to the review session.

- **Reviewed at:** commit `6bd4569` on `feature/AddNativeEncryptDecrypt`, 2026-12-20. Line numbers refer to that commit.
- **Reviewed on:** Linux only. Everything Windows- or macOS-specific was read, not run.
- **Result:** no critical or high-severity defect. Four medium findings, sixteen low, and a list of minor notes.
- **Out of scope:** the native library itself (the review stops at the ABI), and the GitHub, Azure and nuget.org settings, which the repository cannot show.

## How to read the status column

| Status | Meaning |
|---|---|
| Confirmed | Established by reading the code, and no code path was found that prevents it |
| Reproduced | Also demonstrated by running something |
| Plausible | The code path exists, but the outcome depends on platform or runtime behaviour that was not run. Reproduce before fixing |
| Settings | Severity depends on repository or cloud settings that need checking by hand |

## Summary

| ID | Severity | Finding | Status |
|---|---|---|---|
| [M1](#m1-release-tag-check-binds-neither-the-tag-name-nor-the-commit) | Medium | Release tag check binds neither the tag name nor the commit | Reproduced |
| [M2](#m2-every-release-gate-lives-in-a-file-the-tag-pusher-controls) | Medium, critical without the tag ruleset | Every release gate lives in a file the tag pusher controls | Settings |
| [M3](#m3-remote-secret-caches-fail-permanently-after-key-retirement) | Medium (availability) | Remote secret caches fail permanently after key retirement | Confirmed |
| [M4](#m4-windows-test-provisioning-script-re-acls-through-a-path-the-test-account-controls) | Medium (test hosts only) | Windows test-provisioning script re-ACLs through a path the test account controls | Plausible |
| [L1](#l1-trusted-file-check-can-be-answered-by-a-planted-libc) | Low | Trusted-file check can be answered by a planted libc | Reproduced |
| [L2](#l2-vault-tls-files-bypass-trustedfile) | Low | Vault TLS files bypass `TrustedFile` | Confirmed |
| [L3](#l3-vault-client-private-key-persists-in-the-os-key-store) | Low | Vault client private key persists in the OS key store | Plausible |
| [L4](#l4-certificate-loader-leaves-key-containers-behind) | Low | Certificate loader leaves key containers behind | Plausible |
| [L5](#l5-tls-options-may-silently-not-apply-to-a-started-handler) | Low | TLS options may silently not apply to a started handler | Plausible |
| [L6](#l6-vault_addr-echoed-whole-in-an-exception) | Low | `VAULT_ADDR` echoed whole in an exception | Confirmed |
| [L7](#l7-pipeline-file-names-collide) | Low | Pipeline file names collide | Confirmed |
| [L8](#l8-a-secret-containing--is-treated-as-a-template) | Low | A secret containing `${…}` is treated as a template | Confirmed |
| [L9](#l9-root-imports-python-from-the-working-directory) | Low | Root imports Python from the working directory | Reproduced |
| [L10](#l10-existing-windows-key-root-is-trusted-as-found) | Low | Existing Windows key root is trusted as found | Plausible |
| [L11](#l11-third-party-code-runs-before-and-during-signing) | Low | Third-party code runs before and during signing | Confirmed |
| [L12](#l12-documented-provenance-check-is-too-loose) | Low | Documented provenance check is too loose | Confirmed |
| [L13](#l13-docker-image-bakes-in-the-working-tree) | Low | Docker image bakes in the working tree | Confirmed |
| [L14](#l14-test-only-access-in-shipped-assemblies) | Low | Test-only access in shipped assemblies | Confirmed |
| [L15](#l15-same-key-file-guards-compare-path-strings) | Low | Same-key-file guards compare path strings | Confirmed |
| [L16](#l16-key-version-and-algorithm-are-not-authenticated) | Low (design) | Key version and algorithm are not authenticated | Confirmed |

Suggested order: M1 (two lines), then M3, then check the settings under M2, then the rest.

---

## Medium

### M1. Release tag check binds neither the tag name nor the commit

**Where:** [release.yml:107-146](../.github/workflows/release.yml#L107-L146)

**Problem.** The job fetches `refs/tags/$TAG`, checks that it is an annotated tag, and runs `git verify-tag "$TAG"`. That verifies the signature on whatever tag object the ref points at. Nothing checks that:

- the tag object's own `tag` header equals `$TAG`, or
- the tag resolves to the commit being built (`github.sha`), which is the commit the "on main" check uses.

**Scenario.** Someone who can push tags but holds no release signing key creates a new ref, for example `v99.0.0`, pointing at an existing signed tag object from an old release. Every check passes. Old code is built, signed and pushed to nuget.org as the highest version. A nuget.org version can be unlisted but never replaced.

**Reproduction.** In a scratch repository, sign a tag `v1.0.0`, then run `git update-ref refs/tags/v9.0.0 "$(git rev-parse refs/tags/v1.0.0)"`. `git verify-tag v9.0.0` succeeds.

**Fix.** After `verify-tag`, add both checks:

```bash
[ "$(git rev-parse "refs/tags/$TAG^{commit}")" = "$GITHUB_SHA" ] \
  || { echo "::error::tag $TAG does not resolve to the commit being built"; exit 1; }
[ "$(git cat-file tag "refs/tags/$TAG" | sed -n 's/^tag //p' | head -n1)" = "$TAG" ] \
  || { echo "::error::tag object name does not match $TAG"; exit 1; }
```

**Done when:** a ref pointing at another release's signed tag object fails the job.

### M2. Every release gate lives in a file the tag pusher controls

**Where:** [release.yml:58-70](../.github/workflows/release.yml#L58-L70), which documents this dependency itself.

**Problem.** The tag signature check, the on-main check and the signing assertions all live in `release.yml` at the tagged commit. Whoever pushes a tag chooses that file's contents. The Azure signing credential and the nuget.org Trusted Publishing policy are bound only to the environment name and workflow file name, so an edited workflow under the same name still gets both.

**What holds it.** Only GitHub settings: a ruleset restricting who can create `v*` tags, and required reviewers on the `release` and `nuget` environments. The README setup steps make reviewers optional for `nuget` and do not ask for them on `release`.

**Blast radius.** The Azure Artifact Signing profile is the same one [WindowsNativeLibraryLoader.cs:61-81](../src/HkdfGuard.Native.Interop/Internal/WindowsNativeLibraryLoader.cs#L61-L81) pins for the native Windows library. A release-pipeline compromise here therefore also yields a DLL the loader accepts.

**To do.**

1. Confirm a ruleset restricts creation, update and deletion of `v*` tags to the release maintainers.
2. Add required reviewers to both the `release` and `nuget` environments, and restrict both to `v*` tags.
3. Update the README setup steps to make both of those required.
4. Reword [README.md:1311](../README.md#L1311) ("any of these fails the workflow"): that holds only for an unmodified workflow.
5. Consider a separate signing profile for the managed packages, so this repository's release controls stop bounding the native loader's signature check.

### M3. Remote secret caches fail permanently after key retirement

**Where:** [RemoteSecretCache.cs:329](../src/HkdfGuard.Cache/RemoteSecretCache.cs#L329) (`Data.TryAdd(entryName, value)`), [ProtectedCacheBase.cs:194](../src/HkdfGuard.Abstractions/ProtectedCacheBase.cs#L194) (`keyRing.Get(entry.KeyVersion)`)

**Problem.** A fetched secret is encrypted under the current ephemeral key and stored with `TryAdd`. Nothing evicts, re-encrypts or refetches it. Once rotation retires that key version, every lookup of that name throws `KeyNotFoundException` until the process restarts.

**Trigger.** No attacker needed. With the defaults (rotation every 24 h, retention 24 h) a secret fetched on day one starts failing after roughly two to three days of uptime.

**Scope.**

- `RemoteSecretCache` and every cloud cache built on it.
- `ResolvingProtectedCacheCollection` resolved values, unless the application calls `Invalidate`.
- In a `ProtectedCacheCollection`, one stale entry fails the whole lookup and so blocks the sources after it.

**Fix.** On `KeyNotFoundException` for a remote entry, evict it and refetch through the existing single-flight path. Alternatively re-encrypt live entries on rotation, before retirement. Eviction and refetch is simpler and keeps the retirement guarantee.

**Done when:** a test with a short rotation and retention period fetches a secret, lets its key version retire, and reads the secret again successfully.

### M4. Windows test-provisioning script re-ACLs through a path the test account controls

**Where:** [provision-windows-test-key.ps1:252-295](../scripts/provision-windows-test-key.ps1#L252-L295)

**Problem.** Each elevated run executes `icacls … /inheritance:r /grant` (without `/L`) and `Remove-Item -Recurse -Force` on `$testFolder`. The test account already has full control of that folder, and there is no reparse-point check. The Linux script refuses a symlink in the equivalent place.

**Scenario.** The test account replaces the folder with a junction. The next elevated run grants that account full control over the junction's target, or recursively deletes it.

**Fix.**

- Before touching the folder, open it and refuse if it carries `FILE_ATTRIBUTE_REPARSE_POINT`. Check every path component below the key root.
- Pass `/L` to `icacls`.
- Delete by enumerating and refusing reparse points, not with a blind recursive remove.

Affects test hosts only, not the shipped packages. See also [L10](#l10-existing-windows-key-root-is-trusted-as-found).

---

## Low

### L1. Trusted-file check can be answered by a planted libc

**Where:** [UnixNative.cs:114](../src/HkdfGuard.SecureFile/UnixNative.cs#L114)

**Problem.** `statx` is imported from `libc.so.6` with `DefaultDllImportSearchPaths(SafeDirectories)` and no import resolver. `HkdfGuard.Native.Interop` has `NativeLibraryResolver`, which pins libc for exactly this reason. `HkdfGuard.SecureFile` has nothing equivalent.

**Reproduction.** A throwaway net10 app with the same import, published self-contained (`-r linux-x64 --self-contained`), with a copy of `libc.so.6` placed in the application folder: `/proc/self/maps` shows the planted copy mapped alongside the system one. A framework-dependent run of the same app maps only the system libc.

**Impact.** Whoever can write the application folder already controls the process, so this is defence in depth. It is listed because the native loader defends this case and `TrustedFile` does not.

**Fix.** Register a `NativeLibrary.SetDllImportResolver` in `HkdfGuard.SecureFile` that loads libc by absolute path, or share the Interop resolver.

### L2. Vault TLS files bypass `TrustedFile`

**Where:** [VaultTlsOptions.cs:222-228](../src/HkdfGuard.Integration.HashiCorpVault/VaultTlsOptions.cs#L222-L228), [VaultTlsOptions.cs:430](../src/HkdfGuard.Integration.HashiCorpVault/VaultTlsOptions.cs#L430)

**Problem.** CA files, the CA directory, trust stores and the client key PEM are read with `File.ReadAllText` and `FileStream`. No owner, mode or symlink checks are applied. `CertificateOptionsLoader` and the key-file path do apply them. The client key PEM may also be unencrypted on disk.

**Scenario.** Anyone who can write the CA directory adds a root and can then intercept Vault traffic, including the token.

**Fix.** Open these files through `TrustedFile`. For the key PEM, either require an encrypted key or apply the key-file trust rules.

### L3. Vault client private key persists in the OS key store

**Where:** [VaultTlsOptions.cs:401](../src/HkdfGuard.Integration.HashiCorpVault/VaultTlsOptions.cs#L401)

**Problem.** On non-Linux platforms a PEM client certificate is re-imported with `X509CertificateLoader.LoadPkcs12(pkcs12, null)` using default storage flags. The result is held only in a lambda closure and never disposed. On Windows this should leave a key container on disk after a crash or exit, and similarly a keychain item on macOS.

**To do.** Reproduce on Windows by checking `%APPDATA%\Microsoft\Crypto` before and after. Then import with `EphemeralKeySet` where the platform's TLS stack accepts it, and tie the certificate's lifetime to the handler so it is disposed.

### L4. Certificate loader leaves key containers behind

**Where:** [CertificateOptionsLoader.cs:40](../src/HkdfGuard.Options.Certificate/CertificateOptionsLoader.cs#L40)

**Problem.** Same shape as L3. `X509KeyStorageFlags.DefaultKeySet` leaves a key container if the certificate is never disposed, which contradicts the "not persisted" statement in its documentation. In `Reimported`, the unencrypted PKCS#12 export also sits briefly in an ordinary, unpinned array.

**To do.** Reproduce on Windows. Then fix the flags or the documentation, and move the export to pinned memory that is zeroed afterwards.

### L5. TLS options may silently not apply to a started handler

**Where:** [VaultTlsOptions.cs:164](../src/HkdfGuard.Integration.HashiCorpVault/VaultTlsOptions.cs#L164)

**Problem.** `ApplyTo` sets callbacks on `handler.SslOptions` of a caller-supplied `SocketsHttpHandler`. If that handler has already sent a request, the runtime is believed to ignore or reject later changes. A private-CA restriction would then fall back to operating-system trust with no error.

**To do.** Write a test that sends a request, calls `ApplyTo`, then connects to a server with an untrusted certificate. If the connection succeeds, make `ApplyTo` detect the condition and throw, or accept only handlers the library builds.

### L6. `VAULT_ADDR` echoed whole in an exception

**Where:** [VaultClientOptions.cs:187](../src/HkdfGuard.Integration.HashiCorpVault/VaultClientOptions.cs#L187)

**Problem.** An unparsable environment value is quoted verbatim in the `FormatException` message. An address with credentials in its userinfo part ends up in logs, bypassing the redaction used elsewhere in the client.

**Fix.** Name the variable and the reason. Leave the value out.

Related, lower priority:

- A non-JSON error body is copied to the heap, and up to 1 KiB of it into `Exception.Message`.
- `RequestUri` on exceptions keeps the query string.
- Loopback is decided by host name (`localhost`, `loopback`), not by resolved address.

### L7. Pipeline file names collide

**Where:** [SecretPipelineWriter.cs:86-97](../src/HkdfGuard.Pipeline/SecretPipelineWriter.cs#L86-L97)

**Problem.** `GetFileName` replaces both `/` and `#` with `__`, so `a/b`, `a#b` and `a__b` all become `a__b`. The AAD binds only the mapped name. Collisions are refused only within one writer instance, so two runs sharing a key version can overwrite each other, and a value written for one name decrypts as another.

**Fix.** Use an injective mapping (escape `_` as well, or percent-encode), or bind the original name in the AAD. Either changes the on-disk format, so it needs a version step.

### L8. A secret containing `${…}` is treated as a template

**Where:** [ResolvingProtectedCacheCollection.cs:424](../src/HkdfGuard.Integration.ConfigurationResolver/ResolvingProtectedCacheCollection.cs#L424)

**Problem.** Any value from a template source that contains `${…}` is parsed as a template. For a secret that happens to contain that sequence, the inner text becomes a .NET string in `ConfigurationKeyException.Key`, or another value is substituted into the secret.

**Fix.** Mark template values explicitly instead of detecting them by content, or provide an escape and document it.

### L9. Root imports Python from the working directory

**Where:** [provision-linux-test-key.sh:255-264](../scripts/provision-linux-test-key.sh#L255-L264)

**Problem.** `python3 -c 'import sys, tomllib…'` runs under sudo. `python3 -c` puts the current directory first on the import path, so a `tomllib.py` in the directory the script is run from executes as root.

**Reproduction.** Place a `tomllib.py` that writes a marker file in the current directory, then run the same `python3 -c` line.

**Fix.** Use `python3 -I -c …`.

### L10. Existing Windows key root is trusted as found

**Where:** [provision-windows-test-key.ps1:281](../scripts/provision-windows-test-key.ps1#L281)

**Problem.** If `%SystemDrive%\HkdfGuardKeys` already exists, the script uses it without checking its owner or ACL. Any authenticated user can create a folder at the drive root first. On first creation there is also a short window with inherited permissions.

**Fix.** Verify the owner is Administrators or SYSTEM and that no non-administrative principal has write access. Otherwise refuse. Create the folder with an explicit security descriptor.

### L11. Third-party code runs before and during signing

**Where:** [HkdfGuardPackaging.ps1:60-80](../scripts/HkdfGuardPackaging.ps1#L60-L80), sign job in [release.yml](../.github/workflows/release.yml)

**Problem.**

- Tests run in the same workspace before the unsigned build output is uploaded for signing. A compromised test dependency could alter what gets signed.
- `dotnet pack` runs after `azure/login` in the sign job, so package build logic runs while the Azure session is live.

Lock files and locked-mode restore currently hold this.

**Fix.** Upload the build output before running tests, or test a copy. Run `dotnet pack` before `azure/login`.

### L12. Documented provenance check is too loose

**Where:** [README.md:1404-1418](../README.md#L1404-L1418)

**Problem.** `gh attestation verify --repo` accepts an attestation produced by any workflow in the repository.

**Fix.** Document `--signer-workflow <owner>/<repo>/.github/workflows/release.yml` together with `--source-ref refs/tags/vX.Y.Z`.

### L13. Docker image bakes in the working tree

**Where:** [Dockerfile](../Dockerfile), [.dockerignore](../.dockerignore)

**Problem.** `COPY . .` with a `.dockerignore` that excludes only `**/runtimes/` copies `.git`, local `*.runsettings` and `.env` files into the image. Those can carry test cloud credentials. The base image is also referenced by a mutable tag.

**Fix.** Add `.git`, `**/*.runsettings`, `.env*`, `**/bin`, `**/obj` and `BenchmarkDotNet.Artifacts` to `.dockerignore`. Pin the base image by digest.

### L14. Test-only access in shipped assemblies

**Where:** `InternalsVisibleTo` items in the shipped project files under [src/](../src/)

**Problem.** The shipped assemblies grant internal access to unsigned assembly names such as `HkdfGuard.Benchmarks` and `*.Test`. Nothing is strong-named. Any assembly given one of those names can call internals, including the `PipelineDataProtector` constructor that takes a DEK and the internal key accessors. The documentation says a DEK is never accepted from outside.

**Impact.** Internals are not a security boundary against code already in the process. This matters for the accuracy of the documented guarantee.

**Fix.** Make the `InternalsVisibleTo` items conditional on non-release configurations, or strong-name the assemblies and include the public key.

### L15. Same-key-file guards compare path strings

**Where:** [NativeCryptoProviderFactory.cs](../src/HkdfGuard.Native/NativeCryptoProviderFactory.cs) (`AlgorithmByKeyFile`), [KeyRingBuilder.cs](../src/HkdfGuard.DataEncryptionKey/KeyRingBuilder.cs)

**Problem.** The "one DEK, one algorithm" and "one key file, one version" guards key on the path string. A symlink or an alternate spelling of the same file bypasses them.

**Impact.** No cryptographic break, because the ChaCha20-Poly1305 key is derived from the DEK through a KDF and so differs from the AES key. The guard just does not hold as stated.

**Fix.** Key on the resolved path, or on device and inode from the handle `TrustedFile` already opens.

### L16. Key version and algorithm are not authenticated

**Where:** [AeadValueCodec.cs](../src/HkdfGuard.CryptoProvider.Managed/AeadValueCodec.cs), [DataProtector.cs](../src/HkdfGuard.DataEncryptionKey/Protector/DataProtector.cs)

**Problem.** The AAD is the purpose name only. The version in `enc::v{version}::…` selects the key but is not itself authenticated. Any holder of any key version still registered in the ring can therefore produce values that are accepted for any purpose. Example: a pipeline DEK that leaked but was left registered.

**To do.** This is a design decision, not a bug. Either document that leaving a version registered means continuing to trust its holder for every purpose, or add a per-version allowed-purpose restriction. The README already says old versions need not stay registered. Say why.

---

## Minor notes

No scenario with real impact was found for these. Fix when touching the code nearby.

**Native loading and trusted files**

- **macOS revocation:** the macOS loader's signature check does not enforce revocation. The Windows loader checks it but soft-fails.
- **macOS ACLs:** the mode-bit checks in the loader and in `TrustedFile` do not see extended ACLs. Only the owner or root can set those.
- **Linux environment check:** `ReadEnvironment` decodes `/proc/self/environ` lossily, so a non-UTF-8 `LD_AUDIT` path can read as missing. A module named there has already run by that point.

**Secret hygiene**

- **Native decrypt failure:** managed code relies on the native contract to leave `result` clean and does not zero it itself.
- **Partial plaintext:** `Encoding.UTF8.GetChars` into a caller buffer that is too small can leave partial plaintext in it.
- **Google payload:** the secret sits in a movable `ByteString` until zeroed.
- **Budget order:** the encryption budget is consumed before the result size is validated.

**Input handling**

- **Unbounded `stackalloc`:** [Thumbprints.cs:22](../src/HkdfGuard.Options.Certificate/Thumbprints.cs#L22) sizes a stack buffer from a configuration string.
- **Format marker:** `HasFormatMarker` matches an exact prefix, so a value with leading whitespace or a BOM reads as plain or missing.
- **JSON property match:** `SecretJsonBody` matches property names case-sensitively, where the AWS unmarshaller may not.
- **Response name:** AWS and Azure responses are not checked against the requested secret name.

**Build and test hosts**

- **Action pins:** four SHA pins carry version comments that could not be matched to a known release: checkout "v4.4.0", setup-dotnet "v6.0.0", azure/login "v2.3.1", NuGet/login "v1.2.0". Check each with `git ls-remote`.
- **Linux test hosts:** provisioning sets a host-wide `security_model = "developer"` policy, and RPM hosts get no package verification equivalent to the dpkg check.
- **Windows test hosts:** membership of the Deployers group is left in place after `-Remove`.
- **Signing tool override:** `HKDFGUARD_SIGNTOOL` replaces the signing tool path without validation.

---

## Reviewed and found sound

Listed so that fixes do not disturb them and a later review can skip them.

- **AEAD sessions:** random 96-bit nonces, a 2^31 per-key budget with a warning at 2^28, a per-operation cipher pool, and plaintext zeroed on every path.
- **Value format:** strict canonical base64, one spelling per version, length cap before any work.
- **Purpose binding:** strict UTF-8, ASCII-only case folding, reserved cache prefix, injective cache name escaping.
- **Key ring:** rotation, retirement and disposal ordering. Application loggers and listeners cannot affect key ownership.
- **Native loaders:** no fallback path on any platform, a post-load check of what was actually mapped, pinned root plus profile EKU plus minimum version on Windows, component-by-component symlink resolution on Linux.
- **Native binding:** reference counting, NUL and surrogate refusal, overlap refusal, written-count validation.
- **Vault client:** token lifecycle, header and path injection, redirect rules, address validation, response size caps, retries, proxy handling, logging.
- **Caches and configuration:** cloud SDK interception ordering, JSON scanners, single-flight concurrency, fail-closed encrypted configuration, certificate thumbprint, validity and password handling.
- **CI:** no script injection, no `pull_request_target`, least-privilege permissions, lock files with locked mode, NuGet source mapping, signing plugin pinned by SHA-256, thorough signature assertions.

## Not covered

- The native library.
- GitHub, Azure and nuget.org settings (see [M2](#m2-every-release-gate-lives-in-a-file-the-tag-pusher-controls)).
- Windows and macOS runtime behaviour.
- The internals of the ConfigurationResolver package and the generated Vault code, beyond a skim.
