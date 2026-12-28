# HKDFGuard security review, 27 December 2026

> This report describes unfixed weaknesses across all the HKDFGuard repositories. Keep it private until they are fixed.

## Contents

1. [Summary](#summary)
2. [Scope and method](#scope-and-method)
3. [Medium findings](#medium-findings)
4. [Low findings](#low-findings)
5. [Informational findings](#informational-findings)
6. [Candidates disproved or dropped](#candidates-disproved-or-dropped)
7. [Status of earlier reviews](#status-of-earlier-reviews)
8. [What was checked and found sound](#what-was-checked-and-found-sound)
9. [Not covered](#not-covered)

## Summary

No Critical or High findings. One Medium finding, a local denial of service in the Ruby port. The rest are Low or informational, and many of the Low findings are a check that one language port has and another lacks.

Suggested order of work:

1. M-1, the Ruby `flock`.
2. R-1 and R-2, the macOS tag binding and the Windows MSI gate, and confirm the GitHub environment and tag-ruleset settings (R-3).
3. P-1, the Node `DT_RPATH` check.
4. The remaining cross-port differences, taking each from the port that already has it.

## Scope and method

Repositories: `hkdfguard-native-linux`, `-native-mac`, `-native-windows`, `-dotnet`, `-go`, `-java`, `-node`, `-python`, `-ruby`.

Eighteen parallel reviewers each took one slice: native loading, crypto and key handling; or caches, network clients, pipeline and release. The lead reviewer then checked a subset of the findings.

Each finding carries one of these statuses:

| Status | Meaning |
|---|---|
| Verified | The lead reviewer checked it in the source, or tested it |
| Reported | A slice reviewer traced it in code; not checked a second time |
| Plausible | Depends on behaviour nobody verified; the finding says what |

Limits: the real libraries and packages were not built or run. macOS and Windows code was reviewed by reading only. Some slice reviewers ran small standalone probes, noted where relevant.

Paths are given as `<repo>/<path>:<line>`.

## Medium findings

### M-1. Any local reader can block trusted-file reads (Ruby)

**Status:** Verified
**Location:** `hkdfguard-ruby/gems/hkdfguard-securefile/lib/hkdfguard/secure_file/unix_system.rb:52-83`

`TrustedFile` opens the file and takes a shared `flock`, trying ten times at 50 ms intervals before raising `IOError`. `flock` needs only a read descriptor, so anyone who can read the file can hold an exclusive lock. The code comment says so.

- **Attack:** an unprivileged local user runs `flock -x /etc/app/tls.pem sleep infinity`. Read access is normal for a 0644 certificate or a ciphertext secrets file.
- **Impact:** every read of that file fails. The service cannot start or reload its certificate, key or secrets while the lock is held. No confidentiality or integrity impact.
- **Fix:** drop the lock. The .NET port removed it for this reason (`TrustedFile.cs`).

## Low findings

### Release and supply chain

#### R-1. macOS release tag signature is not bound to the built commit

**Status:** Verified (the workflow text); the git behaviour of `verify-tag` on a moved ref was not executed
**Location:** `hkdfguard-native-mac/.github/workflows/release.yml:96-113`

The signature step re-fetches the tag by name and verifies whatever object it then points to. The version and on-main checks use the commit that triggered the run.

- **Attack:** someone with tag-push access, but no signing key, pushes an unsigned tag on a `main` commit, then moves the ref to an older signed tag object while the `test` job runs. It also needs the `release` environment approval, and a tag ruleset would block the move.
- **Impact:** a package is signed, notarized and published without the signer's key.
- **Fix:** require the tag's commit to equal `GITHUB_SHA` and its `tag` header to equal the ref name, as the .NET, Go and Ruby workflows do. Windows already checks the commit.

#### R-2. Windows MSI content gate is incomplete

**Status:** Verified for the `Registry` rows; the rest Reported
**Location:** `hkdfguard-native-windows/scripts/Build-Msi.ps1:348-431`

This gate sits between the credential-less WiX job and the production signature. It pins the custom actions, the binary and the cabinet, but:

- `Registry` rows are checked for presence only, so extra rows pass.
- File components are not tied to the checked install directory.
- The `Property`, `Component`, `Feature`, `Upgrade`, `LaunchCondition` and sequence rows are barely checked.

- **Attack:** an attacker who controls the unsigned MSI (compromised WiX toolchain or job) adds HKLM writes, such as a weakened `Software\Policies\HkdfGuard` or a `Run` value, or redirects the files to a user-writable folder that a LocalSystem action then runs from. The DLL-planting step of that second variant is Plausible only.
- **Impact:** a validly signed and attested installer that weakens policy or runs attacker code as SYSTEM.
- **Fix:** compare the full row sets of those tables against exact expected lists, as is done for `CustomAction`.

#### R-3. Release gates depend on repository settings

**Status:** Reported; settings are not visible from the checkouts

A tag push runs the workflow file of the tagged commit, so in several repositories the only hard barrier is the `release` environment's required reviewers, plus a ruleset restricting who may create, move or delete `v*` tags. Linux overlay images are pushed and cosign-signed with no draft step. **Fix:** confirm both settings in every repository.

#### R-4. Other release items

All Reported.

| Item | Location | Fix |
|---|---|---|
| Release zip packs everything in `dist\win-*`, though only two binaries are signer-verified (Plausible) | `hkdfguard-native-windows/.github/workflows/release.yml:376-402` | Zip an explicit list; fail on other files |
| Linux packages build with `--all-features`, so the `pipeline` feature is on, contrary to the docs | `debian/rules:24`, `packaging/rpm/hkdfguard.spec:120`, `docker/entrypoint-build.sh:31` | Name features, or correct the docs |
| `hkdfguard-pipeline` binary is not a release asset, so it has no provenance | `hkdfguard-native-linux` release workflow | Add it to the attested assets |
| Hosted checks for GitHub alert #39 recorded as pending | `docs/specs/github-advanced-security-remediation.md:95-99` | Complete them |
| No `dependabot.yml`; pinned actions and dependencies have no update path | `hkdfguard-python/.github/` | Add one |
| Release signs in the same job that runs `mvnw deploy` (earlier L-01, still open) | `hkdfguard-java/.github/workflows/release.yml` | Split the jobs |
| Release check compares only the main jars; POMs, sources and javadoc are signed unchecked | same file | Compare them too |
| `configure-trusted-publishing.sh` reports success for any existing publisher | `hkdfguard-node/scripts/configure-trusted-publishing.sh:66-72` | Compare repository, workflow and environment |

### Native libraries

#### N-1. Plaintext DEK file left on disk when export fails (Linux pipeline tool)

**Status:** Verified
**Location:** `hkdfguard-native-linux/pipeline/src/main.rs:826-848`

`export_plain` writes `--plain-dek-file` before creating `--out` and the manifest. A later failure returns an error without removing the DEK file, and the message does not mention it. No attacker is needed to trigger it (a read-only or full parent of `--out` is enough). The base64 DEK, mode 0600, may then be picked up by a later step, cache or artifact upload. **Fix:** write the manifest first, or remove the DEK file on any later failure.

#### N-2. DEK-keyed HMAC runs on an unprotected stack at session reveal (Linux)

**Status:** Reported; residue is Plausible
**Location:** `hkdfguard-native-linux/src/aead/format.rs:110-116`, called from `src/aead/cache.rs:1175`; lesser case in `src/aead/keys.rs:8-13`

The `hmac` crate is used without zeroization, so its 64-byte key block (the DEK, padded) stays on the calling thread's stack, outside the protected slab. `docs/specs/aead-sessions-v1.md` §7.4 requires this derivation in staging. A standalone probe found no residue with `lto=true` (the shipping profile) and a full DEK copy without LTO. The shipped binary and other targets were not tested. **Fix:** derive in the staging scratch or on the wiped stack the delivery code uses, and extend the stack-scan test to session open and refresh.

#### N-3. Session cache identity omits some token state (Windows)

**Status:** Plausible (the omission is in the code; that Windows would deny these tokens was not tested)
**Location:** `hkdfguard-native-windows/src/aead_identity.cpp:88-162`

The identity ignores the user SID's deny-only attribute, the write-restricted flag, user and device claims, device groups and process trust level. In a host that impersonates narrowed tokens of the same user and logon session, a narrower token could use a session that a broader one opened. It gains use of the key, not its bytes. **Fix:** add these to the digest and update spec §5.1.

#### N-4. macOS loader trusts admin-group-writable parents (Go and .NET)

**Status:** Plausible (depends on the host's folder modes)
**Location:** `hkdfguard-go/native/macpolicy.go:99-103`; `hkdfguard-dotnet/src/HkdfGuard.Native.Interop/Internal/MacOsNativeLibraryLoader.cs:97-102,590-598`

`/Library` and `/Library/Application Support` are accepted when group-writable by `admin`, without requiring the sticky bit. A non-sudo admin member could swap the `HkdfGuard` folder between verification and `dlopen`; the post-load check fires after the initializers ran. **Fix:** require the sticky bit, or drop the exemption.

#### N-5. Java `verifyPrivateFolder` checks a different path from the one written

**Status:** Call sites Verified; later writes not traced
**Location:** `hkdfguard-java/hkdfguard-securefile/.../SecureFileSystem.java:38-40`, `hkdfguard-pipeline/.../SecretPipelineWriterBase.java:305-306`

The check normalises `..` textually; the writer uses the original path, which the kernel resolves after following symlinks. With an output folder such as `/tmp/stage/../out` and `stage` pre-created as a symlink, the check passes on one folder and output lands in another. It needs an unusual configured path. .NET normalises the same way (`SecureFileSystem.cs:84`); whether it writes through the original path was not checked. **Fix:** refuse `.` and `..`, or write through the checked path.

#### N-6. Managed session may zero a key the cipher is still reading (Python)

**Status:** Plausible; `cryptography` 50.x was not available to inspect
**Location:** `hkdfguard-python/packages/hkdfguard-cryptoprovider-managed/.../_session.py` (`close`, `try_encrypt`); same pattern in `_pipeline.py`

`close()` wipes the key `bytearray` with no in-flight gate. If the cipher keeps a reference instead of a copy (believed possible for ChaCha20-Poly1305 on builds against OpenSSL below 3.2), an encrypt racing a close would run under an all-zero key and report success. **Fix:** reference-count in-flight operations, as `NativeCryptoProvider` does.

### Cross-port differences

#### P-1. Node Linux loader has no `DT_RPATH` check

**Status:** Verified
**Location:** `hkdfguard-node/packages/native-interop/src/linux.ts:147-160`, `elf.ts:22-25`

.NET, Go, Java, Python and Ruby check the executable's `DT_RPATH` before `dlopen`; Node does not parse it. In a test on glibc 2.43, a dependency planted in an executable's RPATH folder was loaded and its constructor ran. It needs the `node` binary (or the add-on) to carry a `DT_RPATH` naming a folder the attacker can write. The add-on's own RPATH case was not separately tested. **Fix:** port `VerifyExecutableSearchPath` and cover the add-on.

#### P-2. Secret names reach logs and traces with sensitive logging off

**Status:** Node Verified; others Reported

No secret values are exposed.

| Port | Where |
|---|---|
| Node | `packages/diagnostics/src/telemetry.ts:160-167`, `logging.ts:69-73`; no redaction layer |
| Ruby | `hkdfguard-diagnostics/.../component_telemetry.rb:50-68`; AWS SDK errors (wording Plausible) and JSON secrets file member names are recorded raw |
| .NET `VaultClient` | `VaultClient.Requests.cs:395,491` log request paths on retry and redirect |

**Fix:** port .NET's `LoggedException` redaction to Node and Ruby; redact or document the `VaultClient` paths.

#### P-3. `VAULT_SKIP_VERIFY` from the environment disables TLS verification

**Status:** Reported
**Affects:** .NET (`VaultClientOptions.FromEnvironment`), Java (earlier L-03, still open), Python (`_options.py`, `_tls.py`), Ruby (`vault_tls_options.rb:303-306`)

Each logs a warning and continues; in .NET the warning appears only if a logger was supplied. Node requires `allowInsecureFromEnvironment`, and Go refuses `InsecureSkipVerify`. **Fix:** require an explicit opt-in.

#### P-4. Go Azure Key Vault cache and writer accept configurations .NET refuses

**Status:** URL check Verified; the rest Reported
**Location:** `hkdfguard-go/internal/answercheck/answercheck.go:39-49`, `cache/azurekeyvault/cache.go:95-125`, `pipeline/azurekeyvault/writer.go:90-103`

A vault URL with user info, a path, query or fragment is accepted, as is `DisableChallengeResourceVerification`, which can send the bearer token to whatever a server's challenge names. Both need application misconfiguration; the impact in the Go SDK was not verified. **Fix:** match `KeyVaultClientChecks.cs`.

#### P-5. Azure error bodies are read without a limit (Python)

**Status:** Reported
**Location:** `hkdfguard-cache-azurekeyvault/.../_capture.py:67-110` and the pipeline equivalent

A non-200 body is read whole, and any JSON object under 1 MiB is passed to the SDK with only top-level `value` blanked. An endpoint the attacker controls can exhaust memory or put chosen text in logs. .NET caps at 64 KiB and requires the `{"error":{...}}` shape. **Fix:** do the same.

#### P-6. Ruby Google cache treats any HTTP 404 as "secret missing"

**Status:** Verified
**Location:** `hkdfguard-ruby/gems/hkdfguard-cache-googlesecretmanager/lib/hkdfguard/cache/google_secret_manager.rb:88-92`

A wrong endpoint or a gateway 404 reads as missing, so a collection can fall through to a lower-priority source. The Ruby Azure and Vault caches, and .NET, require the store's own error. **Fix:** require `error.status == "NOT_FOUND"`.

#### P-7. Ruby accepts a plaintext PEM key when a password is required

**Status:** Verified (code); OpenSSL behaviour confirmed by a standalone script
**Location:** `hkdfguard-ruby/gems/hkdfguard-options-certificate/lib/hkdfguard/options/certificate/loader.rb:197-223`

Only the `ENCRYPTED PRIVATE KEY` label is checked, and `OpenSSL::PKey.read` ignores the password for an unencrypted body. It needs someone who can already write the key file, so it defeats a control rather than escalating. The unencrypted key copies are also left unwiped. **Fix:** require the DER to be `EncryptedPrivateKeyInfo`.

#### P-8. Go pipeline temp-file name is too long for long secret names

**Status:** Verified
**Location:** `hkdfguard-go/pipeline/rootwrite.go:164-172`

The temp name adds 22 characters to the file name, so a valid name of 234 to 255 bytes fails with `ENAMETOOLONG` partway through a run, leaving a mix of old and new ciphertexts. **Fix:** use a random-only name, as .NET does.

#### P-9. No network or FUSE filesystem refusal for trusted files

**Status:** Reported for .NET; the lead reviewer's text search found no such check in Java or Ruby either
**Present in:** Linux native (`src/secure_file.rs:555-578`), Go, Node
**Absent in:** .NET (documented in `TrustedFile.cs`), Python (documented in `_unix.py`), Java, Ruby

A FUSE daemon reports whatever owner and mode it likes. Exploiting it needs a user-mountable FUSE path under trusted parents, or an untrusted network share. **Fix:** check `statfs` on the file and each folder.

#### P-10. Unbounded per-spelling cache growth

**Status:** Reported
**Affects:** Go `cache/filepersecret` and the resolver collection; Python file-per-secret cache and resolver; Java resolver plain-source map

On case-insensitive stores each spelling of a name is cached separately, with no cap. It matters only if untrusted input chooses lookup names. .NET's file-per-secret cache folds case. **Fix:** key by folded name, or cap.

#### P-11. Windows private-folder check looks only for a reparse point

**Status:** Reported
**Affects:** .NET `SecureFileSystem.VerifyPrivateFolder`, Python `pipeline/_writer.py:588-608` (the .NET pipeline writer behaves the same)

No owner, ACL or ancestor check. Another local principal with write access could pre-plant or swap output files; values are still authenticated on read. **Fix:** check owner and DACL, or document it.

#### P-12. Ruby AWS capture buffer is not wiped on exceptions

**Status:** Code Verified; which exceptions escape the SDK is Plausible
**Location:** `hkdfguard-ruby/gems/hkdfguard-cache-awssecretsmanager/lib/hkdfguard/cache/aws_secrets_manager.rb:94-106`

`Timeout`, `Thread#kill` or `Interrupt` during the send can leave the 1 MiB body, holding the secret, unwiped. **Fix:** wipe in an `ensure`.

#### P-13. Java cache names are logged unquoted (log forging)

**Status:** Reported
**Location:** `hkdfguard-java/hkdfguard-diagnostics/.../HkdfGuardLog.java:79-87`

With sensitive logging on, a name containing CR/LF forges log lines; other call sites use `LogText.quote`. **Fix:** quote it here too, and in the span attribute.

#### P-14. Ruby writes store error text to the logger unescaped

**Status:** Reported
**Location:** `https_reader.rb:29-31`, `hashicorp_vault.rb:199-201`, `diagnostics/log.rb`

A store or gateway returning newlines in an error message can forge log lines. **Fix:** replace control characters.

## Informational findings

All Reported unless marked.

### Linux native

- `pkcs11.pin_state_dir` ancestors are checked after `canonicalize` and skipped if it fails (`src/provider/pkcs11.rs:634`). Needs a misconfigured policy path; impact is denying PKCS#11 logins.
- The signing seed is unlinked without overwrite if its own write fails (`src/bin/hkdfguard.rs:3393`).
- `hkdfguard_rewrap_dek` and the harden-process flags have no fuzz target.
- Rewrap swallows an `mlock` failure without the 1012 audit event sessions emit (`src/rewrap.rs:36-50`).
- `docs/unsafe-audit.md` says sixteen exports; there are twenty.
- `Error::ClockNotSet` maps to `INTERNAL_ERROR`, which the header describes as a caught panic.
- ADR-0006 states a 1 MiB frame bound and a fuzzed parser; the code allows 32 MiB and has no such fuzz target. `dek-delivery-v1.md` §5.5 still says `retire` removes lock files.
- A `fork` from a signal handler or callback during an in-flight encrypt would continue against a wiped slab. The header already tells callers to avoid this.

### Both native headers

- The encryption budget is dropped when a session ends below 2^16 encryptions. That was a recorded maintainer decision (D4), but both `hkdfguard.h` files still say it is "kept across idle evictions" (Verified for Linux). A caller that opens and releases per item never reaches the limit check.

### macOS native

- A tag on a non-main commit could carry a release workflow without the checks; see R-3.
- `MachineScopeTestOverrides`, `setupMinDelayOverrideForTests` and `auditCapture` compile into the release dylib and are missed by the seam check (`build-dist.sh:479`). Not reachable from outside the process.

### Windows native

- Non-strict `hkdfguard_harden_process` does not cover threads created later, including the library's refreshers; the header overstates what memory stays protected.
- A session refresh reuses the token from open time, so removing group membership does not suspend sessions until restart. Document it.
- Windows refuses an envelope on declared lifetime, Linux on age. Windows is stricter; align the specs.
- Developer-model key-file trust is judged against the process token even while impersonating. Confirm this is intended.

### .NET

- 32-bit Windows function pointers use the default convention while the exports are cdecl; matters only if an x86 build ships (Plausible).
- The DEK copy is not zeroed on two `AeadCryptoSession` constructor failure paths.
- A custom `IEncryptedFormatProvider` gets no damaged-ciphertext detection unless it overrides `HasFormatMarker`.
- Without `Thumbprint`, the latest-expiring certificate matching the subject is chosen; no chain or EKU validation.
- Remote caches have no time-based expiry, so upstream rotation is not picked up until key retirement. Documented; confirm it is intended.
- The Vault token header is visible to in-process HTTP diagnostics while a request is in flight (Plausible).
- The Vault pipeline and cache parse the `data` object slightly differently.

### Go

- `securefile/acl_darwin.go:123` refuses any file whose ACL has a deny entry with inheritance flags. Fails closed; .NET does not do this.
- The rpm fallback comment overstates its isolation (`native/kms_linux_sys.go:64-74`).
- The `RequireProtectedSignature` comment says it adds nothing on Linux; the header says it also checks for a tracer.
- The reserved protector-name check covers only the cache prefix (also .NET and Java).
- Vault error bodies are unbounded (documented); .NET caps them at 64 KiB.
- `RemoteCache` shares in-flight fetches per spelling, contrary to the `SecretStore` contract.
- The pipeline creates the output folder before verifying it (.NET too).

### Java

- The macOS loader runs the shadowing check after the signature check, has no dependency-shadowing check, and does not re-check the signature after load.
- JCA providers are not named, though the Javadoc says SunJCE is used.
- README is stale on health-check output and the Spring Boot version.
- `JsonReader` does not validate UTF-8 inside strings.
- `ServerNameTrustManager` verifies the configured name while SNI carries the address host.
- The JSON secrets cache rethrows one remembered exception instance to all threads.
- Token-lookup id omission is keyed on the pre-redirect path.
- Earlier I-21 and I-22 residuals: the OSV scan ignores pagination; `ubuntu-latest` in one job; a stale version comment; `gh release create` without `--verify-tag`; a bearer value not masked.

### Node

- `checkHash` uses `in`, so `'constructor'` passes the check; downstream still rejects it (`options-certificate/src/keys.ts:55`).
- `createPrivateKey` leaves a key copy in OpenSSL memory until garbage collection, contrary to the comment.

### Python

- `NCryptKey.close()` can race sign or decrypt on Windows.
- Interop `resolve_trusted` accepts `file/` for a non-directory; no attacker-reachable path found.
- RSA PKCS#1 v1.5 decrypt through OS keys returns a distinguishable padding error.
- A caller-supplied `ssl_context` is used live, not copied (documented).
- `VaultClient.read_raw` has no body timeout or size limit (documented).
- The custom-header guard is narrower than its docstring.
- With sensitive logging on, names are logged unescaped.

### Ruby

- The macOS loader parses dependencies but never checks them after load, and reads the startup environment last-value-wins.
- The Windows publisher-subject comparison does not quote values; the pinned root and EKU still apply.
- Azure credential parse errors keep the JSON parser's error as `cause`, which could carry a token fragment (Plausible).
- The Rails how-to selects the native provider only when `Rails.env.production?`, and should be checked for preload-and-fork.
- With `max_resolution_depth` of 2 or more, whoever writes one value can pull another allowed key's value into it. Document it.

## Candidates disproved or dropped

- **Caller-library `DT_RPATH` hijack (Python).** Disproved by test on glibc 2.43: for an absolute-path `dlopen`, the calling library's `DT_RPATH` is not searched. Only the executable's is, and Python checks that.
- Truncated GCM tags and pooled cipher reuse (Ruby): not exploitable. ChaCha20-Poly1305 reuse rests on reading only.
- GC compaction during Fiddle calls (Ruby): inputs are copied to native buffers first.
- Fork while `SETUP_GATE` is held (Linux): documented in the header.
- Rewrap metadata read by path (Linux): the folder owner gains nothing.

## Status of earlier reviews

| Review | Result |
|---|---|
| Linux, December | Fixes checked are present. N9 is incomplete (see Informational). F13 was closed as not reproduced and not re-examined |
| macOS, 18 December | Fixes checked are present; L1d was not re-checked. R-1 is a residual of B7 |
| Windows, December | Fixes present. AEAD-9 is recorded as optional and not done. REL-1 and INST-2 are incomplete (R-2) |
| Java, 23 December | Fixes checked are present; L-15 and L-16 from a partial read. L-01, L-03 open; L-20, L-21, I-02, I-10, I-23 not re-checked; M-01 not checked on `main` |
| .NET L7, L8 | Present |
| Ruby (from git history) | Checked fixes present; L12 is incomplete (P-2) |
| Node | Claimed fixes checked are present |

Payload rollback protection was declined earlier and is not reported.

## What was checked and found sound

Summarised across the slice reviews. It reflects reading, not testing, and not every item was checked in every port.

- **Crypto:** KDF framing and domain separation, AAD binding, random 96-bit nonces with a 2^31 budget, 16-byte GCM tags, constant-time comparison of secrets, canonical base64 and version parsing. No downgrade path found.
- **C ABI and FFI:** signatures and status codes match the headers; length and overlap handling; outputs zeroed on failure; exceptions and panics contained.
- **Native loading:** fixed absolute paths, ownership and ACL walks, signature pinning on macOS and Windows. No environment, working-directory or app-local hijack found beyond P-1 and N-4.
- **Signed delivery:** signature verified before any secret is touched, host and service binding, replay checks.
- **File trust:** symlink, ownership, mode and ACL checks, bounded reads, atomic writes.
- **Network clients:** TLS verification on by default, restricted redirects, bounded bodies in most places, names validated before URL construction.
- **Configuration resolvers:** default depth 1, allow-listed keys, no environment, file or code-evaluation providers built in.
- **CI:** no `pull_request_target`, actions pinned by commit SHA, least-privilege permissions, no untrusted `${{ }}` in scripts, OIDC publishing for NuGet, npm, PyPI and RubyGems.

## Not covered

- Generated Vault client code in each port (mostly the generators were reviewed).
- Third-party SDK and dependency internals, and published advisories for dependencies (no network).
- Parts of the Windows and macOS command-line tools, and some small files in several ports.
- Test code.
- Whether pinned action SHAs match the tags in their comments.
- GitHub repository, environment and package-registry settings.
- Line-by-line parity between ports; most comparisons were targeted.
