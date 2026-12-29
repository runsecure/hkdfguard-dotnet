# HKDFGuard security review, language bindings and remaining native findings, 29 December 2026

> This report describes unfixed weaknesses across the HKDFGuard repositories. Keep it private until they are fixed.

Rechecked against the commits listed under [Scope and method](#scope-and-method). Fixed findings have been removed, and partly fixed ones now describe only what remains.

## Contents

1. [Summary](#summary)
2. [Scope and method](#scope-and-method)
3. [Release settings to confirm](#release-settings-to-confirm)
4. [Medium findings](#medium-findings)
5. [Low findings, language bindings](#low-findings-language-bindings)
6. [Low findings, native libraries](#low-findings-native-libraries)
7. [Release notes to correct](#release-notes-to-correct)
8. [Documented behaviour to confirm](#documented-behaviour-to-confirm)
9. [Findings removed in this update](#findings-removed-in-this-update)
10. [Remediation steps](#remediation-steps)
11. [Not covered](#not-covered)

## Summary

There are no Critical findings and no confirmed High finding. Of the nine original Medium findings, eight are fixed and one (M-8) remains. The recheck found two more Medium items: R-1, since fixed, and R-2, which became wider as a side effect of the fixes. Everything else is Low, or Low to Medium where marked.

| ID | Affects | Medium finding |
|---|---|---|
| M-8 | Linux native and all bindings | Linux packages are unsigned and the library is not authenticated at load |
| R-2 | All bindings on Linux | The bindings refuse the library from the project's own container overlay (fixed in every binding; five not committed, .NET not compiled) |

S-1, the release settings, is still unconfirmed and would be High if the settings are missing.

IDs from the first version of this report are unchanged. `R-` marks items added by the recheck.

Sealed delivery on macOS and Windows was reported separately and is not repeated here.

## Scope and method

| Repository | First reviewed | Rechecked |
|---|---|---|
| `hkdfguard-dotnet` | `29c5dce` | `480847f` |
| `hkdfguard-go` | `8d662f5` | `8cd1c4f` |
| `hkdfguard-java` | `13754ef` | `b51cd21` |
| `hkdfguard-node` | `f84fe1d` | `549e5cb` |
| `hkdfguard-python` | `19a9adc` | `bc35171` |
| `hkdfguard-ruby` | `52c3032` | `8a5da70` |
| `hkdfguard-native-linux` | `b7a5df5` | `407d55a` |
| `hkdfguard-native-mac` | `9a66ae5` | `a957cd0` |
| `hkdfguard-native-windows` | `32b7dfe` | `fcf01a4` |

Seven reviewers rechecked every finding against the code and reviewed the fixes for new defects. The lead reviewer then checked most of the remaining items in the source.

| Status | Meaning |
|---|---|
| Verified | The lead reviewer checked the code or workflow text |
| Reported | A reviewer traced it in code; not checked a second time |
| Plausible | Depends on behaviour nobody verified; the finding says what |

"PoC" means a proof of concept was run.

What was run during the recheck:

- **Go:** the full check passes, apart from `native`, where one test fails because of the test machine's own policy file.
- **Node:** the tests of 14 packages pass on Linux.
- **Ruby:** the tests of seven gems pass.
- **Linux native:** selected suites were run. One command-line test and one pipeline agent test failed; the reviewer put both down to the test sandbox and did not rerun them elsewhere.
- **Not run:** any Windows or macOS code, and the .NET, Java and Python test suites. Fixes in those are confirmed by reading, with some separate scripts for Java and Python.

Paths are given as `<repo>/<path>:<line>` unless a section says otherwise.

## Release settings to confirm

### S-1. Release checks live in the tagged commit's own workflow file

**Severity:** High if the settings below are missing
**Status:** Reported; the settings can't be seen from the checkouts
**Affects:** every repository except `hkdfguard-node`, which releases by manual dispatch from `main`

Pushing a `v*` tag runs the copy of `release.yml` in the tagged commit. Someone who can push a tag, but should not be able to release, can tag a branch commit whose workflow has the checks removed. That job still receives the signing credentials and publishing tokens, because those trust the environment and file names and not the file's contents.

- **What holds:** a tag ruleset that limits who can create, move or delete `v*` tags, together with required reviewers on the release environment. Restricting the environment to `v*` tags does not help by itself, because the attacker's tag matches.
- **Windows:** signing now happens in `sign.yml`, called from `main`. That closes the gap only once `sign.yml` is on `main`, the Azure sign-in is tied to that workflow, and the old credential that trusts the environment alone is deleted.
- **Fix:** confirm the settings in all eight repositories. In the longer term, move to the Node model.

### Before the next release

- `sign.yml` is not yet on `main` in `hkdfguard-native-windows`, so a release will fail until it is merged. Its header also relies on a `CODEOWNERS` file that does not exist.
- `.github/release-signers` is not yet on `main` in the Java, Python and Ruby repositories. Any tag is refused until it is.

## Medium findings

### M-8. Linux packages are unsigned and the library is not authenticated at load

**Status:** Verified for the packaging; the loader behaviour is documented
**Location:** `hkdfguard-native-linux/packaging/build-deb.sh:47` (`--no-sign`); no RPM signing found under `packaging/`; `docs/installation.md:163` tells users to pass `--allow-unsigned-rpm`

Every binding now checks the recorded package version, but none checks the library's contents. Windows and macOS loaders check a signer.

- **Attack:** a swapped release file, or an administrator who skips the manual attestation check, installs cleanly, and every binding loads it.
- **Fix:** sign the RPMs and an apt repository. Optionally have the loaders check a signature shipped beside the library.

### R-2. The bindings refuse the library from the project's own container overlay (all bindings on Linux)

**Severity:** Medium, as a loss of function. It fails safely
**Status:** Fixed, not all committed. Committed for the library (`b849b61`) and Go (`125279c`). In the working trees for .NET, Java, Node, Python and Ruby. The .NET change has not been compiled or tested
**Location:** the Linux version check in each binding

The version check reads the version from dpkg or rpm. The documented `COPY --from=ghcr.io/runsecure/hkdfguard-overlay` leaves no such record, so a container built that way can't load the library from any binding.

- **Decision:** the library states its own version. A package record in the overlay was rejected: dpkg keeps every package in one file, so copying the overlay would replace the target image's own record.
- **Library:** from 0.9.5 on it carries an ELF note, owner `HKDFGuard`, type 1, holding the version as text. The format is in `hkdfguard-native-linux/src/version_note.rs`, and `packaging/check-shipped-binary.sh` refuses to ship a library without it.
- **Rule for every binding:** read the note before loading.
  1. If there is one, it decides. A malformed note, or two, is refused.
  2. If there is none, use the package record as today, but refuse a package recorded at 0.9.5 or later, because that package's file would have a note. This also closes R-11.
- **Tested:** the Go, Java, Node, Python and Ruby loaders were run in a sandboxed root filesystem laid out like the overlay, on arm64. Each loads the new library without a package record. A 0.9.4 library still loads from its package, and is refused without a record or with one of 0.9.5. The five note parsers gave the same answer on 20,000 mutated files.
- **Remaining:** build and test the .NET change, and run each binding's own CI. Rebuild any 0.9.5 packages made before the note was added: the new loaders refuse them. Add a CI test that loads the overlay's library from a binding.

## Low findings, language bindings

### Go

Paths are under `hkdfguard-go/`.

| ID | Finding | Location | Status | Fix |
|---|---|---|---|---|
| G-4 | Vault error bodies are still read without a limit when the application never called `ConfigureTLS`, such as with a local Vault Agent over plain HTTP | `internal/vaultcheck/vaultcheck.go:127`; installed at `tls.go:122` in both Vault modules | Reported, PoC | Install the limit in `New`, or refuse a client without it |
| G-5 | With `Options.REST`, Google Secret Manager responses are still unlimited. The default, gRPC, is now capped | `cache/googlesecretmanager/cache.go:66`, and the pipeline module | Verified | Limit the HTTP response body too |
| G-9 | Some names and server messages still reach errors unescaped | `cache/jsonsecretsfile/cache.go:286,321`, the Google modules' `errors.go`, `encryptedconfig/lookup.go:41,83,112`, `dek/options.go:200-231` | Verified for the first, Reported for the rest | Quote them as in the places already fixed |
| R-3 | **Low to Medium.** With `AllowRedirects`, a plain-HTTP loopback listener that redirects to an HTTPS Vault on another host no longer works: the loopback check is applied to every hop | `internal/loopback/loopback.go:56`, used by both Vault modules | Verified, PoC | Check only plain-HTTP hops, or document that this is unsupported |
| R-4 | A PKCS#12 file with no password that anyone can read is accepted, and its key returned, when `AllowSharedSecrets` and `AllowUnprotectedPrivateKey` are true and `RequirePrivateKey` is false. The documentation says this never happens | `options/certificate/loader.go:387` | Verified, PoC | Treat the file as protected only if it has a password, or if its key will be discarded |

### .NET

Paths are under `hkdfguard-dotnet/`.

| ID | Finding | Location | Status | Fix |
|---|---|---|---|---|
| D-12 | Template parse errors are still passed on unchanged. A test now shows that four malformed shapes don't leak a value, so safety rests on the pinned library's messages | `src/HkdfGuard.Integration.ConfigurationResolver/ResolvingProtectedCacheCollection.cs` (`ReadTemplate`, `Locate`) | Plausible | Rethrow with only the template name and position |
| R-6 | A Vault client on a unix socket now fails if given the library's own `VaultHttp.CreateHandler()`, because that handler sets a connect callback | `src/HkdfGuard.Integration.HashiCorpVault/VaultHttp.cs`, `VaultClient.cs:456-457` | Reported | Recognise the library's own callback, or document it |
| R-7 | With KV version 1, a name such as `auth/jwt-key` now throws instead of reading as missing, so a collection never reaches a later source that holds it | `src/HkdfGuard.Cache.HashiCorpVault/HashiCorpVaultSecretCache.cs:158-166` | Verified (the exception); the effect in a collection is Reported | Decide whether it should read as missing, as in Go. Python behaves like .NET |

### Java

Paths are under `hkdfguard-java/`.

| ID | Finding | Location | Status | Fix |
|---|---|---|---|---|
| J-5 | PEM private keys are still decrypted by whichever provider is first. The managed sessions are fixed | `hkdfguard-options-certificate/.../PemKeys.java:137, 141, 248-249, 281` | Verified for the decryption | Request the provider by name, or document it |
| R-8 | The managed provider now needs providers named `SunJCE` and `SUN`. A runtime without them fails, and this is undocumented | `hkdfguard-cryptoprovider-managed/.../AeadCryptoSession.java:423,437`, `AeadKeys.java:58` | Reported | Document it |

### Python

Paths are under `hkdfguard-python/packages/`.

| ID | Finding | Location | Status | Fix |
|---|---|---|---|---|
| R-9 | **Low to Medium.** TLS contexts built from certificate options still honour `SSLKEYLOGFILE`. Someone who controls the environment and can capture traffic can decrypt those sessions. P-1 fixed this for Vault only | `hkdfguard-options-certificate/.../_loaded.py:318, 320` | Verified, PoC | Set `keylog_filename` to `None` on both paths. Check the Azure client, which probably has the same gap |
| P-7 | The request timeout still doesn't cover parsing an error response, and no value limit applies there. A 32 MiB error body held a one-second request for 8.7 seconds | `hkdfguard-integration-hashicorpvault/.../_client.py:640`, `_response.py:307-310` | Verified, PoC | Cut the body to `MAX_ERROR_BODY_LENGTH` before parsing |

### Node

Paths are under `hkdfguard-node/packages/`.

| ID | Finding | Location | Status | Fix |
|---|---|---|---|---|
| N-8 | `clientOptions.tlsOptions` can still turn off certificate checks for Azure Key Vault. In the PoC a fake vault received the bearer token. The application has to set this itself. Redirects and insecure connections are now refused | `cache-azurekeyvault/src/cache.ts:163-186`, `pipeline-azurekeyvault/src/writer.ts:231-254` | Verified, PoC for the writer | Refuse `rejectUnauthorized` other than `true`, and any `checkServerIdentity`, in both packages |
| X-1 | The network-filesystem list still lacks BeeGFS, OCFS2 and GFS2. The other bindings have added them | `securefile/src/unix.ts:309-312` | Verified | Add the same types |
| R-10 | The Google pipeline writer reads `allowPartial` through the prototype chain, so prototype pollution elsewhere can make it write an incomplete set | `pipeline-googlesecretmanager/src/writer.ts:140` | Verified, PoC | Copy own properties first, as the Azure writer does |

### Several bindings

| ID | Finding | Affects | Status | Fix |
|---|---|---|---|---|
| R-11 | With dpkg, the version check proves the package is installed, not that it owns the file being loaded. Only root can cause a mismatch. The rpm path does check ownership, and the .NET and Python READMEs say both do | Fixed with R-2: committed for Go, in the working trees for .NET, Java, Python and Ruby | Verified for Go and the .NET README, Reported for the rest | Done, with the READMEs corrected. Remove once committed and the .NET tests pass |
| R-12 | The GitHub release is created without `--verify-tag`. If the tag is deleted while the run waits for approval, the release page can attach to another commit. The files themselves are not affected | .NET, Go, Java, Windows native | Verified | Add `--verify-tag`, as the Linux, macOS, Python and Ruby workflows do |

## Low findings, native libraries

### Linux

Paths are under `hkdfguard-native-linux/`.

| ID | Finding | Location | Status | Fix |
|---|---|---|---|---|
| L-2 | A small window remains in which `rewrap` can overwrite a newer key file: a `wrap --force` that lands between the final comparison and the rename. The code comment says so | `src/bin/hkdfguard.rs`, `publish_key_file_reporting` | Verified | Take one folder lock in both commands, or swap the files with `RENAME_EXCHANGE` and check the one displaced |

### Windows

Paths are under `hkdfguard-native-windows/`.

| ID | Finding | Location | Status | Fix |
|---|---|---|---|---|
| W-2 | Opening a key file can no longer hang, but the rename that replaces it might still wait on another account's lock | `tools/hkdfguard_cli.cpp` (`ReplaceWrappedKeyFile`) | Plausible (needs a Windows test) | Test it, then bound the wait if needed |
| R-13 | `status`, and `retire` without `--provider`, may fail every time on a host that uses a software key because TPM services are turned off | `src/kek_v2.cpp:153,859,891`, `tools/hkdfguard_cli.cpp:3252` | Plausible (needs a Windows test) | Report the TPM as unavailable and carry on when the key is a software one |
| R-14 | The MSI gate accepts the custom-action DLL on its signer's name alone. It runs as SYSTEM, so another DLL signed by WiX would pass. No way to exploit this was found | `scripts/Build-Msi.ps1:556` | Reported | Pin the DLL's SHA-256. Add gate tests for a swapped DLL, extra streams and changed file contents |

## Release notes to correct

The fixes made several breaking changes that the release notes omit or understate.

| ID | Repository | What is missing |
|---|---|---|
| R-15 | `hkdfguard-go` | `RequirePrivateSecrets` shipped in `v0.9.4` and is gone, so code that sets it won't compile. Key files that others can read are now refused. Both belong under "Breaking changes". Stricter Google project IDs and the newly refused filesystems are not listed either |
| R-16 | `hkdfguard-java` | The README calls its upgrade section the list of breaking changes, but it omits all of this update's. It also still says an older Linux library loads, which is now refused |
| R-17 | `hkdfguard-python` | Reserved Vault path segments and the `VAULT_CACERT*` variables now raise errors. `SSL_CERT_FILE` and `SSL_CERT_DIR` are ignored for Vault. Cluster filesystems are refused. `Utf8.encode_strict` is removed |
| R-18 | `hkdfguard-dotnet` | KV version 1 secret paths containing `sys`, `auth` or `identity` are refused; only mount paths are mentioned |
| R-19 | `hkdfguard-native-linux` | Neither changelog says that the library now refuses PKCS#11 keys whose token does not report how they were generated, or that strict hardening fails without `/proc`. The line calling the library unchanged from 0.9.4 is corrected in the working tree |

## Documented behaviour to confirm

The documentation describes these. They are listed so the decision is on record.

- **Remote caches never refresh a secret.** A secret rotated or revoked in the store is served until the key is retired or the process restarts. Affects every binding. Consider an optional maximum age.
- **Revocation checks on the native library do not block when offline.** Affects the Windows and macOS loaders.
- **Selecting a certificate by subject alone** picks the one that expires last, with no chain check. A thumbprint avoids this.
- **Unknown Linux filesystem types count as local.** Affects every binding, including trusted files on a user-mounted disk (formerly B-6).
- **The macOS certificate add-on for Node turns keychain prompts off for the whole process** during each operation (formerly N-9).
- **Some safer settings are opt-in:** HTTPS-only Vault connections, and revocation checks for a custom Vault CA in .NET.

## Findings removed in this update

| Area | Removed |
|---|---|
| Medium | M-1, M-2, M-3, M-4, M-5, M-6, M-7, M-9; R-1 (`fae2522` in macOS, `621b8c8` in Go) |
| Go | G-1, G-2, G-3, G-6, G-7, G-8, G-10; R-5 (`8fbbdaf`) |
| .NET | D-1 to D-11, D-13 |
| Java | J-1 to J-4, J-6, J-7 |
| Ruby | B-1 to B-5, B-7; B-6 is now documented |
| Python | P-1 to P-6, P-8 to P-13 |
| Node | N-1 to N-7; N-9 is now documented |
| Several bindings | X-2 to X-5; X-1 remains for Node only |
| Native | C-1, L-1, L-3 to L-7, W-1, W-3 to W-6, A-1 to A-4 |

Three of these still need a run on the real platform:

- **M-3:** a stress test of the add-on's code on Linux crashed before the fix and passed after it. It has not been run on Windows.
- **M-9:** confirmed by reading only. Hosts set up with the old recipe still need the check in the admin guide.
- **J-7:** the fix is a warning, and only when `NativeProcessHardening.apply()` is called.

The two Windows areas the first version listed as "not reviewed again", the MSI content gate and the session identity, have now been read. Neither showed an exploitable gap; R-14 is the one hardening item.

## Remediation steps

### Step 1. Make releases safe (S-1, R-12)

1. Get the macOS and Go fixes for R-1 onto `main`. They protect a release only once they are there.
2. Confirm the tag ruleset and required reviewers in the eight tag-triggered repositories. Consider extending the ruleset to every tag, not only `v*`.
3. Merge `sign.yml` and the `release-signers` files to `main`, then finish the Windows Azure sign-in change and delete the old credential.
4. Add `--verify-tag` to the four workflows that lack it.

### Step 2. Restore the container overlay (R-2, R-11)

1. Build and test the .NET change, then commit all five bindings. This closes R-11 too.
2. Rebuild any 0.9.5 packages made before the note was added.
3. Test loading the overlay's library from at least one binding in CI.

### Step 3. Close the remaining security gaps in the bindings

1. R-9, N-8, R-10 and R-4 first: each can weaken protection of a key or secret.
2. Then the size and time limits: P-7, G-4 and G-5.
3. Then G-9, D-12, J-5 and X-1 for Node.

### Step 4. Fix what the changes broke (R-3, R-6, R-7, R-8, R-13)

1. Decide R-7 once for every binding that has the reserved-path guard.
2. Test R-13 and W-2 on Windows before changing code.

### Step 5. Finish the native items (L-2, R-14, M-8)

1. Add the shared lock for L-2.
2. Pin the custom-action DLL and extend the gate tests.
3. Sign the Linux packages.

### Step 6. Correct the release notes (R-15 to R-19)

Do this before the next release of each repository, together with any breaking change from the steps above.

### Step 7. Verify

1. Add a regression test for each fix.
2. Run the .NET, Java and Python test suites, and the native suites on macOS and Windows. The recheck could not.

## Not covered

- GitHub, package registry, Azure and Apple settings.
- Running any macOS or Windows code.
- Published vulnerabilities in dependencies, apart from a `govulncheck` run on the Go modules other than `native`, which reported nothing.
- Test code, and most of the generated Vault client code.
- Whether pinned GitHub Actions match the versions in their comments.
- Informational notes and smaller CI items, such as floating runner labels and unpinned build-image packages.
