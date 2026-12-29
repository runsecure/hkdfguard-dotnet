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

There are no Critical findings and no confirmed High finding. Of the nine original Medium findings, eight are fixed. For the ninth (M-8), package signing is written but not set up. The recheck found two more Medium items: R-1, since fixed, and R-2, which became wider as a side effect of the fixes. Everything else is Low, or Low to Medium where marked.

| ID | Affects | Medium finding |
|---|---|---|
| M-8 | Linux native and all bindings | Linux packages are unsigned until the signing key is set up, and the library is not authenticated at load |
| R-2 | All bindings on Linux | The bindings refuse the library from the project's own container overlay (fixed and committed in every binding; .NET not yet run against the overlay) |

S-1, the release settings, is still unconfirmed and would be High if the settings are missing. A new release pipeline removes the cause in .NET, Node, Linux native and macOS native, but only on their feature branches so far, and it relies on GitHub settings of its own.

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
**Status:** Open. Triggers checked in every repository; the GitHub settings can't be seen from the checkouts
**Affects:** every repository until its `main` no longer releases from a tag. `hkdfguard-dotnet`, `hkdfguard-node`, `hkdfguard-native-linux` and `hkdfguard-native-mac` have the change on their feature branches only

Pushing a `v*` tag runs the copy of `release.yml` in the tagged commit. Someone who can push a tag, but should not be able to release, can tag a branch commit whose workflow has the checks removed. That job still receives the signing credentials and publishing tokens, because those trust the environment and file names and not the file's contents.

| Repository | Release trigger on the feature branch | On `main` |
|---|---|---|
| .NET | Manual, from `main` only (new pipeline, `acbc23b`) | Tag |
| Node | Manual, from `main` only | Tag |
| Linux native | Manual, from `main` only | Tag |
| macOS native | Manual | Tag, or manual |
| Python | Tag, or manual | Tag, or manual |
| Go, Java, Windows native | Tag | Tag |
| Ruby | Tag | No release workflow |

- **Tag-triggered repositories:** what holds is a tag ruleset that limits who can create, move or delete `v*` tags, together with required reviewers on the release environment. Restricting the environment to `v*` tags does not help by itself, because the attacker's tag matches.
- **Windows:** signing now happens in `sign.yml`, called from `main`. That closes the gap only once `sign.yml` is on `main`, the Azure sign-in is tied to that workflow, and the old credential that trusts the environment alone is deleted.
- **.NET:** the new workflow creates the tag itself, after building and verifying, and a pushed tag no longer starts it. That alone does not stop someone pushing a branch or tag that carries an edited or older `release.yml`. Two settings do:
  - The `release` and `nuget` environments must accept only the `main` branch, and no tags. The previous README told the maintainer to restrict them to `v*` tags, so this setting has to be changed, not just checked.
  - `main` must accept only pull requests that pass CI, with an empty bypass list.
- **.NET, remaining limit:** with one maintainer nobody else approves a release, so a takeover of that account is not covered. The README says so.
- **Fix:** move the other repositories to the .NET pipeline. Until then, confirm the tag ruleset and reviewers in each.

### Before the next release

- `packaging/repo/hkdfguard-signing-key.asc` does not exist in `hkdfguard-native-linux`, on any branch. The new release pipeline stops at its signing job without it. See [M-8](#m-8-linux-package-signing-is-not-set-up-and-the-library-is-not-authenticated-at-load).
- `sign.yml` is not yet on `main` in `hkdfguard-native-windows`, so a release will fail until it is merged. Its header also relies on a `CODEOWNERS` file that does not exist.
- `.github/release-signers` is not yet on `main` in the Java, Python and Ruby repositories. Any tag is refused until it is, unless the new pipeline replaces the file first.
- The new .NET pipeline is not yet on `main`, and it can't release until the one-time setup in the README is done: both environments, the `main`, tag and release-branch rulesets, and the release app.

## Medium findings

### M-8. Linux package signing is not set up, and the library is not authenticated at load

**Status:** The signing is written, on `feature/PipelineEncryptAndSeal` only (`cd1a5be`, `a51d1b8`). It can't run until the key exists. Checked by reading; the signing test needs `rpm`, which the review machine doesn't have
**Location:** `hkdfguard-native-linux/packaging/sign-rpms.sh`, `check-signed-rpms.sh` and `build-repos.sh`; `.github/workflows/release.yml` and `package-repos.yml`

- **RPMs:** signed in a job of their own, the only one in a release that can read the key. A later job checks that signing changed nothing but the signature, before anything is attested.
- **apt, dnf and zypper repositories:** built from attested releases, with signed indexes.
- **Not signed one by one:** the `.deb` files in a release tarball. Only the attestation covers those, and only if the administrator checks it. apt checks the signed index when installing from the repository.
- **Missing:** the public key. `packaging/repo/hkdfguard-signing-key.asc` is not in the repository, although `docs/installation.md` tells SLES users to import it and three scripts require it. Without it the release stops before publishing anything.
- **Fix:** follow the setup at the top of `package-repos.yml`: make the key, commit its public half, store the secret half in the `package-signing` and `package-repos` environments only, and set up the Cloudflare project, variables and environment rules.
- **To decide:** every binding checks the library's version, but none checks its contents, while the Windows and macOS loaders check a signer. Recommendation: accept this on Linux. Only root can replace an installed library, and root can replace the application too. The gap is at installation, which the signatures cover.

### R-2. The bindings refuse the library from the project's own container overlay (all bindings on Linux)

**Severity:** Medium, as a loss of function. It fails safely
**Status:** Fixed and committed in the library (`b849b61`) and every binding. The .NET change now compiles and its unit tests pass, but it has not been run against the overlay
**Location:** the Linux version check in each binding

The version check reads the version from dpkg or rpm. The documented `COPY --from=ghcr.io/runsecure/hkdfguard-overlay` leaves no such record, so a container built that way can't load the library from any binding.

- **Decision:** the library states its own version. A package record in the overlay was rejected: dpkg keeps every package in one file, so copying the overlay would replace the target image's own record.
- **Library:** from 0.9.5 on it carries an ELF note, owner `HKDFGuard`, type 1, holding the version as text. The format is in `hkdfguard-native-linux/src/version_note.rs`, and `packaging/check-shipped-binary.sh` refuses to ship a library without it.
- **Rule for every binding:** read the note before loading.
  1. If there is one, it decides. A malformed note, or two, is refused.
  2. If there is none, use the package record as today, but refuse a package recorded at 0.9.5 or later, because that package's file would have a note. This also closes R-11.
- **Tested:** the Go, Java, Node, Python and Ruby loaders were run in a sandboxed root filesystem laid out like the overlay, on arm64. Each loads the new library without a package record. A 0.9.4 library still loads from its package, and is refused without a record or with one of 0.9.5. The five note parsers gave the same answer on 20,000 mutated files.
- **Remaining:** run the .NET loader against the overlay, and run each binding's own CI. Rebuild any 0.9.5 packages made before the note was added: the new loaders refuse them. Add a CI test that loads the overlay's library from a binding.

## Low findings, language bindings

### Go

None left.

### .NET

None left.

### Java

None left.

### Python

None left.

### Node

None left.

## Low findings, native libraries

### Linux

None left.

### Windows

None left.

## Release notes to correct

None left.

## Documented behaviour to confirm

The documentation describes these. They are listed so the decision is on record.

- **Remote caches never refresh a secret.** A secret rotated or revoked in the store is served until the key is retired or the process restarts. Affects every binding. Consider an optional maximum age.
- **Revocation checks on the native library do not block when offline.** Affects the Windows and macOS loaders.
- **Selecting a certificate by subject alone** picks the one that expires last, with no chain check. A thumbprint avoids this.
- **Unknown Linux filesystem types count as local.** Affects every binding, including trusted files on a user-mounted disk (formerly B-6).
- **The macOS certificate add-on for Node turns keychain prompts off for the whole process** during each operation (formerly N-9).
- **In Java, other providers can still be handed a private key** when it comes from a PKCS#12 file, and when TLS signs with any key (formerly part of J-5). The Vault client's own PEM client key is also read by whichever provider is first, which is not documented.
- **Some safer settings are opt-in:** HTTPS-only Vault connections, and revocation checks for a custom Vault CA in .NET.

## Findings removed in this update

| Area | Removed |
|---|---|
| Medium | M-1, M-2, M-3, M-4, M-5, M-6, M-7, M-9; R-1 (`fae2522` in macOS, `621b8c8` in Go) |
| Go | R-3 (`dbdaa3b`): with `AllowRedirects`, a plain-HTTP loopback listener can redirect to HTTPS on any host again. A redirect to plain HTTP elsewhere is still refused, and such a client is now held to the rule on `SSL_CERT_FILE` and `SSL_CERT_DIR` that HTTPS clients are; G-1, G-2, G-3, G-6, G-7, G-8, G-10; G-4 and G-5 (`a5e5121`); G-9 (`f8e917d`), also fixed in the AWS modules, `native` and a few settings parsers, which had the same gap; R-5 (`8fbbdaf`); R-4 (`762ef02`) |
| .NET | D-1 to D-11, D-13; D-12 (`a7fe025`); R-6 (`e86e576`) |
| Java | R-8 (documented, `d3ebb9e`); J-1 to J-4, J-6, J-7; J-5 (`7f61bc8`) for PEM keys. For PKCS#12 files it is documented instead: the JDK's own key store takes its ciphers from whichever provider is first |
| Ruby | B-1 to B-5, B-7; B-6 is now documented |
| Python | P-1 to P-6, P-8 to P-13; P-7 (`5fcee7c`); R-9 (`5930577`); R-20 (`fae7ac7`), the same `SSLKEYLOGFILE` gap in the Azure Key Vault cache and pipeline writer, found while fixing R-9. For AWS, and Google's sign-in, it is documented instead: those SDKs make connections the library can't reach, and the AWS writer already trusts its environment |
| Node | N-1 to N-7; N-9 is now documented; N-8 and R-10 (`6106733`) |
| Several bindings | X-2 to X-5; R-11, fixed with R-2; X-1 (`6bbc0bc` in Node, which was also missing CephFS, Lustre, GPFS and seven more); R-7 (`dbdaa3b` in Go, `c59ff78` in Node): decided that a KV version 1 name that could be Vault's own API raises an error in every binding, so a collection never answers with a later source's value. .NET, Java, Python and Ruby already did; Go and Node reported it missing; R-12 (`762ef02` in Go, `005b3a0` in Java, `5cde2b9` in Windows native; .NET fixed on `feature/Synchronization` only) |
| Native | C-1, L-1, L-3 to L-7, W-1, W-3 to W-6, A-1 to A-4; L-2 (`b412bf6`): `rewrap` now swaps the two files in one step, checks the one that came out, and puts it back if it is newer. A lock was rejected: any account that can read the folder could hold it, and other programs would ignore it. On a filesystem that can't swap names, such as older ZFS, the small window remains, and the usage guide says so; R-14 (`82624cc`): the custom-action DLL is pinned by SHA-256, and both pins match the files in the published WiX package. The gate tests cover a swapped DLL, extra streams and changed file contents; they need Windows and were not run here; W-2 (`7a5ea82`): a rename that replaces a key file or delivery file is cancelled after one second if another account's lock holds it up, and the old file is kept; R-13 (`7a5ea82`): `status` and `retire --fingerprint` carry on with the software key store when the TPM is turned off, and say that the TPM wasn't checked. `retire` keeps the delivery files then, since a KEK on the TPM may need them. Both have a new test, `test_cli_unit`, which needs Windows and was not run here |
| Release notes | R-15 (`c87cee2`), R-16 (`1e62e5f`), R-17 (`b56c82d`), R-18 (`e234312`), R-19 (`1430eb3`). R-16 and R-19 turned up more changes that weren't listed, and those are in the notes too. Two suspected Java changes were left out because 0.9.2 already behaved that way: the error for a key version the ring doesn't hold, and a minimum PBKDF2 iteration count |

Three of these still need a run on the real platform:

- **M-3:** a stress test of the add-on's code on Linux crashed before the fix and passed after it. It has not been run on Windows.
- **M-9:** confirmed by reading only. Hosts set up with the old recipe still need the check in the admin guide.
- **J-7:** the fix is a warning, and only when `NativeProcessHardening.apply()` is called.

The two Windows areas the first version listed as "not reviewed again", the MSI content gate and the session identity, have now been read. Neither showed an exploitable gap. The one hardening item, R-14, is fixed.

## Remediation steps

### Step 1. Make releases safe (S-1)

1. Get the macOS and Go fixes for R-1 onto `main`. They protect a release only once they are there.
2. For .NET, change both environments to accept only `main` and finish the README's one-time setup, then merge the new pipeline to `main`.
3. For Node, merge the manual workflow to `main` and restrict its `release` environment to `main`.
4. For Linux and macOS native, merge the manual workflow to `main`, once its README setup is done. Move Go, Java, Python, Ruby and Windows native to the same pipeline. Until each has moved, confirm its tag ruleset and required reviewers, and consider extending the ruleset to every tag, not only `v*`.
5. For any repository that releases before it moves, get what its current workflow needs onto `main`: `sign.yml` and the Azure sign-in change for Windows, `release-signers` for Java, Python and Ruby. Delete the old Azure credential for Windows either way.

### Step 2. Restore the container overlay (R-2, R-11)

1. Run the .NET loader against the overlay, as was done for the other five. It compiles and its unit tests pass.
2. Rebuild any 0.9.5 packages made before the note was added.
3. Test loading the overlay's library from at least one binding in CI.

### Step 3. Close the remaining security gaps in the bindings

Done.

### Step 4. Fix what the changes broke (R-13), and W-2

Done. `test_cli_unit` simulates a TPM that is turned off. To confirm R-13 on a real one, use a test machine that has a TPM, with `KeyStoragePolicy` set to software only and a KEK provisioned for a test service. Turn off TPM Base Services (`Set-Service TBS -StartupType Disabled; Stop-Service TBS`), restart, and run `hkdfguard.exe status --service-name <service>`. It should succeed and note that the TPM could not be checked. Turn the service back on afterwards.

### Step 5. Finish the native items (M-8)

1. Make the package signing key and finish the setup in `package-repos.yml` (M-8). Do this before the first release from the new Linux pipeline.
2. Decide whether the Linux loaders should also check the library's contents.

### Step 6. Correct the release notes (R-15 to R-19)

Done. The documents also now agree that sealed secrets come with 0.9.5 on Linux, macOS and Windows, and the .NET, Go, Java and Node documents give the right command for verifying a native Linux package.

One thing is left before the 0.9.5 release: get the version change from 0.9.4 to 0.9.5 in the Windows `CMakeLists.txt` and the macOS Xcode project onto `main`.

### Step 7. Verify

The fixes were checked for a regression test, and the missing ones were added. Each new test for a binding, and for the native Linux and macOS build scripts, was confirmed to fail when its fix is taken out. What is left:

1. Run the native suites on macOS and Windows; the recheck could not. On Windows, look at `test_cli_unit` first. Its new checks for W-3 and R-13 have not been compiled or run, and the R-13 checks no longer skip on a machine without a TPM, such as a CI runner.
2. Run the native Linux workflow once. Its new step for L-6, which needs root, has not been run.
3. Two fixes still have only part of their code tested. For L-1, nothing tests that the PKCS#11 provider's protection check asks how the key was generated; that needs SoftHSM2. For W-1, a test can't tell which of two reads supplied the stored limit.

The .NET, Java, Node and Python suites have since passed on Linux (arm64), without the tests that need a provisioned library or a real secret store. On a machine with two cores, one Java test (`RemoteSecretCacheTest.aWaiterOnAFailedFetch_GetsTheSameFailure`) needs `-Djava.util.concurrent.ForkJoinPool.common.parallelism=4`.

## Not covered

- GitHub, package registry, Azure and Apple settings.
- Running any macOS or Windows code.
- Published vulnerabilities in dependencies, apart from a `govulncheck` run on the Go modules other than `native`, which reported nothing.
- Test code, and most of the generated Vault client code.
- Whether pinned GitHub Actions match the versions in their comments.
- Informational notes and smaller CI items, such as floating runner labels and unpinned build-image packages.
