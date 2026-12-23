# Security review findings

Open findings from a security review of this repository, written so they can be resolved without access to the review session.

- **Reviewed at:** commit `6bd4569` on `feature/AddNativeEncryptDecrypt`, 2026-12-20. Line numbers refer to that commit.
- **Reviewed on:** Linux only. Everything Windows- or macOS-specific was read, not run.
- **Result:** no critical or high-severity defect. Four medium findings, sixteen low, and a list of minor notes.
- **Second review:** commit `e5d184c`, 2026-12-22, after the fixes in groups 1-10. No critical or high-severity defect; three medium findings, nine low and notes, in [group 11](#group-11-second-review-after-the-fixes).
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

Suggested order: M1 (two lines), then M3, then check the settings under M2, then the rest. The [resolution plan](#resolution-plan) below groups every finding into units of work in that order.

## Resolution plan

Findings are grouped by the code they touch and by what is needed to fix them, such as a Windows host, a format version step or a repository setting. Each group is meant to land as one change, or one change plus a settings checklist. Groups are listed in the order to resolve them.

| # | Group | Findings | Needs | Why this position |
|---|---|---|---|---|
| 1 | Release pipeline integrity | M1, M2, L11, L12; notes: action pins, signing tool override | Repository and environment settings; one `release.yml` change | A bad release cannot be undone: a nuget.org version can be unlisted but never replaced. M1 is in code written on this branch. Must land before the next `v*` tag. |
| 2 | Remote cache key retirement | M3 | Code and a test | The only finding that breaks production with the default settings and no attacker. |
| 3 | Format and semantics decisions | L7, L16, L8 | A decision first, then a version step | Each fix changes stored data or how values are read, so it gets harder once more data exists. Decide all three together so the format changes at most once. |
| 4 | Vault transport | L2, L5, L6 and its related items | Code; a test server with an untrusted certificate for L5 | L2 is the most direct attack path among the low findings: one writable CA directory exposes the Vault token. |
| 5 | Certificate and key storage | L3, L4; note: unbounded `stackalloc` | A Windows host (and a macOS one) to reproduce | Both have the same cause and the same fix, and both must be reproduced before changing anything. |
| 6 | Test-host provisioning | M4, L10, L9; notes: Linux and Windows test hosts | A Windows host; script changes only | Affects test hosts only, nothing shipped. M4 and L10 are in the same lines of one script. |
| 7 | Trusted files and native loading | L1, L15; notes: macOS revocation, macOS ACLs, Linux environment check | Code; a self-contained publish for L1 | Defence in depth. L15 reuses the handle `TrustedFile` already opens. |
| 8 | What ships | L13, L14 | Build configuration | Changes what goes into the image and packages, with no runtime behaviour change. |
| 9 | Fix when nearby | Remaining minor notes | Nothing special | No scenario with real impact. |
| 10 | Carried from the Python and Ruby reviews | X1-X26 (below) | Code; a Windows host for X15-X17 | The same defects, found by the 2026-12-22 reviews of the sibling ports and checked against this code. |
| 11 | Second review, after the fixes | Y1-Y12 and notes (below) | Code; a Windows host for Y2 and Y12; `release.yml` and the packaging script for Y3 and Y7 | Found by a full re-review at `e5d184c`, which looked hardest at the fixes in groups 1-10. Y1 breaks production with no attacker, as M3 did. |

### Group 1. Release pipeline integrity

**Findings:** [M1](#m1-release-tag-check-binds-neither-the-tag-name-nor-the-commit), [M2](#m2-every-release-gate-lives-in-a-file-the-tag-pusher-controls), [L11](#l11-third-party-code-runs-before-and-during-signing), [L12](#l12-documented-provenance-check-is-too-loose), and from the minor notes the action pins and the `HKDFGUARD_SIGNTOOL` override.

**Why together.** All of them touch `release.yml`, `HkdfGuardPackaging.ps1` or the README's release sections. M2 is what makes the workflow's own checks mean anything, so the settings work and the workflow edits should be reviewed as one change.

**Order inside the group.**

1. **M1.** Add the two checks after `verify-tag`. Before merging, test the reproduction in a scratch clone: a ref pointing at another release's tag object must fail. The same step was copied from `hkdfguard-native-mac`'s release workflow, so the same gap is probably there. Check it, and fix it in that repository too.
2. **M2 settings.** Steps 1 and 2: tag ruleset and required reviewers on both environments. These are checked by hand in GitHub, so record who checked and when.
3. **M2 documentation.** Steps 3 and 4: make the settings required in the README, and reword "any of these fails the workflow".
4. **L11.** Upload the build output before the tests run, and run `dotnet pack` before `azure/login`.
5. **L12.** Document `--signer-workflow` and `--source-ref`.
6. **Action pins.** Check each SHA with `git ls-remote` and correct the version comments.
7. **`HKDFGUARD_SIGNTOOL`.** Validate the override or remove it from the release path.
8. **M2 step 5.** A separate signing profile for the managed packages is a larger change, decided with whoever owns the Azure Artifact Signing account. Track it separately and don't let it block the rest. *Decided: kept as one profile; see the status below.*

**Done when:** the M1 test fails as expected, the M2 settings are recorded as checked, and a dry-run release on a test tag passes with the reordered jobs.

**Status (2026-12-20, uncommitted):**

| Item | State |
|---|---|
| M1 | Fixed in `release.yml` and in `hkdfguard-native-mac`'s `release.yml`. Tested in a scratch repository: a re-pointed ref is refused for its name, and an old tag for its commit. The mac repository's existing tags (`v0.9.0`, `v0.9.1`, `v0.9.2`, `v0.9.4`) all pass the name check. |
| M2 steps 3 and 4 | Done: README setup steps 4, 7 and 8 and the workflow header make reviewers required. The "any of these fails" wording is reworded. Adds a note that a sole maintainer can approve their own runs. |
| M2 steps 1 and 2 | Done: the maintainer confirmed that the `v*` tag ruleset and required reviewers on both environments are set up in GitHub. |
| M2 step 5 | **Accepted risk, not changing.** One Artifact Signing profile signs both the native Windows library and these assemblies, to limit Azure spend. Consequence: this repository's release controls (the tag ruleset and environment reviewers) are also part of what protects the native Windows loader's signature check, so they must stay as strict as the native repository's. |
| L11 | Fixed differently from the suggestion, because pack must follow signing to carry the signed assemblies. `build.yml` uploads before testing. The old sign job is split into **sign** (Azure, no `dotnet`), **pack** (`dotnet`, no environment, id-token or secrets) and **verify** (no `dotnet`; checks signatures and byte-identity with what **sign** signed, then attests). |
| L12 | Fixed: README documents `--signer-workflow` and `--source-ref`. |
| Action pins | No change needed: all seven SHAs match their tags upstream (`git ls-remote`). |
| `HKDFGUARD_SIGNTOOL` | Fixed: signtool, chosen or found, must be validly signed by Microsoft, like the plugin. |
| Dry-run release | **Open, maintainer to run.** The workflow YAML parses; the PowerShell was not run (no Windows host). |

### Group 2. Remote cache key retirement

**Findings:** [M3](#m3-remote-secret-caches-fail-permanently-after-key-retirement).

**Why alone.** It is a correctness bug in `HkdfGuard.Cache` and `HkdfGuard.Abstractions`, with its own test. It shares no code with the other groups.

**Notes.**

- Cover all three scopes in the test: `RemoteSecretCache`, `ResolvingProtectedCacheCollection`, and a `ProtectedCacheCollection` where a stale entry sits ahead of other sources.
- The refetch must go through the existing single-flight path, so many concurrent readers of a retired entry cause one fetch.
- Release note it as a fix, because deployments that restart daily may never have seen it.

**Status (2026-12-20, uncommitted):** fixed, including `ProtectedCache`, which the review had left out of scope.

| Item | State |
|---|---|
| Mechanism | `ProtectedCacheBase` has a new hook, `TryEvictRetired`. A lookup that finds an entry under a version the ring no longer holds calls it. If the cache evicts the entry, the lookup carries on as a miss, through `TryPopulate`. By default the entry is kept and the lookup throws `KeyNotFoundException`, as before. A concurrent lookup that already stored a live replacement is used instead of refetching. |
| `RemoteSecretCache` | Evicts every entry under a retired version, not just the one looked up. One fetch stores all of a secret's keys and never replaces a cached one, so a sibling key left behind would keep its dead value. The refetch goes through the existing single-flight path. A secret deleted from the store since it was cached is then reported missing. |
| `ResolvingProtectedCacheCollection` | Its resolved store evicts the entry, so the collection resolves the template again, picking up current item values. |
| `ProtectedCacheCollection` | Fixed through its sources: a remote entry under a retired key no longer fails the lookup. |
| Tests | `KeyRetirementTests` (8, in `HkdfGuard.Cache.Test`) and one resolver test, using a `RetiringRing` test helper. The real ring's retirement runs only on its schedule, at least an hour, so the helper retires versions at once. With the fix removed, all 8 retirement tests fail; the `ProtectedCache` test, which expects the old behaviour, passes. All cache, resolver, cloud-cache, Abstractions and DataEncryptionKey tests pass. |
| Docs | README (remote caches, the keys of a secret, the resolver package row), the template how-to, and a "Fixes" entry in the release notes. |
| `ProtectedCache` | Fixed, by re-encrypting on rotation (the maintainer's choice). It has the same failure but no source to fetch from, and the README's example uses it over an ephemeral ring. `IKeyRing` gains `AddRotationCallback`, a default interface member that does nothing, so other implementations still compile. `KeyRing` runs the callbacks synchronously from `Add` whenever an added version supersedes the current one. A rotation retires keys only after its `Add` returns, so every callback finishes while the old key still decrypts. The ring holds callbacks weakly, so it never keeps a cache alive. `ProtectedCache` registers in its constructor and calls a new `ProtectedCacheBase.ReEncryptUnderCurrentKey`, which replaces each entry only if it is unchanged, so a concurrent `AddOrUpdate` wins. A failure is logged and the entry keeps its old key. Tests: 5 more in `KeyRetirementTests`, and 3 ring tests in `EphemeralKeyRotationTests` (the callback runs before the same rotation retires the old key; only when a version supersedes; an exception is ignored). Every test project in the solution passes. |

### Group 3. Format and semantics decisions

**Findings:** [L7](#l7-pipeline-file-names-collide), [L16](#l16-key-version-and-algorithm-are-not-authenticated), [L8](#l8-a-secret-containing--is-treated-as-a-template).

**Why together.** None is a quick patch. Each needs a decision before code:

- **L7.** Injective file names, or the original name bound in the AAD. Either way the pipeline's on-disk format changes.
- **L16.** Document that a registered version is trusted for every purpose, or authenticate the version (and possibly the algorithm) in the AAD, which changes the value format.
- **L8.** Explicit template marking, or an escape. Either way it changes how existing configuration is read.

If L7 and L16 both lead to a format change, make one version step for both, with readers that accept the old format for a stated period. Decide L16 first: if the version goes into the AAD, the L7 AAD change should be designed alongside it. L8 does not change stored data, but it does change behaviour that users rely on, so it needs the same release-notes treatment.

**Done when:** each decision is written into [docs/specs/](specs/) or the README, and any format change has tests for reading both the old and the new format.

**Status (2026-12-21, uncommitted):** all three decided and done in every port. None changes the encrypted value format or any file name a name the writer still accepts makes, so the old-and-new-format reading tests aren't needed.

| Item | Decision | State in .NET |
|---|---|---|
| L7 | Keep `/` and `#` → `__`, and refuse a name that could share its file name with another: one that (1) holds `__`, (2) has `_` beside `/` or `#`, (3) has an empty part (leading or trailing `/`, `//`), or (4) has `/` or `#` in its key. A run of one `_` is then the name's own and two a separator. The pair left, `a/b` and `a#b`, is refused within a writer, and across runs by an opt-in guard: `WriteProtectedSecretFiles(folder, replaceExisting: false)` writes nothing if any of its files (in any case) is already there. A first decision, refusing every `/` and `#`, was implemented and reverted as too restrictive. | Done. `SecretPipelineWriter` checks the four rules and takes `replaceExisting` (also on `ISecretPipelineWriter`, default `true`); the rename itself refuses a file that appears after the check. 17 new tests, all failing without the change. Documented in the class docs, [Name the secrets](how-to/deliver-a-dek.md#name-the-secrets) in the DEK delivery how-to, the README and the release notes. |
| L16 | Document: every registered version is trusted for every purpose, and authenticating the version wouldn't change that. The control is registering only the key files the ring actually needs. | Done: README, after the key-file registration example. |
| L8 | Fix the escape: a template-source value holding an escaped item (`$${name}`) is run through the resolver even with no other items, so it always reads as `${name}`. A plain source's value stays verbatim. | Done: `ResolvingProtectedCacheCollection`, with 2 tests (the escape-only case failed before the fix). Documented in the class docs, the template how-to and the release notes. |
| Ports | L7's four name rules and the replace guard, and L8, as [pipeline-names-and-template-escapes-v1](specs/pipeline-names-and-template-escapes-v1.md) specifies for every port. File names don't change, so `hkdfguard-interop-tests`' fixtures still hold. | Done, uncommitted, in Go, Java, Node and Python, each with the spec's tests failing without the change. Go already had the L8 fix; Java, Node and Python didn't. Node has no plain (values-only) sources, so the verbatim case has no equivalent there. Java and Python name their temporary file after the file, so a name near 255 characters fails to write (.NET doesn't): open, outside this spec. |

All 24 test projects in the solution pass.

### Group 4. Vault transport

**Findings:** [L2](#l2-vault-tls-files-bypass-trustedfile), [L5](#l5-tls-options-may-silently-not-apply-to-a-started-handler), [L6](#l6-vault_addr-echoed-whole-in-an-exception) and its three related items.

**Why together.** All of these are in `HkdfGuard.Integration.HashiCorpVault`: `VaultTlsOptions` and `VaultClientOptions`, plus the client's error and loopback handling.

**Order inside the group.**

1. **L5.** Reproduce it first. If it reproduces, the fix may be to accept only handlers the library builds, which changes the public API that L2's fix also uses.
2. **L2.** Read the CA files, the CA directory, trust stores and the key PEM through `TrustedFile`.
3. **L6 and related items.** Leave `VAULT_ADDR` out of the message. Leave the error body out of `Exception.Message`, strip the query string from `RequestUri`, and decide loopback by resolved address.

L3 also touches `VaultTlsOptions`, but it belongs with L4 in group 5 because it has the same cause and needs the same Windows reproduction.

**Status (2026-12-21, uncommitted in .NET):** all four done; the other ports not reviewed for these.

| Item | Decision | State in .NET |
|---|---|---|
| L5 | Reproduced: on a handler that had sent a request, `ApplyTo`'s CA was silently ignored (the runtime copies its TLS settings at the first request; changes made through `SslOptions` bypass its started check). Refuse such a handler. | Done. `VaultTlsOptions.RequireUnstarted` assigns `SslOptions` to itself, so the runtime's own check runs, before anything is set; `VaultClient` (TLS and unix sockets) and `VaultHttp.CreateHttpClient` refuse with `ArgumentException`. Tests: a real loopback TLS server shows the CA applies before the first request, and that a used handler is refused, not ignored; a disposed handler gives `ObjectDisposedException`. |
| L2 | Read every TLS file through `TrustedFile`, with a new `VaultTlsOptions.FileTrust` (`KeyFileTrust`, administrators only by default), as `CertificateOptionsLoader` does. Apply the key-file trust rules to the PEM key rather than require it encrypted. | Done. CA file, each CA directory file, client certificate and key, trust and client key stores; key and stores into pinned memory. New synchronous `TrustedFile.Read` overloads, since `ApplyTo` runs in a constructor. One test covers all six files: refused by default, read with the owner trusted; it fails without the change. Existing tests moved to `TrustedTempDirectory`. **Behaviour change:** user-owned TLS files are refused until `FileTrust` names their owner. |
| L6 | Name the variable and the parser's reason, never the value. | Done, for every `FromEnvironment` variable. Test: a malformed `VAULT_ADDR` with credentials appears nowhere in the exception chain. |
| L6, related | A body that isn't Vault's error list stays out of `Message` (still whole in `RawResponseBytes`). `RequestUri` and `RedirectLocation` drop query, fragment and user info. Loopback means a loopback IP, or `localhost` (which `Uri` also makes of `loopback`) resolving only to loopback addresses; kept to names `Uri.IsLoopback` accepts, so `LoopbackDirectProxy` still keeps every such request off a proxy. | Done, with tests; each fails without its change. A name is resolved again at connect time, so the docs recommend the IP address. |

All Vault test projects pass: integration 545, cache 107, pipeline 43.

### Group 5. Certificate and key storage

**Findings:** [L3](#l3-vault-client-private-key-persists-in-the-os-key-store), [L4](#l4-certificate-loader-leaves-key-containers-behind), and from the minor notes the unbounded `stackalloc` in `Thumbprints.cs`, which is in the same project as L4.

**Why together.** L3 and L4 are the same defect: a PKCS#12 import with default storage flags that is never disposed. They share one reproduction (`%APPDATA%\Microsoft\Crypto` before and after on Windows; the login keychain on macOS) and one fix (`EphemeralKeySet` where the TLS stack accepts it, and lifetime tied to the owner).

**Notes.**

- Both are Plausible: reproduce before fixing. On macOS, `EphemeralKeySet` is not supported for every use, so check the TLS path with the flag before adopting it.
- L4's pinned, zeroed export buffer is independent of the flags and can go in either way.
- Cap the thumbprint length before `stackalloc`; a thumbprint has a fixed maximum length.

**Status (2026-12-21, uncommitted in .NET):** reproduced on macOS and fixed; the Windows half is still to verify on Windows.

What macOS showed (.NET 10, Apple silicon), measured in a scratch program by counting `*.keychain` files in the user's temp folder:

- **Any certificate with a private key gets a temporary keychain file** on macOS, not only a PKCS#12 import: `CreateFromPem`, `CopyWithPrivateKey` and `CreateSelfSigned` each made one. Disposing the certificate deletes it; nothing else does, since .NET runs no finalizers at exit. An undisposed certificate left its file behind, and 38 such files from earlier test runs were in this machine's temp folder.
- **`EphemeralKeySet` isn't an option on macOS**: it throws `PlatformNotSupportedException`. Nor would an ephemeral copy help, since the copy gets a keychain file of its own.
- **macOS's TLS signs with a PEM key as `CreateFromPem` gives it**, as client and as server, for EC and RSA. The code's comment that it can't was out of date.

So the fix is lifetime, not flags.

| Item | State in .NET |
|---|---|
| L3 | Done. `VaultTlsOptions.ApplyTo` returns the client certificate it made. `VaultClient` disposes it in `Dispose` (a clone doesn't). `VaultHttp.CreateHttpClient` wraps the handler in `CertificateOwner`, which disposes it with the `HttpClient` and never disposes a supplied handler, so the Vault secret cache and pipeline writer, which dispose their `HttpClient`, free it too. On macOS a PEM key is no longer re-imported through an unencrypted PKCS#12 export; Windows keeps the re-import SChannel needs. Tests: the certificate is disposed with the client and not by a clone, a supplied handler outlives it, the keychain file is gone after `Dispose` (macOS), and a real mutual-TLS handshake presents a PEM client certificate. The disposal tests fail without the change. |
| L4 | Documentation fixed: the loader's certificate is the caller's to dispose, and until then its key is in a temporary key container (Windows) or keychain file (macOS). No code in the repo loads one without disposing it. The pinned, zeroed export buffer was already in `Reimported`. `EphemeralKeySet` stays off: SChannel can't present an ephemeral key as a TLS server's, and macOS doesn't support it. |
| Thumbprint `stackalloc` | Done. `Thumbprints.Normalize` refuses anything over 256 characters (a SHA-256 thumbprint with every separator and direction mark is under 130). Test: a 64 MiB value is refused, not a stack overflow; the test fails without the cap. |
| Windows | **Open.** The `%APPDATA%\Microsoft\Crypto` before/after check needs a Windows host. The disposal fix applies there unchanged; what's unverified is only that the container appears and goes as expected. |

Not fixed: the tests themselves still create certificates with private keys without disposing them, which is where the leftover keychain files came from.

### Group 6. Test-host provisioning

**Findings:** [M4](#m4-windows-test-provisioning-script-re-acls-through-a-path-the-test-account-controls), [L10](#l10-existing-windows-key-root-is-trusted-as-found), [L9](#l9-root-imports-python-from-the-working-directory), and the Linux and Windows test-host minor notes.

**Why together.** All of these are in `scripts/provision-*-test-key.*`. Nothing here ships in a package. M4 and L10 are both in [provision-windows-test-key.ps1](../scripts/provision-windows-test-key.ps1), and one change should establish trust in the key root (L10) before handling folders beneath it (M4).

**Order inside the group.**

1. **L9.** Change to `python3 -I`. This is one flag and is reproduced, so it can land at any time, even ahead of the group.
2. **L10, then M4.** Check the owner and ACL of the key root, then refuse reparse points on every component below it, pass `/L` to `icacls`, and delete without following links. Run on a Windows host with a junction planted, and confirm the script refuses.
3. **Minor notes.** Remove the Deployers membership on `-Remove`. Document the host-wide `security_model = "developer"` setting, and add package verification for RPM hosts or state its absence.

**Status (2026-12-21, uncommitted in .NET):** all changed. L9 is reproduced and verified. The Windows script has not been run: there is no Windows host or `pwsh` here.

| Item | State in .NET |
|---|---|
| L9 | Done and verified. The TOML check runs `python3 -I`. With a `tomllib.py` planted in the working directory, plain `python3 -c` ran it; with `-I` the policy parsed and the planted file didn't run. |
| L10 | Done, **not run**. An existing root is refused if it, or a folder above it, is a reparse point (a dangling one included); if its owner isn't SYSTEM, Administrators or TrustedInstaller; or if its DACL lets anyone else write. Two exceptions are accepted: the admin guide's create-only `HkdfGuardDeployers` grant (`RX,WD,AD`) and an inherit-only CREATOR OWNER. A missing root is created with its security descriptor already in place (`FileSystemAclExtensions.Create` in PowerShell 7, `Directory.CreateDirectory(path, DirectorySecurity)` in Windows PowerShell), then checked the same way, so a root someone made in between is refused. |
| M4 | Done, **not run**. The test folder is refused if it's a reparse point. It's created with its ACL in place, and both `icacls` calls pass `/L`. `-Remove` checks the root and the folder, then deletes entry by entry: a junction or symbolic link is removed as a link and never descended into. This replaces `Remove-Item -Recurse`, which follows junctions in Windows PowerShell. Existence is tested without following links, since `Test-Path` reports a dangling junction as missing. |
| Deployers on `-Remove` | Done, **not run**. If the test account is a direct member of `HkdfGuardDeployers`, it's removed after a `ShouldProcess` confirmation. |
| Developer model | Documented in the Linux script's header, and a warning is printed after the policy is written: the policy covers the whole host, so use a development-only machine. `--remove` restores the default. |
| RPM verification | Done, **not run on an RPM host**. On a host with `rpm`, the script finds the library package (`hkdfguard-libs` or `libhkdfguard1`), checks the version against 0.9.4 with `sort -V`, and runs `rpm -V --noconfig` on it and on `hkdfguard`. A host with neither dpkg nor rpm is now refused; before, it was silently not checked. |

To verify on Windows, run elevated in both Windows PowerShell 5.1 and PowerShell 7:

1. A fresh run creates the root and the test folder with the expected ACLs (`icacls`).
2. A root pre-created by a standard user is refused.
3. A root with `Authenticated Users: Modify` is refused.
4. A junction planted as `<user>-tests` (dangling and live) is refused.
5. On `-Remove`, a junction planted inside the test folder is deleted as a link and its target is untouched.

### Group 7. Trusted files and native loading

**Findings:** [L1](#l1-trusted-file-check-can-be-answered-by-a-planted-libc), [L15](#l15-same-key-file-guards-compare-path-strings), and the macOS revocation, macOS ACL and Linux environment-check minor notes.

**Why together.** All of these concern how the library decides that a file or library is the one it means. They need the same reviewer and the same platform knowledge.

**Notes.**

- **L1.** Prefer sharing the Interop project's `NativeLibraryResolver` over writing a second one, so the two cannot drift.
- **L15.** Key both guards on device and inode (or file ID on Windows) from the handle `TrustedFile` already opens, rather than on a resolved path, which can change between check and use.
- **Minor notes.** The macOS revocation and ACL items are decisions rather than bugs: either document the limits or enforce them. The environment-check note needs only strict decoding.

**Status (2026-12-21, uncommitted in .NET):** done.

Decisions:

- **L15** is documented and closed rather than changed. Only the native library touches key files (spec D13), so no managed handle exists to read a file ID from. The native library already refuses symbolic links (and on Windows junctions, SUBST drives and short names). What a path comparison can't see is a hard link, a copy, or a case variant on macOS.
- **macOS revocation** is enforced, soft-failing offline as Windows does.
- **macOS ACLs** are enforced.

| Item | State in .NET |
|---|---|
| L1 | Done and verified on Linux (Docker, arm64, .NET 10, self-contained). With a `libc.so.6` copied into the application folder, `/proc/self/maps` showed the planted copy serving `TrustedFile`'s `statx`. After the fix, only the system copy is mapped. The Interop resolver's rule moved to `src/Shared/SystemLibraries.cs`, compiled into both assemblies. `HkdfGuard.SecureFile` has its own `SystemLibraryResolver`, which `UnixNative` and `WindowsNative` install from their static constructors before any import is resolved. This also covers `kernel32.dll` on Windows, which the same probe order affected. Tests: every class with a bare-name import installs the resolver (fails without the static constructor), plus the routing rule. |
| L15 | Documented in `NativeCryptoProviderFactory` and `KeyRingBuilder`. The guards catch configuration mistakes by comparing the path as given. There is no cryptographic break, since each algorithm's key is derived from the DEK separately. |
| Linux environment check | Done. Each `/proc/self/environ` entry is decoded on its own and strictly. A non-UTF-8 value of `LD_LIBRARY_PATH`, `LD_PRELOAD` or `LD_AUDIT` is refused with a `SecurityException`; lossy decoding checked a different path, which usually didn't exist and so passed. Other variables' bytes are never decoded. Tests fail with the old decoding. |
| macOS revocation | Done. After the signature check, a second `SecStaticCodeCheckValidity` with `kSecCSEnforceRevocationChecks` runs. `MacOsRevocationPolicy` refuses only `errSecCertificateRevoked`, `errSecCSRevokedNotarization` and `CSSMERR_TP_CERT_REVOKED` (values taken from the SDK headers); anything else, such as an unreachable server, lets the load continue. The installed, signed library passes the real call (status 0). A revoked signature couldn't be produced here, so the refusal is tested only through the policy. |
| macOS ACLs | Done. `src/Shared/MacOsAcl.cs` reads a path's own extended ACL (`acl_get_link_np`) and returns each allow entry granting a write-type right, with its principal resolved through `mbr_uuid_to_id`. Inherit-only and deny entries are skipped. `TrustedFile` refuses a grant to anyone but root, a trusted user or a trusted group. The loader refuses anyone but the install's owners, plus the admin groups on the shared system directories (as it already allows for group-write). Real `chmod +a` tests on this Mac: an allow-write entry on the file or the folder is refused (the tests fail without the ACL read), while a deny entry or a read-only grant is accepted. The installed library's real path passes. |

Full .NET run: all 24 test projects pass.

### Group 8. What ships

**Findings:** [L13](#l13-docker-image-bakes-in-the-working-tree), [L14](#l14-test-only-access-in-shipped-assemblies).

**Why together.** Both are about what ends up in a shipped artifact, and both are fixed in build configuration, not in code.

**Notes.**

- **L13.** Extend `.dockerignore` and pin the base image by digest. Check that no existing image already contains `.git` or `*.runsettings`; if one does, rotate any test credentials it held.
- **L14.** Making `InternalsVisibleTo` conditional on configuration means the tests must build in a non-release configuration. Confirm CI still tests the code it ships. Strong naming is the larger alternative.

**Status (2026-12-21, uncommitted in .NET):** done.

| Item | State in .NET |
|---|---|
| L13 | Done and verified. `.dockerignore` is now an allow-list: the solution, `Directory.*.props`, `nuget.config`, `LICENSE`, `README.md`, `build/package/`, `src/`, `test/`, `benchmark/` and `tools/`. Excluded even inside those: `bin`, `obj`, `runtimes`, `*.runsettings`, `.env*`, `*.user`, `BenchmarkDotNet.Artifacts` and `TestResults`. The base image is pinned to the `sdk:10.0` multi-platform index digest, with a comment on how to move it. Built with a decoy `.env` and `.runsettings` planted: neither, nor `.git`, `docs` or `scripts`, is in the image. The locked restore and Release build succeed, and all 24 test projects pass inside it (Linux arm64, as root). No credential rotation is needed: no workflow builds or pushes this image, and the only local `hkdfguard-*` image belongs to the native-linux repository and holds no `.git`, `.runsettings` or `.env`. |
| L14 | Decided: correct the documentation and trim the grants. Neither suggested fix fits. Conditional grants would mean CI no longer tests the exact Release build it uploads for signing. Strong naming isn't validated on .NET Core, so a friend assembly can claim the public key without the private key. The Azure Artifact Signing signature is Authenticode, which the runtime ignores (the assemblies' `PublicKeyToken` is null). And private reflection reaches every internal anyway. So the `HkdfGuard.Benchmarks` grant is removed; its one need, a ring holding a pipeline's DEK, now reaches the internal factory by reflection. "Never accepts a DEK" now reads "no public API accepts one", with that caveat, in the README, the delivery how-to, `PipelineDataProtector` and the spec. A new test, `ShippedInternalsAccessTests`, fails if any shipped project grants internals to anything but one of the repository's test assemblies. |

Found while verifying L13, and fixed:

- **The Linux native loader refused to load on arm64.** glibc 2.39's list mode on arm64 (`ld-linux-aarch64.so.1 --list`, Ubuntu 24.04) prints the listed object first with no name (`\t (0x...)`), even for a shared library, which amd64 doesn't do. `ParseListing` refused that line, so the loader refused the native library on every arm64 Linux host. It now skips exactly that form (`(0x` followed by hex digits and `)`), and any other unreadable line is still refused. Tests cover the arm64 listing and malformed variants. In the image, the loader's system tests on arm64 now pass.
- **Three trust tests assumed a non-root user.** As root, the files a test writes are root's and so trusted. They're now `[NotRootFact]`, skipped with that reason when running as root.

### Group 9. Fix when nearby

The remaining minor notes (native decrypt failure, partial plaintext, Google payload, budget order, format marker, JSON property match, response name) have no scenario with real impact. Fix each when its code is next changed. Pick up the response-name check if group 2's refetch work touches the AWS or Azure caches.

**Status (2026-12-21, uncommitted in .NET):** done. Each test below fails without its fix.

| Item | State in .NET |
|---|---|
| Native decrypt failure | Done. `NativeBinding.Complete` zeroes the output buffer on any status but success, whatever the library left there. Tested with a fake library that writes plaintext and then reports an authentication failure. |
| Partial plaintext | Done. Confirmed first: `Encoding.UTF8.GetChars` into a too-small span left "SECRET-V" in it before throwing. A shared `Utf8Plaintext.GetChars` counts the characters first and throws `ArgumentException` without writing. It replaces the direct call in `ProtectedCacheBase`, `DataProtector`, `PipelineDataProtector`, `JsonSecretsFileReadOnlyCache` and `FilePerSecretCache`. Tests cover the cache and the protector. |
| Google payload | Documented, not changed. The SDK's `ByteString` and gRPC's receive buffer are managed arrays that the GC may move and copy before they're zeroed; the library has no hook to pin them. Said in the cache's and pipeline writer's class docs and in the README's "A secret never becomes a `string`" section. |
| Budget order | Done. `AeadCryptoSession.TryEncrypt` checks the result size before consuming the budget. Tested by exhausting a small budget after refused calls. |
| Format marker | Done. `HasFormatMarker` ignores leading whitespace and a byte-order mark; its only caller is `ProtectedConfigurationRoot`. Tests cover a leading space, a newline and a BOM. |
| JSON property match | Done. `SecretJsonBody` refuses a path step, `SecretString` or `SecretBinary` that matches only in another case, with `InvalidDataException`. Other properties are still skipped in any case. |
| Response name | Done, in the caches and the pipeline writers. AWS compares the response `Name` exactly (names are case-sensitive and are never ARNs here); Azure reads the name from the `id` and compares ignoring case, refusing an id outside `secrets/`. A mismatch throws `CryptographicException` and nothing from the response is kept: the caches' sink values are discarded and the writers' encrypted values are cleared. |

Full .NET run: all 24 test projects pass.

### Group 10. Carried from the Python and Ruby reviews

**Source.** The 2026-12-22 reviews of the sibling ports: `hkdfguard-python/docs/security-review-2026-12-22.md` (IDs prefixed Py) and `hkdfguard-ruby/docs/security-findings.md` (prefixed Rb). Each finding whose logic also exists here was checked against this working tree, by reading and, where marked, by running it. Findings specific to those languages (`repr` and `inspect` leaks, pip and gem packaging, fork, truthiness, IPv6 parsing) are left out.

**Found here and already fixed:** Py L20. The group 9 other-case guard in `SecretJsonBody` skipped any name longer than 4 bytes per expected character, so a name written wholly as `\uXXXX` escapes (6 bytes each) passed. Reproduced with two test cases; the bound is now 6.

**Not found here:** an unrelated key paired with a certificate (Rb M1a; refused on macOS, the other platforms unchecked), PKCS#12 parse cost (Py M1; the platform loader's limits apply), DN case folding (Rb L19; `OrdinalIgnoreCase` doesn't fold `ı` or `ſ`, tested), an RSA PKCS#1 v1.5 decrypt (Py L24; none exposed), device names (Py L19; refused), a long version field (`int.TryParse`), plaintext after a failed tag (zeroed, tested), oversized bodies (zeroed), Vault deadlines (one token per attempt covers the body), the insecure-TLS warning (Py L13; refused or logged everywhere), the macOS fat-file downgrade (Py L22; fat files are refused), shared release caches and unpinned actions (Py L26). Rb L23 is [M2](#m2-every-release-gate-lives-in-a-file-the-tag-pusher-controls).

| ID | From | Finding in .NET | Checked |
|---|---|---|---|
| X1 | Py L8 | **Azure non-200 body reaches the exception.** The capture policies blank the body of a 200 only. Any other status is handed to the SDK as received, and `RequestFailedException` quotes it; a 203 carrying `{"value":"S3CRET"}` put the value in the message, which is logged. Cache and pipeline writer. | Reproduced |
| X2 | Py L1, L2 | **Linux provider key bypasses the trust check.** `Linux.KeyUri` goes to `SafeEvpPKeyHandle.OpenKeyFromProvider` as given, and `Linux.Provider` accepts any name, `default` and `base` included, so a plaintext key file anywhere loads without `TrustedFile` or `AllowUnprotectedPrivateKey`. No `pin-value` guard exists. | Read |
| X3 | Py L3 | **`NativeCryptoProvider` admits calls after `Dispose`.** `TryEnter` admits whenever a reference is held and never reads `_disposed`, so while any call is in flight new ones are admitted and a disposed ephemeral key keeps working. Its doc says later calls throw. | Read |
| X4 | Py L5 | **A proxy's JSON 404 is read as "missing".** `ReadErrors` returns an empty list for any object without `errors`, so a 404 of `{}` or `{"message":"no route"}` makes a secret silently missing. Cache and pipeline writer. | Read |
| X5 | Py M5, Rb L8 | **Linux ACLs are not read.** On Linux only mode, owner and group are judged; with an ACL the group bits are its mask, so when the group is trusted a named user's write entry passes. | Read |
| X6 | Py L6 | **Names differing only in case share one binding.** The purpose upper-cases ASCII, so on Linux `db-password` and `DB-PASSWORD` are two files with one AAD and either can be copied over the other. `FilePerSecretCache`'s doc says a copy under another name fails. | Read |
| X7 | Py L17, Rb L12 | **Names in logged messages.** "answered a request for secret '{name}' with '{response.Name}'" (group 9) and "An item with the name '{name}' has already been added" are logged and set as span status whatever the sensitive-logging switch says; the store's name may hold CR or LF. | Read |
| X8 | Py info | **Azure challenge verification and vault URI.** A caller's `DisableChallengeResourceVerification = true` is accepted, which sends the bearer token to whatever answers the vault URI; a URI with a path or query is used as given. | Run |
| X9 | Py L9, Rb L7 | **Unreadable startup environment.** When `/proc/self/environ` can't be read, the Linux loader silently checks the current environment instead. | Read |
| X10 | Py L14, L16 | **Vault error text.** Server error strings reach messages uncapped and with control characters; an address such as `https://admin:1234?x@host` is quoted as `https://admin:1234/`. | Run (address) |
| X11 | Rb L16 | **Empty Vault path segments.** The generated methods send `""` (`/v1/kv-v2/data/`); the generic methods refuse it. | Read |
| X12 | Rb M4 | **Followed redirects keep the token.** With `FollowRedirects` on, `VaultClient` checks the scheme only and resends the token to any host. | Read |
| X13 | Rb M1b | **Unprotected PKCS#12 accepted.** A file with no MAC, or an unencrypted key bag, loads under a configured password without `AllowUnprotectedPrivateKey`. | Run |
| X14 | Rb L5 | **Unknown configuration keys are dropped.** A misspelled `Thumbprint` removes the pin. | Read |
| X15 | Py L23 | **Windows revocation:** `TRUST_E_EXPLICIT_DISTRUST` isn't counted as revoked in the second pass. | Read |
| X16 | Py info | **Windows rights and SIDs:** `FILE_WRITE_ATTRIBUTES` isn't guarded; S-1-5-64-10, S-1-18-1, S-1-5-80-0 and S-1-5-13 aren't never-trusted. | Read |
| X17 | Py L10 | **Windows path order:** `Path.GetFullPath` runs before the UNC refusal. | Read |
| X18 | Rb M5 | **Executable's `DT_RPATH`.** The Linux loader doesn't read `/proc/self/exe`'s RPATH; a dependency planted there is refused only after its constructors ran. | Read |
| X19 | Py M6 | **macOS dyld paths.** `DYLD_FALLBACK_*` are ignored and there is no dependency check after load. | Read |
| X20 | Py L21, Rb L9 | **Unix file systems and locks.** Network and FUSE file systems aren't refused; the runtime's shared `flock` lets any reader block reads. | Run (lock) |
| X21 | Py L18 | **Pipeline output folder.** An existing folder isn't checked for a link or its owner. | Read |
| X22 | Py L25 | **Provisioning scripts.** Windows `-Remove` checks and then deletes by path while the test account keeps full control; the Linux script doesn't check `KEY_DIR`, and `shred` and `chgrp` follow links. | Read |
| X23 | Rb L24 | **Generator:** `info.version` is written raw into a comment. | Read |
| X24 | Py M4, Rb M3, L25 | **Release:** sibling packages have open lower bounds, `--skip-duplicate` compares nothing, no `global.json`, no Dependabot. | Read |
| X25 | Py info | **Resolver and pipeline notes:** nested expansion at depth 2 or more has no warning; a few sync calls remain on the async path; a caught `KeyNotFoundException` still lets a partial set be written (documented). | Read |
| X26 | Py info | **Windows working set.** No helper reserves the locked session memory; the getting-started example sizes for 8 key-file sessions and leaves out wrapped-key sessions. | Read |

**Order.** X1-X4 first (a value in a log, a trust check skipped, a disposed key still working, a store silently empty), then X5-X10, then the rest.

**Status (2026-12-22, uncommitted in .NET):** X1-X26 done. Each code fix has tests that fail without it, except X16 and X17, whose tests are Windows-only and haven't run here; X14, X25 and part of X20 and X24 are documentation.

| Item | State in .NET |
|---|---|
| X1 | Done. `src/Shared/KeyVaultErrorBody.cs`, linked into the cache and writer, reads a non-200 body to a secret request into pinned memory (zeroed) and passes it on only if it is exactly Key Vault's error shape (one top-level `error` object, at most 64 KiB); anything else becomes `{"error":{"code":"ResponseWithheld",...}}` naming only the status. Tests: a 203 or 403 carrying a value, an error object with a `value` beside it, and a non-JSON 502 leave no trace of the value in the exception, sync and async; Key Vault's own 403 still reaches it. |
| X2 | Done. Validation refuses OpenSSL's own providers, a path `KeyUri` for any provider but tpm2, a scheme-less or `file:` URI, and `pin-value` anywhere in a `pkcs11:` URI (path or query, any case, percent-encoded), never quoting the URI. The loader reads a tpm2 path through `TrustedFile` and requires a TSS2 key (PEM label or DER type OID) before OpenSSL sees it. Custom providers stay allowed, as before. 26 new tests; a plaintext PKCS#8 file as `KeyUri` is refused. |
| X3 | Done. `TryEnter` refuses once `_disposed` is set; a call already in flight still finishes and releases the key. Test: encrypt and decrypt started inside an in-flight call after `Dispose` throw `ObjectDisposedException` (before the fix they were admitted, and the test recursed). |
| X4 | Done. `VaultHttp.ReadErrors` gives an empty list only for an empty `errors` array or a KV v2 `data` object holding `metadata`; any other object without `errors` is null, so a 404 with it is a failure. Tests for `{}`, `{"message":...}` and `{"data":null}` in the reader, the cache and the writer. |
| X5 | Done. `UnixNative` reads each component's `system.posix_acl_access` with `lgetxattr` (no link following); `LinuxAcl` returns each named user's and group's write grant after the mask, and the existing grant check refuses untrusted ones (the message now says `setfacl -x` on Linux). Parser tests on every platform; in Docker (Linux arm64, `setfacl -m u:65534:rwx` on a 0775 folder whose group is trusted) the read is refused, a masked or read-only entry is accepted, and with the ACL read removed the test fails. |
| X6 | Done, without a format change. `FilePerSecretCache` finds a name's file ignoring case on every platform (as `JsonSecretsFileReadOnlyCache` and the binding already did) and refuses a name with more than one case variant in the folder. The doc no longer says each spelling is bound separately. On Linux in Docker both tests fail with exact-path lookup. |
| X7 | Done. The AWS, Azure and Google cache and writer mismatch messages name only the secret requested ("with another secret"); `ProtectedCache.Add`'s duplicate message names none. The README's Diagnostics section says failures are logged whatever the flag, and what their messages may carry. A store name with CR/LF is tested. |
| X8 | Done. `src/Shared/KeyVaultClientChecks.cs` refuses `DisableChallengeResourceVerification`, content logging, and a vault address that isn't https or has a path, query, fragment or credentials, in both constructors. |
| X9 | Done. A module initializer reads `/proc/self/environ` when the interop assembly loads; the loader uses a fresh read, else that copy, and refuses with `SecurityException` if neither exists. `/proc/self/environ` can still be overwritten by the process itself (Ruby L7's `setproctitle` case), which this doesn't detect. |
| X10 | Done. `VaultHttp.QuoteErrors` quotes at most 8 errors of 512 characters, control characters replaced, in the cache, writer and `VaultResponseException`; the full list stays on the exception. `Redacted` quotes nothing for an address containing `@`. |
| X11 | Done. `EscapePathSegment` refuses an empty value or empty segment (`a//b`, a leading or trailing `/`); `EscapeNameSegment` refuses `""`. Tests: `KvV2ReadAsync` with each, a mount path with `//`, and `Transit*` with an empty name send nothing. |
| X12 | Done. A followed redirect must lead to the address's own server (host and port) or one listed in the new `VaultClientOptions.RedirectHosts` ("host" or "host:port"; a bare host takes the address's port); anything else throws `VaultRedirectException` before the token is sent. Entries are validated at construction. The existing redirect tests now name their target; 6 refusal and 4 follow cases added. |
| X13 | Done. `src/Shared/Pkcs12Protection.cs`, linked into Options.Certificate and the Vault client, reads the PFX before it is loaded and refuses one with no MAC, or a private key in a plain keyBag outside an encrypted safe (BER constructed strings handled, copies zeroed). Options.Certificate skips it only with `AllowUnprotectedPrivateKey`; Vault key stores always check. Tests show .NET opening a MAC-less file under any password without the check. |
| X14 | Done (docs). README, `CertificateOptions` and the DEK how-to bind with `ErrorOnUnknownConfiguration`, saying why: a misspelled `Thumbprint` is otherwise dropped and the pin with it. |
| X15 | Done. `TRUST_E_EXPLICIT_DISTRUST` (0x800B0111), a signer in an Untrusted Certificates store, refuses the load with its own message. Tested on every platform (the policy makes no Windows calls). |
| X16 | Done, untested here. `FILE_WRITE_ATTRIBUTES` is a guarded right, and S-1-5-13, S-1-5-64-10, S-1-18-1 and S-1-5-80-0 are never trusted. Windows-only tests added. |
| X17 | Done, untested here. `VerifyNotRemote` refuses a path starting with two separators of either kind, or a relative one whose current directory is UNC, before `Path.GetFullPath` can contact a server. Windows-only tests added. |
| X18 | Done. `ElfDependencies` reads `DT_RPATH` and `DT_RUNPATH` (strict UTF-8). With no `DT_RUNPATH`, every folder on the executable's `DT_RPATH` must pass the path checks before list mode or dlopen (`$ORIGIN` expanded; other tokens, relative and empty entries refused). The SDK's `dotnet` has neither, so nothing changes for it; a Linux system test checks the real executable. |
| X19 | Done. `DYLD_FALLBACK_LIBRARY_PATH` and `DYLD_FALLBACK_FRAMEWORK_PATH` are refused with the other substituting variables. After dlopen, no image dyld mapped may carry an absolute dependency's leaf name from another path (`_dyld_image_count`/`_dyld_get_image_name`). The installed library passes against the real image list on this Mac. |
| X20 | Done. `TrustedFile` on Unix, `ElfDependencies` and the macOS loader's header read open with `open(2)` (`UnlockedFile`, `UnixNative.OpenForReading`): .NET's own open takes a shared `flock` that any reader's exclusive one made fail (tested: the read failed before). Network and FUSE file systems are documented, not refused. |
| X21 | Done. The pipeline writer refuses an output folder that is a symbolic link or reparse point, or on Unix one its group or others can write; nothing is written. |
| X22 | Done (scripts, parsed but not run). Linux: `KEY_DIR` must be a real root-owned folder not world-writable, a linked `.tpmauth` is unlinked rather than shredded, and `chgrp -h` refuses links. Windows `-Remove`: takes the test account's access away and checks again before deleting. |
| X23 | Done. The generator refuses an `info.version` that isn't 1-32 letters, digits, `.`, `+` or `-`. |
| X24 | Done. `global.json` pins SDK 10.0.405 (`latestPatch`) and the workflows install from it; `.github/dependabot.yml` covers NuGet and Actions. The nuget job no longer uses `--skip-duplicate`: a version already there is compared entry by entry, `.signature.p7s` aside, and the job fails on a difference. Open lower bounds are documented as deliberate. |
| X25 | Done (docs). Items resolve one level deep (already documented, so no nesting warning is needed); the resolver doc says when an async lookup can still fetch synchronously; the pull's exception doc says what catching it writes. |
| X26 | Done. New `NativeLockedMemory.Reserve(keyFileSessions, wrappedKeySessions)` raises the maximum and then the minimum working set, soft limits as before, adding only what earlier calls haven't. Getting-started sizes for both kinds of session; the error message names the helper; the test helper's comment no longer calls 64 the ceiling. |

Full .NET run: all 24 test projects pass on macOS and, in Docker, on Linux arm64.

### Group 11. Second review, after the fixes

**Source.** A full re-review of the libraries, scripts and workflows at commit `e5d184c` on `feature/AddNativeEncryptDecrypt`, 2026-12-22, after groups 1-10 were committed. Line numbers refer to that commit. It was split into five areas (native loading, the Vault client, the cryptographic core, caches and pipelines, build and release), each read in full, and it looked hardest at the fixes above. Only Linux behaviour was run, and only where the Status column says Reproduced. The native library and the GitHub, Azure and nuget.org settings stay out of scope.

**Result:** no critical or high-severity defect. Three medium, nine low, and the notes below. No finding at all in native loading: the X3, X5, X9, X18, X19, X20 and X26 fixes held up, and X18 was tested against glibc with small C programs.

| ID | Severity | Finding | Where | Status |
|---|---|---|---|---|
| Y1 | Medium (availability) | **A Vault token outlives its key version.** `StaticVaultToken.Protect`, `VaultClientOptions.FromEnvironment` and a login's token passed to `SetToken` encrypt the token once, under the ring's current key, and nothing encrypts it again on rotation (only `ProtectedCache` registers `AddRotationCallback`). With a rotating ephemeral key, as the README recommends, every `VaultClient` request and every `HashiCorpVaultSecretCache` fetch fails once that version retires (about 2-3 days at the defaults), until restart. `DecryptToken` maps the `KeyNotFoundException` to "returned a token that isn't protected by the token protector", which names the wrong cause. Since M3's fix, the cache refetches at exactly the time the token stops decrypting. | [IVaultTokenProvider.cs:50](../src/HkdfGuard.Integration.HashiCorpVault/IVaultTokenProvider.cs#L50), [VaultHttp.cs:460](../src/HkdfGuard.Integration.HashiCorpVault/VaultHttp.cs#L460), [VaultClientOptions.cs:152](../src/HkdfGuard.Integration.HashiCorpVault/VaultClientOptions.cs#L152) | Confirmed |
| Y2 | Medium (test hosts only) | **X22's Windows `-Remove` fix leaves the test account's access.** `icacls /inheritance:r` removes inherited entries only, and `/grant:r` replaces the entries of the SIDs it names (SYSTEM, Administrators). The test account's full control is an explicit entry, from `New-ProtectedFolder` or the provisioning `icacls`, so it survives. `Remove-TreeWithoutFollowingLinks` then checks each entry for a reparse point and deletes by path, so the account can swap a subfolder for a junction between the check and the delete (an oplock makes the timing exact) and turn the elevated delete onto another folder. The provisioning path (lines 430-433) has the same misreading: an explicit entry for another SID on a folder found already there survives, contrary to the comment "nobody else anything". | [provision-windows-test-key.ps1:387](../scripts/provision-windows-test-key.ps1#L387), [:432](../scripts/provision-windows-test-key.ps1#L432) | Plausible: the ACL semantics are established by reading; the race was not run |
| Y3 | Medium | **The verify job checks only a package's `.dll` and `.exe` files.** The `.nuspec` (id, version, dependencies), `build/`, `buildTransitive/`, `tools/`, `analyzers/` and `contentFiles/` entries, and the `.snupkg` beyond its existence, are not compared with anything. Code running in the pack job, which `release.yml` says is "checked by the verify job, not trusted", can add a `build/<Id>.targets` that runs in every consumer's build, add a dependency, or change the nuspec's version or id. The assemblies stay byte-identical, so verify passes and the package is attested and published. The same code could also act in the build job, so this is a boundary the design claims rather than a new attacker. | [HkdfGuardPackaging.ps1:159](../scripts/HkdfGuardPackaging.ps1#L159), [release.yml:303](../.github/workflows/release.yml#L303) | Confirmed |
| Y4 | Low | **The no-replace rename isn't atomic on Linux or macOS (L7 guard).** With `replace` false, `File.Move(temporary, path, overwrite: false)` on Unix runs `lstat(path)` and, if nothing is there, plain `rename()`, which replaces whatever arrived in between. It uses link-then-unlink only when `lstat` found something. Two runs with `replaceExisting: false` writing `a/b` and `a#b` (both `a__b`) into one folder, or a local user who can write there, can replace a file the guard should have refused. The spec requires a no-replace rename, link-then-unlink or exclusive create. The existing test plants the file before `Move`'s `lstat`, so it exercises only the link path. Windows' `MoveFileEx` is atomic. | [SecretPipelineWriter.cs:280](../src/HkdfGuard.Pipeline/SecretPipelineWriter.cs#L280) | Confirmed against the dotnet/runtime v10.0.0 source; not reproduced |
| Y5 | Low | **X21's output-folder check covers only the folder itself.** `CreateFolder` refuses a link and, on Unix, group or other write. It does not check the owner (a folder another user made 0755 passes, which matters when the writer runs as root), the folders above it, or POSIX ACLs. It checks by path and then writes by path, so whoever can write the parent can swap the folder for a link after the check. Contents are ciphertext bound to their names and `FilePerSecretCache` checks the folder again through `TrustedFile`, so what remains is denial of service, rollback to an older ciphertext under the same name, and files written into a folder of the attacker's choosing. | [SecretPipelineWriter.cs:241](../src/HkdfGuard.Pipeline/SecretPipelineWriter.cs#L241) | Confirmed |
| Y6 | Low | **AWS has no counterpart to X1 and X8.** For a non-2xx status the SDK throws before either capture handler sees the response; its `HttpErrorResponseExceptionHandler` reads the body into unpinned memory and, when `config.LogResponse` is set or `AWSConfigs.LoggingConfig.LogResponses` isn't `Never` (process-wide, commonly `OnError`), logs it whole. Neither constructor refuses those settings. An intermediary answering `GetSecretValue` with a 4xx or 5xx whose body is the real secret, X1's scenario, puts it in the AWS SDK log. A 2xx, a 203 included, is captured and redacted before the SDK's own success log. | [SecretCapture.cs:46](../src/HkdfGuard.Cache.AwsSecretsManager/SecretCapture.cs#L46), [PipelineSecretCapture.cs:50](../src/HkdfGuard.Pipeline.AwsSecretsManager/PipelineSecretCapture.cs#L50), [AwsSecretsManagerSecretCache.cs:62](../src/HkdfGuard.Cache.AwsSecretsManager/AwsSecretsManagerSecretCache.cs#L62) | Plausible: the missing refusal is confirmed; SDK behaviour is from aws-sdk-net source, not the pinned 4.1.0 binary |
| Y7 | Low | **Release artifacts are fetched by name only.** Downloads use `name:` with no artifact id or digest. A v4 artifact is immutable unless deleted, and any job in the run holds a token that can delete one and upload another under the same name. Test code in `build.yml`, which runs after `unsigned-build` is uploaded and in the same job, could replace it, and sign would then sign the replacement (defeating L11's fix). Code in the pack job could replace `signed-assemblies` with an older release's signed DLLs, and verify, which compares against that artifact, would pass. Could not determine whether a finished job's token can still replace `verified-release-assets` while the nuget job waits for approval. | [build.yml:62](../.github/workflows/build.yml#L62), [release.yml:213](../.github/workflows/release.yml#L213), [:388](../.github/workflows/release.yml#L388), [:446](../.github/workflows/release.yml#L446) | Plausible: depends on GitHub's artifact service; not tested |
| Y8 | Low | **Token lookup redaction keys on the literal request path.** `IsTokenLookup` matches a path ending in `/auth/token/lookup` or `/auth/token/lookup-self`. The generated methods send a multi-segment mount or secret path as one segment with its `/` escaped (`EscapePathSegment`), which Vault decodes, so `KvV1ReadAsync("lookup-self", new() { MountPath = "auth/token" })` reaches the same endpoint as `/v1/auth%2Ftoken/lookup-self`. Vault then answers with the client's own token as `data.id`, unredacted, and it is returned as the "secret". Matters where an attacker chooses the mount or path an application reads and the application returns or logs what it read. The same gap applies to unwrapping a wrapped lookup response, and after a followed redirect, which is checked against the original path. | [VaultClient.Requests.cs:173](../src/HkdfGuard.Integration.HashiCorpVault/VaultClient.Requests.cs#L173), [VaultClient.cs:309](../src/HkdfGuard.Integration.HashiCorpVault/VaultClient.cs#L309) | Confirmed on the client side; that Vault routes `%2F` as `/` is the code's own stated assumption |
| Y9 | Low | **X10 missed the reason phrase.** `VaultResponseException.Create` puts `response.ReasonPhrase` in the message as received. Over HTTP/1.1 a hostile server or proxy can send ESC, BEL, NUL or U+0085 (NEL, a line break in many log viewers) there, up to the 64 KiB header limit. X10's sanitiser covers the error list only. Separately, `QuoteErrors` uses `char.IsControl`, which leaves U+2028, U+2029 and bidi overrides such as U+202E. | [VaultExceptions.cs:42](../src/HkdfGuard.Integration.HashiCorpVault/VaultExceptions.cs#L42), [VaultHttp.cs:119](../src/HkdfGuard.Integration.HashiCorpVault/VaultHttp.cs#L119) | Reproduced: .NET 10's `ReasonPhrase` setter accepts ESC and NEL |
| Y10 | Low (test hosts only) | **X22's Linux `KEY_DIR` checks don't cover `--remove` or group write.** The `--remove` branch shreds and deletes in `KEY_DIR` as root and exits before the checks at lines 225-231 run. Those check world write only (`8#002`), though the test account must be in `KEY_DIR`'s group, so a group-writable `KEY_DIR` is writable by exactly the account the link checks defend against. Not exploitable with the package's own permissions (`root:hkdfguard 0750` here). | [provision-linux-test-key.sh:166](../scripts/provision-linux-test-key.sh#L166), [:231](../scripts/provision-linux-test-key.sh#L231) | Confirmed |
| Y11 | Low | **X4 at status 200.** X4 made a 404 of `{}` or `{"message":...}` a failure. The same bodies at 200, and `{"data":null}` or, for KV v2, `{"data":{}}`, still read as a secret with no keys, so a `ProtectedCacheCollection` falls through to its next source. Real Vault never answers 200 without `data` (v1) or `data.data` and `data.metadata` (v2). | [HashiCorpVaultSecretCache.cs:181](../src/HkdfGuard.Cache.HashiCorpVault/HashiCorpVaultSecretCache.cs#L181), [HashiCorpVaultSecretPipelineWriter.cs:194](../src/HkdfGuard.Pipeline.HashiCorpVault/HashiCorpVaultSecretPipelineWriter.cs#L194) | Confirmed |
| Y12 | Low (Windows, availability) | **Any reader of a trusted file can block `TrustedFile` from opening it.** The Windows open asks for `FileShare.Read`, so an account with read access that holds the file open with no sharing makes every load fail with a sharing violation. X20 fixed the Unix twin (the runtime's `flock`) only. The owner and DACL checks look at write rights, so read access is enough. Cannot be prevented fully on Windows. | [TrustedFile.cs:309](../src/HkdfGuard.SecureFile/TrustedFile.cs#L309) | Plausible: standard share-mode behaviour, not run |

**Suggested fixes.**

- **Y1.** Give `StaticVaultToken` a way to encrypt the token again on rotation, for example a `Protect` overload taking the `IKeyRing` that registers a rotation callback, as `ProtectedCache` does. At least, report `KeyNotFoundException` in `DecryptToken` with its own message ("its key version has been retired"), and document the limit beside each `StaticVaultToken` example.
- **Y2.** Before deleting, remove the test account's entry (`icacls $testFolder /L /remove:g "*<testSid>"`), take ownership of and reset everything beneath (`/T /L`), check again, then delete. Better: rename the folder into a new Administrators-only parent first and delete it there, since handles the account already holds survive an ACL change. When provisioning, set the whole DACL, or refuse a found folder carrying explicit entries for anyone else, as the root check does.
- **Y3.** In verify, allow-list each package's entries (`[Content_Types].xml`, `_rels/.rels`, the `.psmdcp`, `<id>.nuspec`, `README.md` equal to `build/package/README.md`, `lib/<tfm>/<id>.dll`); parse the nuspec and require its id and version to equal the file name and `$VERSION`; allow as dependencies only sibling ids at that version and the ids in the project's `packages.lock.json`. For the `.snupkg`, allow only `lib/<tfm>/<id>.pdb` and metadata.
- **Y4.** On Unix, `link(temporary, path)` then `unlink(temporary)`, or `renameat2(RENAME_NOREPLACE)` on Linux and `renamex_np(RENAME_EXCL)` on macOS, with `EEXIST` as the refusal. Add a test that plants the file between the existence check and the rename.
- **Y5.** Require the folder's owner to be the effective user or root, and check the folders above it as `TrustedFile` does (or reuse it). Ideally open the folder once and write relative to that handle. Otherwise, document the check as advisory.
- **Y6.** Refuse `config.LogResponse` and `AWSConfigs.LoggingConfig.LogResponses != Never` in both constructors, as `KeyVaultClientChecks` does for Azure. Optionally catch `HttpErrorResponseException` for capturing requests and keep only `__type` and `message` when the body is AWS's error shape.
- **Y7.** Carry a SHA-256 manifest of each hand-off through job outputs (build to sign, sign to verify, verify to publish and nuget), and have each consumer hash what it downloaded and fail on a difference. Move the tests to a job that needs build, so the job producing `unsigned-build` never runs test code. Downloading by `artifact-ids` from the upload step's output also works, since a replaced artifact gets a new id.
- **Y8.** Test the unescaped path (`Uri.UnescapeDataString`) of the request actually sent. More robust: on any response, overwrite a `data.id` string equal to the token just sent, compared in pinned memory.
- **Y9.** Use `status.ToString()` alone, or pass the reason phrase through the same sanitiser with a short cap. In the sanitiser, also replace line separator, paragraph separator and format (Cf) characters.
- **Y10.** Move the `KEY_DIR` checks above the `--remove` branch and test `8#022`.
- **Y11.** On success, require the envelope: `data` an object, and for KV v2 one holding `metadata`; otherwise throw.
- **Y12.** Document that read access to trusted files must be limited to the service account and administrators, widen the `IOException` doc (it says only "open for writing"), and optionally retry briefly on `ERROR_SHARING_VIOLATION`.

**Notes.** No scenario with real impact; fix when nearby.

- **Partial plaintext, bytes direction (group 9 gap).** `ProtectedConfigurationRoot.Decrypt(name, Span<byte>)` calls `Encoding.UTF8.GetBytes` into the caller's buffer, which writes what fits before throwing ([ProtectedConfigurationRoot.cs:97](../src/HkdfGuard.EncryptedConfiguration/ProtectedConfigurationRoot.cs#L97)). Reproduced: an 8-byte buffer was left holding `SECRET-V`. Add a `Utf8Plaintext.GetBytes` that counts first. It is the only such site found.
- **A template item can resolve to empty.** `ProtectedCacheValueProvider` reports `Found` when `Decrypt` returns 0 after `TryGetMaxDecryptedLength` said the key exists, so a value that disappears between the two calls (a `ProtectedConfigurationRoot` over a file being reloaded) is substituted as empty and the result cached until `Invalidate` ([ProtectedCacheValueProvider.cs:75](../src/HkdfGuard.Integration.ConfigurationResolver/ProtectedCacheValueProvider.cs#L75), and `:111`). Return `NotFound` for 0, in both methods and both branches.
- **Key text in strings after a misconfiguration.** A PEM certificate file is decoded with `Encoding.UTF8.GetString`, so a combined certificate-and-key PEM at `File.Path` puts the private key in a string ([CertificateOptionsLoader.cs:271](../src/HkdfGuard.Options.Certificate/CertificateOptionsLoader.cs#L271)). `IsTpmKeyBlob` copies a clear PEM key given as `KeyUri` into a string and an unzeroed array before refusing it (`:374`). Read both through the pinned overload, and refuse a certificate file holding a `PRIVATE KEY` block.
- **`InMemoryCryptoProvider.Encrypt`** throws from `AeadValue.GetLength` for a plaintext over about 1.6 GB before zeroing it ([AeadValueCodec.cs:22](../src/HkdfGuard.CryptoProvider.Managed/AeadValueCodec.cs#L22)). The library's own callers zero on that path; a direct caller of the public provider is not covered, contrary to `ICryptoProvider`'s contract.
- **OpenSSL may try `KeyUri` as a file first (X2 residual).** For a URI without `://`, `OSSL_STORE_open_ex` tries the `file` scheme first. The .NET shim loads only the named provider into a fresh library context, so this matters only for a custom provider that ships a `file` store. Allow-listing providers, or schemes per provider (`handle:` and `object:` for tpm2, `pkcs11:` for pkcs11), would close it. Separately, the documented absolute-path form for a TPM key blob may not open at all with only tpm2 loaded; it fails closed. Test on a TPM host.
- **`Pkcs12Protection` looks for a keyBag only at the top level of a plain safe (X13 residual).** A keyBag inside a `safeContentsBag` isn't seen. .NET's managed reader likely ignores nested bags; whether Windows' `PFXImportCertStore` honours them was not determined. Recurse with a depth cap, or refuse any other bag type in a plain safe.
- **Malformed ELF fails closed with the wrong exception.** An unbounded `p_filesz` can make the `checked` offset arithmetic throw `OverflowException` instead of `SecurityException` ([ElfDependencies.cs:181](../src/HkdfGuard.Native.Interop/Internal/ElfDependencies.cs#L181)), and the post-load `ReadNeeded` call isn't wrapped, so its I/O exceptions also leave `Load()` untranslated. Only root-controlled files and `/proc/self/exe` are parsed.
- **Native ABI types not checked against the header.** Every length in [FunctionPointerApi.cs](../src/HkdfGuard.Native.Interop/Internal/FunctionPointerApi.cs) is `int` and every pointer uses the platform-default convention. No native header is in this repository or installed on the test host. Confirm the lengths are `int32_t`, not `size_t`, and, if a 32-bit Windows build exists, that its exports match the default stdcall (or refuse x86).
- **Vault JSON exceptions quote response content.** `VaultClient.Parse` lets `JsonException` out unwrapped, and its message quotes the rejected byte and path; `VaultJson.cs:129` quotes a whole server string ("isn't a date-time"). The cache and writer already wrap these with the position only.
- **The redirect log line keeps user info.** `Log.FollowingRedirect` logs `target.GetLeftPart(UriPartial.Path)` ([VaultClient.Requests.cs:288](../src/HkdfGuard.Integration.HashiCorpVault/VaultClient.Requests.cs#L288)), which keeps it (reproduced). Log `VaultHttp.WithoutQuery(target)`, as L6's fix does for `RedirectLocation`.
- **Vault documentation.** `FollowRedirects` says 301, 302 or 307; 308 is followed too. `HashiCorpVaultSecretCacheOptions.HttpMessageHandler` says a handler of another type is accepted; `VaultHttp.FollowsRedirects` refuses it. A `RedirectHosts` entry `"host:"` parses and takes the scheme's default port, not the address's.
- **Spec and code differ on file names.** `FilePerSecretCache.IsValidName` also refuses a trailing `.` and Windows device names, which spec §4.1 rule 4 doesn't mention, and the writer's message at [SecretPipelineWriter.cs:575](../src/HkdfGuard.Pipeline/SecretPipelineWriter.cs#L575) describes the older rule. The code is the stricter one; update the spec so ports refuse the same names.
- **README "Verifying a package".** The attested subject is the `.nupkg` before nuget.org adds `.signature.p7s`, so `gh attestation verify` fails on a package downloaded from nuget.org. Say to verify the GitHub Release file or the extracted `lib/net10.0/<id>.dll`, which are attested too.
- **The nuget duplicate comparison keeps one hash per entry name.** `$hashes[$entry.FullName]` is case-insensitive and the last duplicate wins, while `ZipArchive.GetEntry` returns the first ([release.yml:538](../.github/workflows/release.yml#L538)). Needs someone who can already push the id. Fail on a repeated name, ignoring case, and compare entry counts.
- **Linux provisioning script matches names as patterns.** `grep -qx -- "$2"` and `grep -v -x -e "${TEST_USER}"` (lines 219, 248) treat names as regular expressions, so a test user `a.b` hides a group member `aXb`. Use `-F`.
- **Generator.** `CSharp.Literal` emits U+2028 and U+2029 raw, which is a compile error, not injection. The checked-in `openapi.json` records no upstream commit or hash.

**Checked and dropped.**

- **Vault cache retrying parse failures.** Reported as `InvalidDataException` being an `IOException`, which `IsTransient` retries. It derives from `SystemException` (checked on .NET 10), so parse failures are not retried and the comment beside the retry call is right.
- **An intermediate library's `DT_RPATH` redirecting a dependency (X18).** Disproved with C programs against glibc 2.44: for a `dlopen` of an absolute path, only the executable's `DT_RPATH` applies, its `DT_RUNPATH` does not, and the stock .NET 10.0.16 host and runtime libraries have neither.
- **Windows callback ACEs hidden from `VerifyTrustedOnly`, and a null DACL.** Callback allow ACEs surface as allow rules, and a null DACL reads as Everyone full control and is refused.
- **`KeyRing.Add` racing `Dispose`, `NativeCryptoProvider` reference counting, and rotation re-encryption racing `AddOrUpdate`.** Every interleaving walked; no leaked key, no call admitted after dispose, no permanently dead entry.
- **Redirect control and the PKCS#12 MAC check from `df33163`.** Every bypass tried (relative and protocol-relative `Location`, user info, backslashes, IPv4 forms, IDN, trailing dots, default ports, https to http, chains, BER tricks, junk in place of the MAC) failed.

**Status (2026-12-23, uncommitted in .NET):** Y1-Y12 and every note done except the four listed as open at the end of the table. Each code fix has tests; Y1, Y4 and Y8 were also run without their fix and fail. Y2 is a script change that parses but hasn't run; Y12's retry policy is tested, but not the Windows open. The workflow changes (Y3, Y7) parse; the packaging checks they call were run against all 24 packages and 17 altered ones.

| Item | State in .NET |
|---|---|
| Y1 | Done. `StaticVaultToken.Protect(tokenProtector, keyRing, token)` and `KeepCurrent(tokenProtector, keyRing)` register a rotation callback that decrypts the token into pinned memory and encrypts it again under the current key before the old version is retired; `HashiCorpVaultSecretCache` calls `KeepCurrent` itself, and `VaultClientOptions.FromEnvironment(tokenProtector, keyRing)` is new. A token under a retired version now says so ("a key version the key ring no longer holds"). Docs and how-to updated. Tests: a token protected before a rotation still decrypts after the old version retires (fails without the fix). |
| Y2 | Done (script, parsed but not run). `-Remove` replaces the folder's whole access list (the test account's own entry included), moves the folder into a new Administrators-only folder with a random name, then deletes it there, giving each entry to Administrators and resetting it before reading or deleting it, top down, never following a link. Provisioning sets the whole access list too, removing any other SID's entry and checking the result. |
| Y3 | Done. `Assert-HkdfGuardPackageContents` in `scripts/HkdfGuardPackaging.ps1`, run by verify and by CI on the unsigned packages: an allow-list of entries (duplicate names refused, ignoring case), `README.md` equal to `build/package/README.md`, and a nuspec (DTD prohibited) whose id, version, commit, metadata elements and dependencies are checked (siblings at the release version, or direct entries in the project's lock file); the `.snupkg` holds only the `.pdb` and is a `SymbolsPackage`. Run against all 24 packages and 17 altered variants; all variants refused. |
| Y4 | Done, reproduced. New `SecureFileSystem.MoveWithoutReplacing`: `link(2)` then `unlink` on Unix (`EEXIST` refuses), `File.Move(overwrite: false)` on Windows. Test: 32 racers plant the file between check and rename; the old code lost the race in 3 runs out of 3 on macOS, the new one never. |
| Y5 | Done. `SecureFileSystem.VerifyPrivateFolder` (policy in `UnixFolderChecks`): the folder must be owned by the effective user or root, not a link, not group- or world-writable, and every folder above it owned by root or that user and not writable by others, unless root-owned and sticky; links above it followed only when owned by root or that user. Windows still checks the folder for a reparse point only. |
| Y6 | Done. `src/Shared/AwsClientChecks.cs`: both AWS constructors refuse `ClientConfig.LogResponse`, and each fetch or read refuses `AWSConfigs.LoggingConfig.LogResponses` other than `Never`. Catching `HttpErrorResponseException` (optional) not done. |
| Y7 | Done. Every hand-off (build to sign, pack and verify; sign to pack and verify; verify to publish and nuget) is downloaded by artifact id and checked against a SHA-256 digest of its files passed as a job output. Tests run in their own job, so the job uploading `unsigned-build` runs no test code. |
| Y8 | Done. Any response's `data.id` equal to the token sent, or the client's own token, is overwritten in place, compared in pinned memory (JSON escapes handled); the lookup paths are also matched on the unescaped path. Tests: `%2F`, `//`, a trailing `/`, an escaped id, and a lookup through `Read`; all fail with the old path-only check. |
| Y9 | Done. The reason phrase goes through `VaultHttp.QuoteServerText` (64 characters), which now also replaces line and paragraph separators and format characters. |
| Y10 | Done (script, `bash -n`). The `KEY_DIR` checks run before `--remove` and refuse group write (`8#022`); names are matched with `grep -F`. |
| Y11 | Done. A 200 must hold the envelope, `data.metadata` for KV v2 and `data` for v1, or the cache and writer throw `InvalidDataException`; a deleted latest version still reads as missing. |
| Y12 | Done (docs and retry). `TrustedFile`'s class doc and the README say to limit read access to the service account and administrators on Windows; the `IOException` docs name the no-sharing case; the Windows open retries a sharing violation four times within 360 ms. The retry policy is tested on every platform; the Windows open itself isn't run here. |
| Partial plaintext, bytes | Done. `Utf8Plaintext.GetBytes` counts first; `ProtectedConfigurationRoot.Decrypt(name, Span<byte>)` uses it. Test: an 8-byte buffer stays zero. |
| Template item empty | Done. `ProtectedCacheValueProvider` returns `NotFound` when `Decrypt` returns 0, in both methods and both branches. |
| Key text in strings | Done. Certificate files (`File.Path`, `Linux.CertificateFile`) are read in pinned memory and refused if any PEM block is a private key; `IsTpmKeyBlob` works on the pinned bytes, with no string and no unzeroed copy. |
| `InMemoryCryptoProvider.Encrypt` | Done, untested (needs a plaintext of about 1.6 GB). The plaintext is zeroed when sizing the value throws. |
| Malformed ELF | Done. An out-of-range string table offset is refused as malformed, and `ElfDependencies`' path methods report a file that can't be opened or read as `SecurityException`, so `Load()` throws what it documents. |
| `Pkcs12Protection` nesting | Done. A keyBag inside `safeContentsBag`s is found, up to 8 levels; deeper is refused. |
| Vault JSON, redirect log, Vault docs | Done with Y8 and Y9: `Parse` wraps `JsonException` giving only the position; the date-time error doesn't quote the value; the redirect log drops user info and query; docs say 308 and the handler rule; a `RedirectHosts` entry ending in `:` is refused. |
| Spec file names | Done. Spec §4.1 rule 4 and the writer's message include the trailing `.` and Windows device names. |
| README "Verifying a package" | Done. Says the attested `.nupkg` is the GitHub Release file, and shows verifying the extracted DLL for a package from nuget.org. |
| nuget duplicate names | Done with Y3: the nuget job's comparison throws on a repeated entry name, ignoring case. |
| Linux `grep -F` | Done with Y10. |
| Generator literal | Done. `CSharp.Literal` escapes line and paragraph separators and format characters; regenerated output is unchanged. |
| Open | `openapi.json` provenance (its upstream commit or hash isn't known here); OpenSSL `file:` scheme and the TPM blob path (need a TPM host or the native repository); native ABI types (need the native header). |

Full .NET run: all 24 test projects pass on macOS. Not yet run on Linux or Windows.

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
5. Consider a separate signing profile for the managed packages, so this repository's release controls stop bounding the native loader's signature check. *Decided: not adopted, to limit Azure spend; see [group 1's status](#group-1-release-pipeline-integrity).*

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
