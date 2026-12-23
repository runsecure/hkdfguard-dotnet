# Specification: pipeline secret names and template escapes, version 1

**Status:** Accepted · **Date:** 2026-12-21
**Resolves:** security review findings [L7](../security-review-findings.md#l7-pipeline-file-names-collide)
(pipeline file names collide) and [L8](../security-review-findings.md#l8-a-secret-containing--is-treated-as-a-template)
(an escaped item reads differently with and without other items).
**Reference implementation:** `hkdfguard-dotnet` (`SecretPipelineWriter`,
`ResolvingProtectedCacheCollection`), commits `aba3910` and `1ec72ad`.
**Applies to:** every language port: .NET, Go, Java, Node and Python.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are used as in RFC 2119.

---

## 1. Scope

Every port MUST behave as this spec says, so that the same list of names is accepted or refused
alike everywhere, and the same files are written. Neither change alters the encrypted value format
or any file name for a name that is still accepted. Code that worked before keeps working, except
for names this spec now refuses.

Error types and message wording follow each language's conventions. A refusal message SHOULD
name the secret and say which rule refused it.

## 2. Terms

- **Secret name:** one entry of the list given to a pipeline writer: the store's name for a
  secret (the **store name**), optionally followed by `#` and a **key**. `prod/app#password` is
  store name `prod/app`, key `password`. The split is at the **first** `#`.
- **Default key:** the key a store reads when a secret name has no `#`, for a store whose secrets
  are always sets of keys (HashiCorp Vault KV). Other stores read the whole value.
- **File name:** the name a value is written and read under: the file name of
  `WriteProtectedSecretFiles`, the member name of `WriteJsonSecrets`, the entry name in the tar
  stream, and the AAD the value is encrypted under.

## 3. The file name (unchanged)

The file name is the secret name with each `/` and each `#` replaced by `__` (two underscores),
in order, and nothing else changed:

| Secret name | File name |
|---|---|
| `app` | `app` |
| `prod/app` | `prod__app` |
| `prod/app#password` | `prod__app__password` |
| `orders_db/api_key#value_1` | `orders_db__api_key__value_1` |

## 4. Names a writer MUST refuse

A writer's constructor (or factory) MUST refuse the whole list, writing and reading nothing, if
any secret name in it breaks a rule below. The rules MAY be checked in any order; only the
outcome is specified.

### 4.1 Rules that predate this spec

1. The name is null or empty, or the store name is empty (`#key`).
2. The name has `#` but an empty key (`db-login#`).
3. The store can't hold the store name (each store's own name rule).
4. The file name isn't one `FilePerSecretCache` reads: 1 to 255 characters of
   `[A-Za-z0-9-_.]`, neither starting nor ending with `.`, and not a Windows device name: `CON`,
   `PRN`, `AUX`, `NUL`, `COM0`-`COM9` or `LPT0`-`LPT9`, as the whole name or before its first `.`,
   ignoring ASCII case (`nul`, `com1.txt`). Windows refuses a trailing `.` and opens a device for
   those names, so a file named so would be unreadable there, or read from somewhere else.
5. Two names in the list have the same file name, compared **ignoring ASCII case**: `item` and
   `ITEM`, `a/b` and `a#b`, `a/b` and `A#B`.

### 4.2 Rules this spec adds (L7)

With `__` standing for a separator, these keep any other name from making the same file name:

| Rule | A name is refused if it | Examples refused |
|---|---|---|
| N1 | holds `__` anywhere | `a__b`, `a/b__c`, `a#b__c` |
| N2 | has `_` immediately before or after a `/` or `#`: holds `_/`, `/_`, `_#` or `#_` | `a_/b`, `a/_b`, `a_#b`, `a#_b` |
| N3 | has an empty part: the **store name** starts with `/`, ends with `/`, or holds `//` | `/a`, `a/`, `a//b`, `a/#b` |
| N4 | has `/` or `#` in its **key** (the text after the first `#`) | `a#b/c`, `a#b#c` |

N1 and N2 apply to the whole secret name, key included. N3 applies to the store name. N4 applies
only to a key written in the name, never to the default key.

With N1–N4, a run of one `_` in a file name is the name's own and a run of exactly two is a
separator, so a file name comes from one secret name, except that `/` and `#` both make `__`.
The one pair that still shares a file name is `a/b` (the secret at the path `a/b`) and `a#b`
(the key `b` of the secret `a`). Rule 5 refuses the pair within one list; §5 covers runs.

The default key MUST NOT be empty and MUST NOT hold `#` (unchanged).

### 4.3 Names that MUST stay accepted

A `_` that isn't beside a separator is the name's own and is accepted:

| Secret name | File name |
|---|---|
| `a_b` | `a_b` |
| `_a/b` | `_a__b` |
| `a/b_` | `a__b_` |
| `a_b/c_d#e_f` | `a_b__c_d__e_f` |
| `prod/app#password` | `prod__app__password` |

(Each still has to pass the store's own name rule, 4.1 rule 3.)

## 5. Writing into a folder: the replace guard

`WriteProtectedSecretFiles` takes an optional **replace-existing** flag. Name it in each language's
style (`replaceExisting`, `replace_existing`, an option field or a functional option). It
MUST default to true. Without the flag, a call does exactly what it did before.

- **True (default):** each file is replaced atomically, as before: written to a new hidden
  temporary file beside it, flushed, then renamed over the old one.
- **False:** the writer MUST write nothing if any of its file names is already in the folder,
  as a file, folder, link or anything else, compared **ignoring ASCII case**. It checks this after
  creating the folder and before writing any file, and fails with the language's I/O error, naming
  the files already there. Each file's final rename MUST also refuse to replace anything at its
  name, using the platform's no-replace rename, link-then-unlink, or create-exclusive, so a file
  that appears after the check is not replaced either. The temporary file is removed on failure.

`WriteJsonSecrets` (one file) and the stream writers are unchanged: they take no flag.

Documentation MUST say that the remote `tar` that unpacks the stream from
`WriteProtectedSecretFilesAsync` (or its equivalent) replaces files itself. For the same
protection, unpack into a folder just emptied, or use GNU tar's `--keep-old-files`.

The interface over all writers (`ISecretPipelineWriter` or its equivalent) MUST take the same flag
with the same default.

## 6. Template escapes (L8)

This applies to `ResolvingProtectedCacheCollection` (or its equivalent): a collection whose
**template sources** hold values that may contain `${name}` items, resolved on first lookup.

A value from a template source MUST be passed through the resolver if **either** of these is true:

- the template reader finds at least one item in it; or
- it holds the token's escape sequence followed by its start sequence (with the default token,
  `$${`).

Otherwise it is answered unchanged. So, with the default token, `$${name}` reads as the literal
text `${name}`, whether or not the value holds other items: `pa$${ss}word` reads as `pa${ss}word`.
Before this spec, a value whose only items were escaped was answered with `$$` still in it.

If the token has no escape sequence, the second condition never holds. A value from a source
added as plain (not a template source) MUST still be answered verbatim, escapes included.

## 7. Conformance tests

Each port MUST have tests showing:

1. Every name in the "Examples refused" column of §4.2 is refused, and the refusal names the
   secret.
2. Every name in §4.3 is accepted, with the file name shown. (A port's test store may need to
   allow `_`.)
3. `["a/b", "a#b"]` and `["item", "ITEM"]` are refused.
4. With replace-existing false:
   - a folder already holding one of the files (even in another case) gets nothing written, and
     the existing file is unchanged;
   - two writers, one for `a/b` and one for `a#b`, writing into one folder: the second is refused,
     and `a__b` still holds the first value;
   - an empty folder gets every file;
   - a file that appears between the check and the rename isn't replaced, and no temporary file
     is left behind.
5. With the default, writing twice into one folder replaces each file (the existing behavior).
6. In a resolving collection, with the default token:
   - a template-source value `pa$${ss}word`, holding no other item, reads as `pa${ss}word`;
   - a plain-source value `pa$${ss}word` reads as `pa$${ss}word`.

The tests for rules N1–N4 and the guard SHOULD fail when the change is removed.

## 8. Cross-port fixtures

`hkdfguard-interop-tests` uses secret names like `prod/db` and `#Password`, and file names like
`prod__app__Password`. None of them is refused by §4, and no file name changes, so its fixtures
stay valid. It MAY add the §4.2 and §4.3 tables as shared fixtures.
