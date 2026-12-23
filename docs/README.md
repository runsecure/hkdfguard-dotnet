# HkdfGuard documentation

Pick the page for what you're doing.

**New to HkdfGuard:** start with [Getting started](getting-started.md). It takes one Windows
machine from nothing to encrypting and decrypting with a TPM-protected key, then to a durable key
file.

**Running HkdfGuard in production** (installing, provisioning, creating key files): see the
[`hkdfguard` reference](reference/cli.md).

**Getting a pipeline's key to a host** (from any secret store, signed or in plaintext): see
[Deliver a DEK from a pipeline to a host](how-to/deliver-a-dek.md).

**Opening a certificate file whose key is password-protected:** see
[Protect a certificate's password](how-to/protect-a-certificate-password.md).

**Filling `${name}` items in a connection string or config file** from protected caches or remote
secret stores: see [Resolve configuration templates from protected caches](how-to/resolve-configuration-templates.md).

**What's in this release:** see the [release notes](release-notes.md) for 0.9.4's contents and
what a host needs.

**Calling Vault's API** from .NET (logging in, managing engines, policies, PKI): see
[Call Vault's API with the HashiCorp Vault client](how-to/use-hashicorp-vault-client.md).

## Map

| Kind | Page | Status |
|---|---|---|
| Tutorial | [Getting started](getting-started.md) | Draft |
| How-to | Provision a service on each platform | Planned |
| How-to | [Deliver a DEK from a pipeline to a host](how-to/deliver-a-dek.md) | Draft |
| How-to | [Protect a certificate's password](how-to/protect-a-certificate-password.md) | Draft |
| How-to | [Resolve configuration templates from protected caches](how-to/resolve-configuration-templates.md) | Draft |
| How-to | [Call Vault's API with the HashiCorp Vault client](how-to/use-hashicorp-vault-client.md) | Draft |
| How-to | Rotate keys | Planned (see the README's *Key rotation* section for now) |
| How-to | Use HkdfGuard with dependency injection and `IConfiguration` | Planned |
| How-to | Troubleshoot | Planned |
| Reference | [`hkdfguard`](reference/cli.md) | Draft (Windows complete; 0.9.4 commands from Linux; macOS pending) |
| Reference | Native status codes | Draft (in the [`hkdfguard` reference](reference/cli.md#status-codes); full list in `NativeStatus.cs`) |
| Reference | `HkdfGuardOptions` / configuration schema | Planned |
| Reference | API | Planned (generated from XML doc comments) |
| Explanation | Key hierarchy: KEK, wrapped DEK, native sessions, algorithms | Planned (see the README's *Key concepts*) |
| Explanation | Threat model and fail-closed behavior | Planned |
| Explanation | How the native library is verified before loading | Planned (see the README's *Getting started* section) |
| Release notes | [Release notes](release-notes.md): what 0.9.4 contains, and what a host needs | Draft |

## Conventions

- Every code sample in these pages compiles against the current source. When you change one,
  build it before committing.
- Facts about `hkdfguard` come from its own `--help` output and observed behavior.
  Anything not yet confirmed is marked **TODO (maintainer)**; search for that string before
  publishing.
- Security rules are stated as rules, at the step where they apply, in a block that starts with
  **Security:**.
