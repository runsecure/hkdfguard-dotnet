# HkdfGuard

HkdfGuard is a set of .NET libraries for protecting data-at-rest encryption keys and the secrets
an application holds in memory.

- **On a host, keys never enter your process.** A key encryption key (KEK) is held by a
  platform key store - TPM2 on Linux, Secure Enclave on macOS, the Platform Crypto Provider (TPM)
  on Windows - and each data encryption key (DEK) is wrapped under it in a key file. The native
  HkdfGuard library opens the key file, keeps the DEK in its own protected memory, and does every
  encrypt and decrypt there.
- **Data is encrypted with AES-256-GCM or ChaCha20-Poly1305** through a `KeyRing`, with
  versioned keys so rotation doesn't break data protected under older versions, and
  purpose-bound additional authenticated data.
- **Secrets stay encrypted in memory.** Protected caches over AWS Secrets Manager, Azure Key
  Vault, Google Cloud Secret Manager, HashiCorp Vault and local files hold ciphertext and decrypt
  a value only for the call that needs it.
- **Pipelines encrypt without a key store.** The pipeline writers pull secrets from those stores
  and encrypt them under a new DEK in memory, which is then delivered to the host, optionally in a
  signed envelope, and wrapped there.
- **A revoked key stops a running process.** The native library re-checks each key against its
  KEK on a schedule set by the machine's policy, and fails closed once the key store stops
  answering.

Requires .NET 10, and on a host the native HkdfGuard library 0.9.4 or later.

## Packages

Each package's own description says what it adds. Most applications start with:

| Package | Purpose |
|---|---|
| `HkdfGuard.DataEncryptionKey` | `KeyRing`, `KeyRingBuilder` and `IDataProtector`: the application-facing API. |
| `HkdfGuard.Native` | The keys a host uses: key files and native ephemeral keys, through the native library; and `NativeSecretSource`, for certificate passwords written by `hkdfguard protect`. |
| `HkdfGuard.CryptoProvider.Managed` | Managed encryption, with no native library: in-memory keys, and the pipeline's `PipelineDataProtector`. |
| `HkdfGuard.CryptoProvider.PipelineAgent` | For a pipeline on Linux: encryption under a key that never enters .NET, held by the native library's `hkdfguard-pipeline` tool. |
| `HkdfGuard.Cache.*` | Protected caches over each secret store and over local files. |
| `HkdfGuard.Pipeline.*` | Pipeline writers that pull secrets from each store and encrypt them for a host. |
| `HkdfGuard.EncryptedConfiguration` | An `IConfigurationRoot` wrapper that holds only ciphertext. |
| `HkdfGuard.DependencyInjection`, `HkdfGuard.Options` | Registering and configuring a `KeyRing`. |

`HkdfGuard.Native.Interop` loads the native HkdfGuard library for the current operating system,
after verifying it. That library is installed separately and is not in any of these packages.

## Documentation

The full documentation, including getting started, key rotation, delivering a DEK to a host and
the how-to guides, is in the repository: <https://github.com/runsecure/hkdfguard-dotnet>

## Signing

Every `HkdfGuard.*.dll` in these packages is Authenticode-signed and timestamped. The packages
themselves carry nuget.org's repository signature and no author signature. See
[Signing and releases](https://github.com/runsecure/hkdfguard-dotnet#signing-and-releases).

## License

[Mozilla Public License 2.0](https://github.com/runsecure/hkdfguard-dotnet/blob/main/LICENSE)
