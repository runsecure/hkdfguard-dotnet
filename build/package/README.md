# HkdfGuard

HkdfGuard is a set of .NET libraries for protecting data-at-rest encryption keys and the secrets
an application holds in memory.

- **The key encryption key never enters your process.** A data encryption key (DEK) is wrapped
  and unwrapped by a platform key store: TPM2 on Linux, Secure Enclave on macOS, the Platform
  Crypto Provider (TPM) on Windows, or AWS KMS, Azure Key Vault, Google Cloud KMS or HashiCorp
  Vault transit.
- **Data is encrypted with AES-256-GCM** through a `KeyRing`, with versioned keys so rotation
  doesn't break data protected under older versions, and purpose-bound additional authenticated
  data.
- **Secrets stay encrypted in memory.** Protected caches over AWS Secrets Manager, Azure Key
  Vault, Google Cloud Secret Manager, HashiCorp Vault and local files hold ciphertext and decrypt
  a value only for the call that needs it.
- **A revoked key stops a running process.** The DEK is re-revealed on a schedule, and by default
  encryption and decryption fail closed once the key store stops answering.

Requires .NET 10.

## Packages

Each package's own description says what it adds. Most applications start with:

| Package | Purpose |
|---|---|
| `HkdfGuard.DataEncryptionKey` | `KeyRing`, `KeyRingBuilder` and `IDataProtector`: the application-facing API. |
| `HkdfGuard.CryptoProvider.AesGcm256` | The AES-256-GCM crypto provider a `KeyRing` uses. |
| `HkdfGuard.KeyWrapping.*` | One key wrapper per key store: `V1` (the native platform library), `AwsKms`, `AzureKeyVault`, `GoogleKms`, `HashiCorpVault`. |
| `HkdfGuard.Cache.*` | Protected caches over each secret store and over local files. |
| `HkdfGuard.EncryptedConfiguration` | An `IConfigurationRoot` wrapper that holds only ciphertext. |
| `HkdfGuard.DependencyInjection`, `HkdfGuard.Options` | Registering and configuring a `KeyRing`. |

`HkdfGuard.KeyWrapping.V1` loads the native HkdfGuard library for the current operating system.
That library is installed separately and is not in any of these packages.

## Documentation

The full documentation, including getting started, key rotation and the how-to guides for each
key store, is in the repository: <https://github.com/runsecure/hkdfguard-dotnet>

## Signing

Every `HkdfGuard.*.dll` in these packages is Authenticode-signed and timestamped. The packages
themselves carry nuget.org's repository signature and no author signature. See
[Signing and releases](https://github.com/runsecure/hkdfguard-dotnet#signing-and-releases).

## License

[Mozilla Public License 2.0](https://github.com/runsecure/hkdfguard-dotnet/blob/main/LICENSE)
