# Release notes

## Unreleased: native-only keys

> **TODO (maintainer):** set the version number (and `Version` in `Directory.Build.props`) before
> tagging.

The native HkdfGuard libraries now encrypt and decrypt themselves. On a host, every data
encryption key (DEK) stays inside the native library, in protected memory, and .NET never sees it
or reads a key file. Key wrapping in .NET is gone: every DEK, from any pipeline, reaches the host
through the `hkdfguard` tool, and certificate passwords come from `hkdfguard protect`. Keys can
now use ChaCha20-Poly1305 as well as AES-256-GCM.

This release breaks the API in many places, listed below. **Values are not affected:** the
`enc::v<n>::<base64>` format is unchanged, and every value written by 0.9.2 through
`IDataProtector`, the caches, `ProtectedConfigurationRoot` or the pipeline decrypts unchanged.

### Before you upgrade

1. **Install the native library 0.9.4 or later** on every host, Linux, macOS and Windows alike.
   The loaders refuse anything older on Windows and macOS; on Linux an older library lacks the
   functions this release calls, and fails with `PlatformNotSupportedException`.
2. **Wrap every key file again.** 0.9.4's wrapped payload records when its DEK was created, so key
   files and protected-secret files written by earlier builds are 8 bytes short and fail with
   `InvalidDataException` (status -35, "must be wrapped again"). Deliver each DEK to `hkdfguard
   wrap` again, or redeploy, which makes new ones anyway.
3. **On Linux, move key files beneath a key file root.** The 0.9.4 library opens a key file or
   protected-secret file only beneath a folder its policy's `[key_files] roots` allows - by default
   `/etc/hkdfguard/keys` and `/var/lib/hkdfguard/keys` - and refuses any other with
   `UnauthorizedAccessException` (status -40, `FileOutsideRoots`). Give each service a folder of
   its own there, such as `/etc/hkdfguard/keys/com.company.orders/`, or list its folder in the
   policy. Listing roots replaces the defaults.
4. **Move refresh and age settings into the native policy** (below).

### Removed packages

| Package | Instead |
|---|---|
| `HkdfGuard.KeyWrapping.V1` | `HkdfGuard.Native` (keys) over `HkdfGuard.Native.Interop` (loading the library, with every load protection kept) |
| `HkdfGuard.KeyWrapping.AwsKms`, `.AzureKeyVault`, `.GoogleKms`, `.HashiCorpVault` | None in .NET. A DEK from any store's pipeline is delivered to the host and wrapped there: see [Deliver a DEK from a pipeline to a host](how-to/deliver-a-dek.md) |
| `HkdfGuard.SystemdCredentials` | `NativeSecretSource` in `HkdfGuard.Native`, over files written by `hkdfguard protect`: see [Protect a certificate's password](how-to/protect-a-certificate-password.md) |
| `HkdfGuard.CryptoProvider.AesGcm256` | Renamed `HkdfGuard.CryptoProvider.Managed` |

The how-tos for the KMS wrappers and their integration tests are removed with them.

### Building a ring

Before:

```csharp
var ring = await new KeyRingBuilder()
    .WithServiceName("com.company.orders")
    .WithKeyRefreshInterval(60)
    .WithKeyWrapper(new NativeHkdfKeyWrapperV1("com.company.orders"))
    .WithCryptoProviderFactory(new AesGcmCryptoProviderFactory())
    .WithKeyFile(1, "/srv/orders/v1.key")
    .WithEphemeralKey(2)
    .BuildAsync();
```

After:

```csharp
var ring = await new KeyRingBuilder()
    .WithServiceName("com.company.orders")
    .WithCryptoProviderFactory(new NativeCryptoProviderFactory())
    .WithKeyFile(1, "/etc/hkdfguard/keys/com.company.orders/v1.key")   // AES-256-GCM, as 0.9.2 used
    .WithEphemeralKey(2)
    .BuildAsync();
```

- **Removed from `KeyRingBuilder`:** `WithKeyWrapper`, `WithKeyRefreshInterval`,
  `WithMaxRefreshFailures`, `WithFailOpenOnRefreshFailure`, `WithKeyFileMaxAgeDays`, and the
  properties and constants behind them (`KeyRefreshInterval`, `MaxRefreshFailures`,
  `DefaultMaxRefreshFailures`, `KeyFileMaxAgeDays`, `DefaultKeyFileMaxAgeDays`,
  `MinKeyFileMaxAgeDays`, `MaxKeyFileMaxAgeDays`, `KeyFileAgeWarningFraction`,
  `KeyFileFutureTolerance`).
- **Removed from `HkdfGuardOptions`:** `KeyRefreshInterval`, `MaxRefreshFailures`,
  `FailOpenOnRefreshFailure` and `KeyFileMaxAgeDays`. Configuration that still sets them is
  ignored by the binder; remove it.
- **Added:** `WithAlgorithm(AeadAlgorithm)`, the ring's default (`Aes256Gcm` unless set); an
  optional algorithm on `WithKeyFile` and `WithEphemeralKey`; and
  `WithEphemeralKeyStorage(EphemeralKeyStorage)`. `HkdfGuardOptions` gains `Algorithm` and
  `EphemeralKeyStorage`, and `KeyFileOptions` an optional `Algorithm`.
- `WithServiceName` is required whenever the ring has a key file or a native ephemeral key.
- `BuildAsync` refuses the same key file (by full path) at two versions.
- `BuildAsync` opens each key file in the native library at once, so a missing, untrusted or
  unusable key file fails the build rather than the first `Encrypt`.

Every key file built by 0.9.2 is AES-256-GCM, the default, so existing rings need no algorithm.

### Refresh and fail-open are the native policy's

The native library refreshes each key's session itself, under the machine policy's `[session]`
table: `refresh_seconds` (60 by default), `max_refresh_failures` (3), `allow_fail_open`, and
`idle_seconds` (900). Code can no longer set or weaken them; set them in the policy instead. A
suspended key still makes every `Encrypt` and `Decrypt` throw `CryptographicException`, now saying
to see the native audit log.

### Key age is the native policy's

.NET no longer limits a key file's age by its write time. Set the native policy's `[payloads]`
limits instead, which measure the DEK's own, authenticated creation time:

```toml
[payloads]
encrypt_max_age_seconds = 31536000   # what KeyFileMaxAgeDays = 365 did: stop encrypting after a year
```

Past it, `Encrypt` throws `EncryptionLimitReachedException` as before, and values still decrypt.
`max_age_seconds` also stops decryption. Neither is set by default. The library writes audit event
2014 when a limit is reached; .NET has no early warning, since it can't read the DEK's age.

`EncryptionDeadline`, and `DataEncryptionKey`'s deadline constructor parameter and `Deadline`, are
removed. `DataEncryptionKey`'s only constructor takes the provider.

### The key and provider interfaces speak the value form

Inside .NET a ciphertext is now always its value: the base64 of `nonce ‖ ciphertext ‖ tag`, as
ASCII bytes, exactly the text after `enc::v<n>::`. This removes all base64 work from a host's
encrypt and decrypt.

- **`ICryptoProvider`** gains `Algorithm`. `Encrypt(plaintext, aad, value)` and
  `Decrypt(value, aad, result)` take and give values; the no-AAD overloads are removed (pass an
  empty `aad`). `GetEncryptedAllocationLength` and `GetDecryptedAllocationLength` become
  `GetValueBufferLength` and `GetMaxPlaintextLength`.
- **`ICryptoProviderFactory`** is now `OpenKeyFileAsync(serviceName, keyFilePath, algorithm)`,
  `CreateNativeEphemeralAsync(serviceName, algorithm)` and `CreateEphemeral(algorithm)`, in place
  of `CreateAsync` and `CreateEphemeralAsync`, which took a key wrapper.
- **`IDataEncryptionKey`** gains `Algorithm`, `GetValueBufferLength` and a span overload of
  `Encrypt`. **`Encrypt` now returns the value, and `Decrypt` takes one.** If you called a key
  directly and stored the raw bytes 0.9.2's `Encrypt` returned, convert them before decrypting:
  `Encoding.ASCII.GetBytes(Convert.ToBase64String(raw))`. Values written through `IDataProtector`,
  the caches and the pipeline are unaffected.
- **`IEncryptedFormatProvider.Format(int keyVersion, ReadOnlySpan<byte> value)`** replaces
  `Format(KeyTrackingValue)`, and `Parse` returns a `KeyTrackingValue` whose `Value` is the value.
  To port a custom format provider: it now receives and returns the base64 text, as ASCII bytes,
  where it handled raw ciphertext; it no longer encodes or decodes base64.
- **`DefaultFormatProvider.Parse`** now also refuses base64 that isn't canonical (missing padding,
  or non-zero unused bits), with `FormatException`, as the native library does. Values the library
  wrote are always canonical; only a hand-edited one can fail.
- Cache entries hold values, so they take about a third more memory than in 0.9.2.

### Other removed API

- `IKeyWrapper`, `WrappedKeyLimits` and `RefreshFailurePolicy` (`HkdfGuard.Abstractions`).
- `NativeHkdfKeyWrapperV1` and `NativeHost`. `NativeProcessHardening` and `ProcessHardeningOptions`
  move to the `HkdfGuard.Native.Interop` namespace, unchanged.
- `AesGcmCryptoProvider` and `AesGcmCryptoProviderFactory`, with their refresh loop. A managed
  ephemeral key is `InMemoryCryptoProvider`; `ManagedCryptoProviderFactory` mints them where there
  is no native library.
- `AesGcmPipelineDataProtector` is `PipelineDataProtector`, with an optional algorithm. It still
  generates its DEK and never takes one.
- `TrustedKeyFile` (`HkdfGuard.SecureFile`). `TrustedFile` and `KeyFileTrust` stay, for secrets
  files and certificates; key files are read by the native library alone.
- `SystemdCredentialSource` and the rest of `HkdfGuard.SystemdCredentials`. `NativeSecretSource`
  takes the service and a map from each secret's name to its file; secret names are 1-64 lowercase
  `[a-z0-9._-]`, so a `PasswordSecretName` with uppercase letters must be renamed and the password
  protected again under the new name.

### Telemetry and logging

- **Renamed, with no alias:** the activity source `HkdfGuard.CryptoProvider.AesGcm256` is
  `HkdfGuard.CryptoProvider.Managed` (`HkdfGuardTelemetry.CryptoProviderManaged`), and its
  activities `hkdfguard.crypto_provider_aes_gcm256.encrypt` and `.decrypt` are
  `hkdfguard.crypto_provider_managed.encrypt` and `.decrypt`. Update listeners that subscribe by
  name.
- **Removed:** the `HkdfGuardTelemetry.KeyWrapping` component (`HkdfGuard.KeyWrapping.V1`), the
  `hkdfguard.crypto_provider_aes_gcm256.background_refresh` activity, and log events 3
  (`KeyRefreshFailed`), 4 (`KeyAccessSuspended`), 5 (`KeyAccessResumed`), 11
  (`KeyFileAgeWarning`), 12 (`KeyFileExpired`) and 13 (`KeyFileDatedInTheFuture`). Their numbers
  are not reused.
- **Added:** an `hkdfguard.algorithm` attribute on each key's encrypt and decrypt, an
  `hkdfguard.trigger` attribute (`schedule` or `limit`) on ephemeral rotation, and log events 14
  (`EphemeralKeyRotationStarted`) and 15-19 from `NativeCryptoProvider`: key access suspended
  and resumed, encryption limit reached, DEK past `encrypt_max_age_seconds`, DEK past
  `max_age_seconds`. Give `NativeCryptoProviderFactory` a logger to receive them.
- Session refreshes, suspensions and budget warnings are written by the native library to its own
  audit log.

### New

- **ChaCha20-Poly1305**, per key, beside AES-256-GCM, everywhere: native keys, managed keys and
  the pipeline. A ChaCha20-Poly1305 value from the pipeline decrypts on the host.
- **Native ephemeral keys** (`EphemeralKeyStorage.Native`): the library generates and wraps the
  DEK, and the ring holds only the wrapped payload. They count against the policy's
  `max_wrapped_sessions` (16 by default).
- **Early rotation.** When the current ephemeral key can no longer encrypt, the ring rotates at
  once instead of waiting for its schedule.
- **Signed DEK delivery.** `PipelineDataProtector.WriteDekAsync` feeds `hkdfguard seal-dek`, and the
  host's `hkdfguard wrap --dek-envelope-file` accepts the envelope only from a signer its policy
  pins.
- **`NativeSecretSource`** for certificate passwords, on Linux, macOS and Windows.
- **`HkdfGuardNative.Capabilities`**, which says what the installed library supports.
