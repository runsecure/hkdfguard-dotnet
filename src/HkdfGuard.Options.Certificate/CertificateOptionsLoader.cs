using System.Diagnostics.CodeAnalysis;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using HkdfGuard.Abstractions;
using HkdfGuard.Internal;
using HkdfGuard.SecureFile;
using Microsoft.Extensions.Options;

namespace HkdfGuard.Options.Certificate;

/// <summary>
/// Opens the X509Certificate2 a validated <see cref="CertificateOptions"/> describes. The caller owns
/// what it returns, and disposes it.
/// <list type="bullet">
/// <item>A store (<see cref="CertificateOptions.Windows"/>, <see cref="CertificateOptions.MacOS"/>)
/// is opened read-only, and of the certificates whose subject is the one named, the one valid now -
/// with its private key, when one is required - that expires last is returned; every other is
/// disposed. The key stays where the store keeps it.</item>
/// <item>A Linux OpenSSL provider key (<see cref="CertificateOptions.Linux"/>) is opened by its URI
/// and attached to the PEM certificate, so every use of the key goes through the provider - the TPM,
/// say - and the key itself is never in the process.</item>
/// <item>A file (<see cref="CertificateOptions.File"/>) is read with its password, which is
/// decrypted from the password source into pinned memory only while the key is read, and zeroed at
/// once; it is never a string. A PKCS#12 key is imported non-exportable, and not into the user's
/// own key store. On Windows a PEM key, which .NET imports as an ephemeral key that SChannel can't
/// use as a TLS server's, is moved into the same kind of key by an export, zeroed at once, and an
/// import.</item>
/// </list>
/// Every file - a PKCS#12 file, a PEM certificate or key, a Linux certificate file - is read through
/// TrustedFile with the loader's <see cref="KeyFileTrust"/>: refused unless only administrators and
/// the principals it trusts could have written or replaced it, as every other secret file is, and
/// read into pinned memory zeroed once parsed. Whatever the source, a certificate that isn't valid
/// now, that has no private key when one is required, or that doesn't have
/// <see cref="CertificateOptions.Thumbprint"/>'s thumbprint when one is set, is refused.
/// <para>
/// <b>Dispose the certificate once it is no longer used.</b> On Windows, a file's private key is
/// held in a temporary key container of the user's, and on macOS any private key is held in a
/// temporary keychain file; each is deleted only when the certificate is disposed. .NET runs no
/// finalizers at exit, so a certificate that isn't disposed leaves it on disk - as does a process
/// that crashes. (On Linux the key is only in memory.)
/// </para>
/// </summary>
public sealed class CertificateOptionsLoader
{
    // Not Exportable, so the key can't be exported again; not PersistKeySet, so on Windows the key
    // the import writes is deleted when the certificate is disposed (and only then). Not
    // EphemeralKeySet: SChannel can't present an ephemeral key as a TLS server's, and macOS doesn't
    // support it.
    private const X509KeyStorageFlags KeyStorage = X509KeyStorageFlags.DefaultKeySet;

    // Far more than any certificate chain or key file holds; a wrong path can't make a read run on.
    private const int MaxFileBytes = 1024 * 1024;

    private const string RsaAlgorithm = "1.2.840.113549.1.1.1";
    private const string EcAlgorithm = "1.2.840.10045.2.1";

    private readonly IProtectedReadOnlyCache? _passwords;
    private readonly KeyFileTrust _fileTrust;
    private readonly TimeProvider _time;
    private readonly IValidateOptions<CertificateOptions> _validator;
    private readonly Func<StoreName, StoreLocation, X509Certificate2Collection> _openStore;

    // Whether a PEM key is moved out of the ephemeral key .NET imports it as: on Windows only.
    private readonly bool _reimportPemKeys;

    /// <param name="passwords">Where a file's password is read from, by
    /// <see cref="CertificateFileOptions.PasswordSecretName"/> - a FilePerSecretCache, a remote secret
    /// cache, protected configuration. Needed only for a file with a password.</param>
    /// <param name="timeProvider">The clock a certificate's validity is judged by; null for the system's.</param>
    /// <param name="fileTrust">Who besides the operating system's administrators may have written a
    /// certificate or key file and the folders above it; null trusts administrators only.</param>
    public CertificateOptionsLoader(IProtectedReadOnlyCache? passwords = null, TimeProvider? timeProvider = null, KeyFileTrust? fileTrust = null)
        : this(passwords, timeProvider, new CertificateOptionsValidator(), ReadStore, OperatingSystem.IsWindows(), fileTrust)
    {
    }

    /// <summary>A loader with its validator, store reader and platform behavior given, for tests.</summary>
    internal CertificateOptionsLoader(IProtectedReadOnlyCache? passwords, TimeProvider? timeProvider,
        IValidateOptions<CertificateOptions> validator, Func<StoreName, StoreLocation, X509Certificate2Collection> openStore,
        bool reimportPemKeys, KeyFileTrust? fileTrust = null)
    {
        _passwords = passwords;
        _fileTrust = fileTrust ?? KeyFileTrust.AdministratorsOnly;
        _time = timeProvider ?? TimeProvider.System;
        _validator = validator;
        _openStore = openStore;
        _reimportPemKeys = reimportPemKeys;
    }

    /// <summary>
    /// Opens the certificate options describes, reading a file's password synchronously - blocking,
    /// for a remote password source, until it answers. The certificate is the caller's: dispose it
    /// once no longer used, which deletes its key's temporary key container (Windows) or keychain
    /// file (macOS).
    /// </summary>
    /// <param name="options">What to open</param>
    /// <param name="name">The options' name, for named options; it is only reported in a validation failure.</param>
    /// <exception cref="ArgumentNullException">options is null</exception>
    /// <exception cref="OptionsValidationException">The options aren't valid on this operating system</exception>
    /// <exception cref="InvalidOperationException">No certificate valid now (with its private key, when
    /// required) was found, or a password is needed and the loader has no password source</exception>
    /// <exception cref="KeyNotFoundException">The password source holds no secret by the name given</exception>
    /// <exception cref="CryptographicException">A file isn't a certificate or key, the password is
    /// wrong, or the certificate doesn't have the thumbprint pinned</exception>
    /// <exception cref="UnauthorizedAccessException">A file, or a folder above it, could have been
    /// written by someone other than administrators and the principals trusted</exception>
    /// <exception cref="InvalidDataException">A file is over 1 MiB</exception>
    public X509Certificate2 Load(CertificateOptions options, string? name = null)
    {
        Validate(options, name);
        if (options.File is not { } file || PasswordName(file, options) is not { } passwordName)
            return Block(OpenAsync(options, null, 0, CancellationToken.None));

        var passwords = PasswordSource();
        if (!passwords.TryGetMaxDecryptedLength(passwordName, out var maxLength))
            throw MissingPassword(passwordName);

        var password = ArrayUtility.AllocatePinned<char>(maxLength);
        try
        {
            var length = passwords.Decrypt(passwordName, password.AsSpan());
            // An empty secret is a missing password, never the empty one: a key under that is unprotected.
            if (length == 0)
                throw MissingPassword(passwordName);
            return Block(OpenAsync(options, password, length, CancellationToken.None));
        }
        finally
        {
            ArrayUtility.ZeroMemory(password.AsSpan());
        }
    }

    /// <summary>As <see cref="Load"/>, reading a file's password without blocking a thread.</summary>
    /// <param name="options">What to open</param>
    /// <param name="name">The options' name, for named options; it is only reported in a validation failure.</param>
    /// <param name="cancellationToken">Cancels reading the password</param>
    /// <exception cref="ArgumentNullException">options is null</exception>
    /// <exception cref="OptionsValidationException">The options aren't valid on this operating system</exception>
    /// <exception cref="InvalidOperationException">As for <see cref="Load"/></exception>
    /// <exception cref="KeyNotFoundException">The password source holds no secret by the name given</exception>
    /// <exception cref="CryptographicException">As for <see cref="Load"/></exception>
    /// <exception cref="UnauthorizedAccessException">As for <see cref="Load"/></exception>
    /// <exception cref="InvalidDataException">As for <see cref="Load"/></exception>
    public async Task<X509Certificate2> LoadAsync(CertificateOptions options, string? name = null, CancellationToken cancellationToken = default)
    {
        Validate(options, name);
        if (options.File is not { } file || PasswordName(file, options) is not { } passwordName)
            return await OpenAsync(options, null, 0, cancellationToken).ConfigureAwait(false);

        var passwords = PasswordSource();
        var maxLength = await passwords.GetMaxDecryptedLengthAsync(passwordName, cancellationToken).ConfigureAwait(false);
        if (maxLength == 0)
            throw MissingPassword(passwordName);

        // Pinned, so the awaits don't leave a copy anywhere the GC moved it from.
        var password = ArrayUtility.AllocatePinned<char>(maxLength);
        try
        {
            var length = await passwords.DecryptAsync(passwordName, password.AsMemory(), cancellationToken).ConfigureAwait(false);
            if (length == 0)
                throw MissingPassword(passwordName);
            return await OpenAsync(options, password, length, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            ArrayUtility.ZeroMemory(password.AsSpan());
        }
    }

    private void Validate(CertificateOptions options, string? name)
    {
        ArgumentNullException.ThrowIfNull(options);
        var result = _validator.Validate(name, options);
        if (result.Failed)
            throw new OptionsValidationException(name ?? Microsoft.Extensions.Options.Options.DefaultName, typeof(CertificateOptions), result.Failures);
    }

    // The secret a file's password is in; null when it has none to read. A PKCS#12 file needs its
    // password even for the certificate alone; a PEM certificate without its key needs none.
    private static string? PasswordName(CertificateFileOptions file, CertificateOptions options)
        => file.Format == CertificateFileFormat.Pkcs12 || options.RequirePrivateKey ? file.PasswordSecretName : null;

    private IProtectedReadOnlyCache PasswordSource()
        => _passwords ?? throw new InvalidOperationException(
            "The certificate's key file has a password, but the loader was given no password source to read it from.");

    private static KeyNotFoundException MissingPassword(string passwordName)
        => new($"The password source holds no secret named '{passwordName}', or it is empty.");

    // Load is synchronous by contract: the files it reads are local, and it blocks on them.
    private static X509Certificate2 Block(ValueTask<X509Certificate2> opening) => opening.AsTask().GetAwaiter().GetResult();

    // Opens the one source options sets, which validation has made sure of, and checks the result.
    // password is pinned and the caller's to zero; its first passwordLength chars are the password.
    private async ValueTask<X509Certificate2> OpenAsync(CertificateOptions options, char[]? password, int passwordLength,
        CancellationToken cancellationToken)
    {
        var thumbprint = Thumbprints.Normalize(options.Thumbprint);
        var certificate = options.Windows is { } windows ? FromStore(windows, options.RequirePrivateKey, thumbprint)
            : options.MacOS is { } macOS ? FromStore(macOS, options.RequirePrivateKey, thumbprint)
            : options.Linux is { } linux ? await FromProviderAsync(linux, options.RequirePrivateKey, cancellationToken).ConfigureAwait(false)
            : await FromFileAsync(options.File!, options.RequirePrivateKey, password, passwordLength, cancellationToken).ConfigureAwait(false);

        try
        {
            if (thumbprint is not null && !Thumbprints.Matches(certificate, thumbprint))
                throw new CryptographicException(
                    $"The certificate '{certificate.Subject}' (thumbprint {certificate.Thumbprint}) isn't the one Thumbprint pins ({options.Thumbprint}).");
            if (options.RequirePrivateKey && !certificate.HasPrivateKey)
                throw new InvalidOperationException($"The certificate '{certificate.Subject}' has no private key.");
            if (!IsValidNow(certificate))
                throw new InvalidOperationException(
                    $"The certificate '{certificate.Subject}' is valid from {certificate.NotBefore:u} to {certificate.NotAfter:u}, not now.");
            return certificate;
        }
        catch
        {
            certificate.Dispose();
            throw;
        }
    }

    private X509Certificate2 FromStore(CertificateStoreOptions store, bool requirePrivateKey, string? thumbprint)
    {
        var subject = store.Subject is null ? null : new X500DistinguishedName(store.Subject).Name;
        using var found = new Disposing(_openStore(store.StoreName, store.StoreLocation));

        // Compared decoded, as each certificate states its subject, so how either side spells its
        // string types doesn't matter; ignoring case, as distinguished names compare. A thumbprint,
        // when pinned, narrows that to the one certificate no other can stand in for.
        var named = found.Certificates
            .Where(c => subject is null || string.Equals(c.SubjectName.Name, subject, StringComparison.OrdinalIgnoreCase))
            .Where(c => thumbprint is null || Thumbprints.Matches(c, thumbprint))
            .ToList();
        var chosen = named.Where(c => IsValidNow(c) && (!requirePrivateKey || c.HasPrivateKey)).MaxBy(c => c.NotAfter);
        if (chosen is null)
        {
            var wanted = (subject, thumbprint) switch
            {
                (null, _) => $"whose thumbprint is {thumbprint}",
                (_, null) => $"whose subject is '{store.Subject}'",
                _ => $"whose subject is '{store.Subject}' and thumbprint {thumbprint}",
            };
            throw new InvalidOperationException(named.Count == 0
                ? $"The {store.StoreLocation} {store.StoreName} store holds no certificate {wanted}."
                : $"The {store.StoreLocation} {store.StoreName} store's {named.Count} certificate(s) {wanted} are all "
                  + (requirePrivateKey ? "expired, not yet valid, or without a private key." : "expired or not yet valid."));
        }

        found.Keep(chosen);
        return chosen;
    }

    // Every file through TrustedFile: refused unless only administrators and _fileTrust could have
    // written or replaced it; anything secret read into pinned memory, zeroed once parsed.
    private async ValueTask<X509Certificate2> FromFileAsync(CertificateFileOptions file, bool requirePrivateKey,
        char[]? password, int passwordLength, CancellationToken cancellationToken)
    {
        if (file.Format == CertificateFileFormat.Pkcs12)
        {
            return await TrustedFile.ReadAsync(file.Path!, _fileTrust, MaxFileBytes,
                data =>
                {
                    // Without a MAC, or with a key in a plain keyBag, the password protects nothing: never
                    // accepted where one is named, as naming it says the file is protected by it.
                    if ((file.PasswordSecretName is not null || !file.AllowUnprotectedPrivateKey) && Pkcs12Protection.Unprotected(data) is { } reason)
                        throw new CryptographicException(
                            $"File.Path isn't protected by its password: {reason}. Export it again with a password, or leave File.PasswordSecretName unset and set File.AllowUnprotectedPrivateKey to accept it, for development only.");
                    var loaded = X509CertificateLoader.LoadPkcs12(data, Password(password, passwordLength), KeyStorage);
                    if (file.PasswordSecretName is not null || file.AllowUnprotectedPrivateKey || !loaded.HasPrivateKey)
                        return loaded;

                    // Read for its certificate alone (validation requires one or the other when the key is
                    // needed), a file that opens with no password protects its key with nothing: left behind.
                    using (loaded)
                        return X509CertificateLoader.LoadCertificate(loaded.RawData);
                },
                cancellationToken).ConfigureAwait(false);
        }

        if (!requirePrivateKey)
            return await ReadCertificateFileAsync(file.Path!, "File.Path", X509CertificateLoader.LoadCertificate, cancellationToken).ConfigureAwait(false);

        var certificatePem = await ReadCertificateFileAsync(file.Path!, "File.Path", data => Encoding.UTF8.GetString(data), cancellationToken).ConfigureAwait(false);
        var certificate = await TrustedFile.ReadAsync(file.KeyPath!, _fileTrust, MaxFileBytes,
            key => FromPem(certificatePem, key, file.PasswordSecretName is null ? null : password, passwordLength),
            cancellationToken).ConfigureAwait(false);
        if (!_reimportPemKeys)
            return certificate;

        using (certificate)
            return Reimported(certificate);
    }

    // The certificate with the PEM key keyUtf8 holds, decrypted with password when there is one. The
    // key is decoded into a pinned array, zeroed once the key is imported: it never becomes a string.
    private static X509Certificate2 FromPem(string certificatePem, ReadOnlySpan<byte> keyUtf8, char[]? password, int passwordLength)
    {
        var key = ArrayUtility.AllocatePinned<char>(Encoding.UTF8.GetMaxCharCount(keyUtf8.Length));
        try
        {
            var keyLength = Encoding.UTF8.GetChars(keyUtf8, key);
            return password is null
                ? X509Certificate2.CreateFromPem(certificatePem, key.AsSpan(0, keyLength))
                : X509Certificate2.CreateFromEncryptedPem(certificatePem, key.AsSpan(0, keyLength), password.AsSpan(0, passwordLength));
        }
        finally
        {
            ArrayUtility.ZeroMemory(key.AsSpan());
        }
    }

    private static ReadOnlySpan<char> Password(char[]? password, int length)
        => password is null ? ReadOnlySpan<char>.Empty : password.AsSpan(0, length);

    // A PEM key is imported ephemeral, which SChannel can't present as a TLS server's key: moved into
    // a key like a PKCS#12 one's through an export, pinned and zeroed at once, and an import.
    private static X509Certificate2 Reimported(X509Certificate2 certificate)
    {
        // The export is the private key, unencrypted, in an array the runtime allocated: zeroed on
        // every path out, the one where the pinned copy can't be allocated included.
        var exported = certificate.Export(X509ContentType.Pkcs12);
        try
        {
            var pinned = ArrayUtility.AllocatePinned<byte>(exported.Length);
            try
            {
                exported.CopyTo(pinned, 0);
                ArrayUtility.ZeroMemory(exported);
                return X509CertificateLoader.LoadPkcs12(pinned, password: null, KeyStorage);
            }
            finally
            {
                ArrayUtility.ZeroMemory(pinned);
            }
        }
        finally
        {
            ArrayUtility.ZeroMemory(exported);
        }
    }

    private async ValueTask<X509Certificate2> FromProviderAsync(LinuxOpenSslProviderOptions linux, bool requirePrivateKey,
        CancellationToken cancellationToken)
    {
        var certificate = await ReadCertificateFileAsync(linux.CertificateFile!, "Linux.CertificateFile",
            X509CertificateLoader.LoadCertificate, cancellationToken).ConfigureAwait(false);
        if (!requirePrivateKey)
            return certificate;

        using (certificate)
        {
            // A path (validation allows one for tpm2 only) is read by the provider itself, so it is
            // checked here first as every other file is: trusted, and a TPM key blob - which only the
            // TPM can use - rather than a key in the clear.
            if (linux.KeyUri!.StartsWith('/'))
            {
                // In pinned memory, zeroed once checked: it may be a key in the clear.
                if (!await TrustedFile.ReadAsync(linux.KeyUri, _fileTrust, MaxFileBytes, IsTpmKeyBlob, cancellationToken).ConfigureAwait(false))
                    throw new CryptographicException(
                        "Linux.KeyUri names a file that isn't a TPM key blob (TSS2 PRIVATE KEY); a key in the clear belongs in File, with a password.");
            }

            return WithProviderKey(certificate, linux.Provider, linux.KeyUri);
        }
    }

    // The TCG's TPM 2.0 key file: PEM "TSS2 PRIVATE KEY", or the DER sequence it encodes, which starts
    // with the key's type - loadable (2.23.133.10.1.3), importable (.4) or sealed (.5). Read where it
    // lies, never as a string or an unzeroed copy: a misconfigured KeyUri may name a key in the clear.
    internal static bool IsTpmKeyBlob(ReadOnlySpan<byte> blob)
    {
        if (blob.Length > 0 && blob[0] != 0x30)
        {
            if (!PemEncoding.TryFindUtf8(blob, out var fields) || !blob[fields.Label].SequenceEqual("TSS2 PRIVATE KEY"u8))
                return false;

            // Base64 is ASCII, so each byte is one char; pinned and zeroed, as is what it decodes to.
            var base64 = blob[fields.Base64Data];
            var chars = ArrayUtility.AllocatePinned<char>(base64.Length);
            var decoded = ArrayUtility.AllocatePinned<byte>(fields.DecodedDataLength);
            try
            {
                for (var i = 0; i < base64.Length; i++)
                    chars[i] = (char)base64[i];
                return Convert.TryFromBase64Chars(chars, decoded, out var written) && IsTpmKeyDer(decoded.AsSpan(0, written));
            }
            finally
            {
                ArrayUtility.ZeroMemory(chars.AsSpan());
                ArrayUtility.ZeroMemory(decoded);
            }
        }

        return IsTpmKeyDer(blob);
    }

    private static bool IsTpmKeyDer(ReadOnlySpan<byte> der)
    {
        try
        {
            System.Formats.Asn1.AsnDecoder.ReadSequence(der, System.Formats.Asn1.AsnEncodingRules.DER, out var offset, out var length, out _);
            var type = System.Formats.Asn1.AsnDecoder.ReadObjectIdentifier(der.Slice(offset, length), System.Formats.Asn1.AsnEncodingRules.DER, out _);
            return type is "2.23.133.10.1.3" or "2.23.133.10.1.4" or "2.23.133.10.1.5";
        }
        catch (System.Formats.Asn1.AsnContentException)
        {
            return false;
        }
    }

    // A certificate file - which holds nothing secret - read in pinned memory, zeroed once parse
    // returns, and refused if it holds a private key: a combined certificate-and-key PEM given as the
    // certificate would otherwise put the key in a string or an unzeroed array. The key belongs in
    // its own file (File.KeyPath), or in the provider.
    private ValueTask<T> ReadCertificateFileAsync<T>(string path, string setting, Func<ReadOnlySpan<byte>, T> parse, CancellationToken cancellationToken)
        => TrustedFile.ReadAsync(path, _fileTrust, MaxFileBytes, data =>
        {
            if (HoldsPrivateKey(data))
                throw new CryptographicException(
                    $"{setting} holds a private key. Give the certificate alone there, and the key in its own file or provider.");
            return parse(data);
        }, cancellationToken);

    // Whether any PEM block in data is a private key ("PRIVATE KEY", "ENCRYPTED PRIVATE KEY",
    // "RSA PRIVATE KEY", "EC PRIVATE KEY", ...).
    internal static bool HoldsPrivateKey(ReadOnlySpan<byte> data)
    {
        while (PemEncoding.TryFindUtf8(data, out var fields))
        {
            if (data[fields.Label].EndsWith("PRIVATE KEY"u8))
                return true;
            data = data[fields.Location.End..];
        }

        return false;
    }

    // Linux only, which validation has checked: OpenSSL providers are how .NET reaches a key it
    // can't hold, and only Linux's .NET uses OpenSSL. Untestable off a Linux host with the provider,
    // as the README documents for the native bindings.
    [ExcludeFromCodeCoverage]
    private static X509Certificate2 WithProviderKey(X509Certificate2 certificate, string provider, string keyUri)
    {
        if (!OperatingSystem.IsLinux())
            throw new PlatformNotSupportedException("An OpenSSL provider key can only be opened on Linux.");

        return OpenProviderKey(certificate, provider, keyUri);
    }

    [ExcludeFromCodeCoverage]
    [SupportedOSPlatform("linux")]
    private static X509Certificate2 OpenProviderKey(X509Certificate2 certificate, string provider, string keyUri)
    {
        // The certificate holds its own reference to the key, so these can be disposed.
        using var key = SafeEvpPKeyHandle.OpenKeyFromProvider(provider, keyUri);
        switch (certificate.GetKeyAlgorithm())
        {
            case RsaAlgorithm:
                using (var rsa = new RSAOpenSsl(key))
                    return certificate.CopyWithPrivateKey(rsa);
            case EcAlgorithm:
                using (var ecdsa = new ECDsaOpenSsl(key))
                    return certificate.CopyWithPrivateKey(ecdsa);
            case var algorithm:
                throw new CryptographicException($"The certificate's key algorithm ({algorithm}) isn't RSA or ECDSA.");
        }
    }

    private bool IsValidNow(X509Certificate2 certificate)
    {
        var now = _time.GetUtcNow().UtcDateTime;
        return certificate.NotBefore.ToUniversalTime() <= now && now <= certificate.NotAfter.ToUniversalTime();
    }

    // The store's certificates, read-only. A store that doesn't exist reads as empty.
    [ExcludeFromCodeCoverage(Justification = "The operating system's own store; the tests read their own collections instead.")]
    private static X509Certificate2Collection ReadStore(StoreName name, StoreLocation location)
    {
        using var store = new X509Store(name, location);
        try
        {
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        }
        catch (CryptographicException)
        {
            return [];
        }

        return store.Certificates;
    }

    // Disposes every certificate a store read gave, but the one kept.
    private sealed class Disposing(X509Certificate2Collection certificates) : IDisposable
    {
        private X509Certificate2? _kept;

        public X509Certificate2Collection Certificates { get; } = certificates;

        public void Keep(X509Certificate2 certificate) => _kept = certificate;

        public void Dispose()
        {
            foreach (var certificate in Certificates)
            {
                if (!ReferenceEquals(certificate, _kept))
                    certificate.Dispose();
            }
        }
    }
}
