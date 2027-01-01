using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using HkdfGuard.Abstractions;
using HkdfGuard.Internal;
using HkdfGuard.SecureFile;

namespace HkdfGuard.Integration.HashiCorpVault;

/// <summary>
/// Which certificates the client - or the HashiCorp Vault secret cache or pipeline writer -
/// trusts Vault's to be signed by, and which it presents for the cert auth method
/// (https://developer.hashicorp.com/vault/docs/auth/cert) or a Vault requiring mutual TLS. Applied
/// to the SocketsHttpHandler requests go through; all unset, the operating system's trust store
/// decides.
/// <para>
/// Either can instead come from a password-protected PKCS#12 key store: a trust store
/// (<see cref="TrustStoreFile"/>) in place of the PEM CA certificates, a client key store
/// (<see cref="ClientKeyStoreFile"/>) in place of the PEM client certificate and key. A store's
/// password is held only protected, by a protector on the key ring
/// (keyRing.CreateProtector(<see cref="PasswordPurpose"/>), set as <see cref="PasswordProtector"/>):
/// it is decrypted into pinned memory only while the store is read, and zeroed at once.
/// </para>
/// <para>
/// Every file named here - the CA certificate file, each file in the CA directory, the client
/// certificate and key, and both key stores - is read through TrustedFile with
/// <see cref="FileTrust"/>: refused unless only administrators, and the principals FileTrust names,
/// could have written or replaced it and the folders above it. Whoever can add a CA certificate
/// can have the client trust a server of theirs, and send it the Vault token. The client key and
/// the key stores are read into pinned memory, zeroed once parsed.
/// </para>
/// </summary>
public sealed class VaultTlsOptions
{
    /// <summary>
    /// The purpose to create the key store password protector with -
    /// keyRing.CreateProtector(PasswordPurpose) - so a password protected for TLS can't be decrypted
    /// as anything else, nor anything else as it.
    /// </summary>
    public const string PasswordPurpose = "HkdfGuard.Integration.HashiCorpVault.KeyStorePassword";

    /// <summary>A PEM file of the CA certificate(s) Vault's certificate must chain to - VAULT_CACERT. Takes precedence over <see cref="ServerCertificatePem"/> and <see cref="ServerCertificateDirectory"/>.</summary>
    public string? ServerCertificateFile { get; set; }

    /// <summary>PEM-encoded CA certificate(s) - VAULT_CACERT_BYTES. Takes precedence over <see cref="ServerCertificateDirectory"/>.</summary>
    public byte[]? ServerCertificatePem { get; set; }

    /// <summary>A directory of PEM-encoded CA certificates - VAULT_CAPATH. Every file in it must hold at least one.</summary>
    public string? ServerCertificateDirectory { get; set; }

    /// <summary>A PEM file of the client certificate - VAULT_CLIENT_CERT. Takes precedence over <see cref="ClientCertificatePem"/>; needs a key.</summary>
    public string? ClientCertificateFile { get; set; }

    /// <summary>The PEM-encoded client certificate; needs a key.</summary>
    public byte[]? ClientCertificatePem { get; set; }

    /// <summary>A PEM file of the client certificate's private key - VAULT_CLIENT_KEY. Takes precedence over <see cref="ClientCertificateKeyPem"/>.</summary>
    public string? ClientCertificateKeyFile { get; set; }

    /// <summary>The client certificate's PEM-encoded private key.</summary>
    public byte[]? ClientCertificateKeyPem { get; set; }

    /// <summary>
    /// The name Vault's certificate must be issued to, when it isn't the address's host (connecting
    /// by IP, say) - VAULT_TLS_SERVER_NAME. Only verification uses it: the TLS handshake still names
    /// the address's host.
    /// </summary>
    public string? ServerName { get; set; }

    /// <summary>
    /// Accepts any certificate Vault presents - VAULT_SKIP_VERIFY. Anyone between the client and Vault
    /// can then read every token and secret: for a throwaway dev server only. A warning is logged
    /// whenever it takes effect, and it is refused for a supplied HttpMessageHandler, where it would
    /// turn off certificate checks for everything else that handler serves.
    /// </summary>
    public bool InsecureSkipVerify { get; set; }

    /// <summary>
    /// Whether Vault's certificate, and those that issued it, are checked for revocation - with the
    /// CA's servers for Online, or what this machine already holds for Offline. A status that can't be
    /// found then refuses the connection. NoCheck by default, as .NET's own TLS is: most private CAs
    /// publish no revocation list.
    /// </summary>
    public X509RevocationMode RevocationMode { get; set; } = X509RevocationMode.NoCheck;

    // The environment variable VaultClientOptions.FromEnvironment took the CA certificates from, if any.
    internal string? CertificateAuthoritiesFrom { get; set; }

    /// <summary>
    /// A PKCS#12 key store of the CA certificates Vault's certificate must chain to: its certificates
    /// without a private key. Needs <see cref="TrustStorePassword"/>; can't be combined with the PEM CA
    /// certificates.
    /// </summary>
    public string? TrustStoreFile { get; set; }

    /// <summary><see cref="TrustStoreFile"/>'s password, protected by <see cref="PasswordProtector"/> (<see cref="ProtectPassword"/>).</summary>
    public string? TrustStorePassword { get; set; }

    /// <summary>
    /// A PKCS#12 key store holding the client certificate and its private key. Needs
    /// <see cref="ClientKeyStorePassword"/>; can't be combined with the PEM client certificate and key.
    /// </summary>
    public string? ClientKeyStoreFile { get; set; }

    /// <summary><see cref="ClientKeyStoreFile"/>'s password, protected by <see cref="PasswordProtector"/> (<see cref="ProtectPassword"/>).</summary>
    public string? ClientKeyStorePassword { get; set; }

    /// <summary>
    /// The thumbprint (SHA-1, hex) of the certificate <see cref="ClientKeyStoreFile"/> presents; null
    /// when it holds only one with a private key. A thumbprint rather than an alias: .NET doesn't read
    /// PKCS#12 friendly names on every platform.
    /// </summary>
    public string? ClientKeyStoreThumbprint { get; set; }

    /// <summary>Decrypts the key store passwords: a protector on the key ring, keyRing.CreateProtector(<see cref="PasswordPurpose"/>).</summary>
    public IDataProtector? PasswordProtector { get; set; }

    /// <summary>
    /// Who besides the operating system's administrators may have written the files named here, and
    /// the folders above them: <see cref="KeyFileTrust.AdministratorsOnly"/> by default. Add the
    /// account or group that deploys them, never the account the application runs as, except on a
    /// developer machine.
    /// </summary>
    public KeyFileTrust FileTrust { get; set; } = KeyFileTrust.AdministratorsOnly;

    internal bool IsEmpty => ServerCertificateFile is null && ServerCertificatePem is not { Length: > 0 } && ServerCertificateDirectory is null
                             && ClientCertificateFile is null && ClientCertificatePem is not { Length: > 0 }
                             && ClientCertificateKeyFile is null && ClientCertificateKeyPem is not { Length: > 0 }
                             && ServerName is null && !InsecureSkipVerify && RevocationMode == X509RevocationMode.NoCheck
                             && TrustStoreFile is null && ClientKeyStoreFile is null;

    /// <summary>
    /// Protects password with passwordProtector - a protector on the key ring,
    /// keyRing.CreateProtector(<see cref="PasswordPurpose"/>) - for <see cref="TrustStorePassword"/>
    /// or <see cref="ClientKeyStorePassword"/>. password is read, never kept or cleared: zero it once
    /// this returns.
    /// </summary>
    /// <exception cref="ArgumentNullException">passwordProtector is null</exception>
    /// <exception cref="ArgumentException">password is empty</exception>
    public static string ProtectPassword(IDataProtector passwordProtector, ReadOnlySpan<char> password)
    {
        ArgumentNullException.ThrowIfNull(passwordProtector);
        if (password.IsEmpty)
            throw new ArgumentException("A key store password can't be empty.", nameof(password));

        return passwordProtector.Encrypt(password);
    }

    internal VaultTlsOptions Clone() => (VaultTlsOptions)MemberwiseClone();

    /// <summary>
    /// Configures handler's TLS from these options. A handler the caller supplied is configured only
    /// where it has nothing set already: a validation or certificate-selection callback it already
    /// holds - its owner's, or another Vault client's sharing it - is never replaced, and
    /// <see cref="InsecureSkipVerify"/> is refused for it outright, since either would change how
    /// every other request through that handler is secured. A handler that has already sent a
    /// request is refused too: it took its own copy of its TLS settings then, so anything set now
    /// would be silently ignored, a CA restriction falling back to the operating system's trust.
    /// </summary>
    /// <param name="handler">The handler to configure.</param>
    /// <param name="supplied">Whether the caller supplied handler, rather than the client creating it.</param>
    /// <param name="logger">Warned when certificate verification is turned off; optional.</param>
    /// <returns>The client certificate handler now presents, or null: the caller's to dispose once
    /// handler is no longer used. On Windows and macOS its private key is held in a temporary key
    /// container or keychain file that only disposing it deletes - .NET runs no finalizers at exit.</returns>
    /// <exception cref="ArgumentException">A certificate, key or key store can't be read; a client
    /// certificate has no key or a key no certificate; a key store has no password, or one
    /// PasswordProtector didn't protect; a key store is combined with the PEM it replaces; or a
    /// supplied handler would have a callback replaced, is asked to skip verification, or has
    /// already sent a request</exception>
    /// <exception cref="ObjectDisposedException">handler is disposed</exception>
    internal X509Certificate2? ApplyTo(SocketsHttpHandler handler, bool supplied, Microsoft.Extensions.Logging.ILogger? logger = null)
    {
        RequireUnstarted(handler);

        if (InsecureSkipVerify && supplied)
            throw new ArgumentException(
                "InsecureSkipVerify can't be applied to a supplied HttpMessageHandler: it would turn off certificate checks for every other request through that handler. Let the client create its own handler, or configure yours yourself.",
                "options");

        if (!Enum.IsDefined(RevocationMode))
            throw new ArgumentException($"RevocationMode must be NoCheck, Online or Offline, not {RevocationMode}.", "options");
        var revocationMode = RevocationMode;
        var roots = ServerCertificates();
        var serverName = ServerName;
        var validates = InsecureSkipVerify || roots is not null || serverName is not null;
        if (supplied && validates && handler.SslOptions.RemoteCertificateValidationCallback is not null)
            throw Occupied("a certificate validation callback");
        // The system's own chain, used without roots, takes its revocation setting from SslOptions,
        // which ignores that setting once it has a chain policy.
        var systemRevocation = !InsecureSkipVerify && roots is null && revocationMode != X509RevocationMode.NoCheck;
        if (supplied && systemRevocation && handler.SslOptions.CertificateChainPolicy is not null)
            throw Occupied("a certificate chain policy");

        var client = ClientCertificate();
        if (supplied && client is not null && handler.SslOptions.LocalCertificateSelectionCallback is not null)
        {
            client.Dispose();
            throw Occupied("a client certificate selection callback");
        }

        if (InsecureSkipVerify)
        {
            handler.SslOptions.RemoteCertificateValidationCallback = (_, _, _, _) => true;
            if (logger is not null)
                Log.CertificateVerificationSkipped(logger);
        }
        else if (validates)
        {
            handler.SslOptions.RemoteCertificateValidationCallback = (_, certificate, chain, errors) =>
                IsTrusted(certificate, chain, errors, roots, serverName, revocationMode);
        }

        if (systemRevocation)
            handler.SslOptions.CertificateRevocationCheckMode = revocationMode;
        if (roots is not null && CertificateAuthoritiesFrom is { } variable && logger is not null)
            Log.CertificateAuthoritiesFromEnvironment(logger, variable);

        if (client is not null)
        {
            // Presented whatever CAs Vault says it accepts, as vault-client-go does: the cert auth
            // method's CAs needn't be in the server's own list.
            handler.SslOptions.LocalCertificateSelectionCallback = (_, _, _, _, _) => client;
        }

        return client;
    }

    /// <summary>
    /// Refuses a handler that has already sent a request. It copied its settings then, and changes
    /// made through handler.SslOptions, which isn't checked, would be silently ignored. Assigning
    /// SslOptions to itself changes nothing, but the setter makes the runtime's own check.
    /// </summary>
    /// <exception cref="ArgumentException">handler has already sent a request</exception>
    /// <exception cref="ObjectDisposedException">handler is disposed</exception>
    internal static void RequireUnstarted(SocketsHttpHandler handler)
    {
        try
        {
            handler.SslOptions = handler.SslOptions;
        }
        catch (InvalidOperationException e) when (e is not ObjectDisposedException)
        {
            throw new ArgumentException(
                "The supplied HttpMessageHandler has already sent a request, so it no longer takes TLS settings: any set now would be silently ignored. Give the client a handler that hasn't been used.",
                "options", e);
        }
    }

    /// <summary>Why a supplied handler setting isn't replaced.</summary>
    internal static ArgumentException Occupied(string what)
        => new($"The supplied HttpMessageHandler already has {what}, which the client won't replace: it may be another client's, or its owner's. Give the client a handler of its own.", "options");

    // Vault's certificate chains to roots (or the system's trust, without roots) and is issued to
    // serverName (or the address's host, without one).
    private static bool IsTrusted(X509Certificate? certificate, X509Chain? systemChain, SslPolicyErrors errors,
        X509Certificate2Collection? roots, string? serverName, X509RevocationMode revocationMode)
    {
        if (certificate is null || errors.HasFlag(SslPolicyErrors.RemoteCertificateNotAvailable))
            return false;

        using var presented = X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
        if (serverName is not null ? !presented.MatchesHostname(serverName) : errors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch))
            return false;

        if (roots is null)
            return !errors.HasFlag(SslPolicyErrors.RemoteCertificateChainErrors);

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.AddRange(roots);
        // Intermediates Vault sent along.
        if (systemChain is not null)
        {
            foreach (var element in systemChain.ChainElements)
                chain.ChainPolicy.ExtraStore.Add(element.Certificate);
        }
        chain.ChainPolicy.RevocationMode = revocationMode;
        // Issued for TLS servers, as the system's own validation requires: otherwise any certificate
        // the CA issued under Vault's name - a client certificate, say - could stand in for Vault's.
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
        return chain.Build(presented);
    }

    private X509Certificate2Collection? ServerCertificates()
    {
        if (TrustStoreFile is not null)
        {
            if (ServerCertificateFile is not null || ServerCertificatePem is { Length: > 0 } || ServerCertificateDirectory is not null)
                throw new ArgumentException("A trust store and PEM CA certificates can't be given together.");
            return TrustStoreCertificates(TrustStoreFile);
        }

        var roots = new X509Certificate2Collection();
        if (ServerCertificateFile is not null)
            Import(roots, ReadCertificateFile(ServerCertificateFile), ServerCertificateFile);
        else if (ServerCertificatePem is { Length: > 0 } pem)
            Import(roots, System.Text.Encoding.UTF8.GetString(pem), nameof(ServerCertificatePem));
        else if (ServerCertificateDirectory is not null)
        {
            // Each file is checked with the folders above it, so the directory itself must be one
            // only trusted principals can add a file to.
            foreach (var file in Directory.EnumerateFiles(ServerCertificateDirectory).Order(StringComparer.Ordinal))
                Import(roots, ReadCertificateFile(file), file);
        }
        else
            return null;

        return roots;
    }

    // A CA certificate file's text, read through TrustedFile. Certificates aren't secret: no pinning.
    private string ReadCertificateFile(string file)
        => System.Text.Encoding.UTF8.GetString(ReadTrusted(file, MaxPemBytes, static bytes => bytes.ToArray()));

    // file's contents through TrustedFile with FileTrust, handed to parse from pinned memory zeroed
    // afterwards. Every way it can't be read is an ArgumentException naming the file, as ApplyTo's
    // other failures are.
    private T ReadTrusted<T>(string file, int maxBytes, Func<ReadOnlySpan<byte>, T> parse)
    {
        try
        {
            return TrustedFile.Read(file, FileTrust ?? KeyFileTrust.AdministratorsOnly, maxBytes, parse);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // InvalidDataException (too large) and FileNotFoundException are IOExceptions.
            throw new ArgumentException($"Could not read {file}: {e.Message}", e);
        }
    }

    private static void Import(X509Certificate2Collection roots, string pem, string source)
    {
        var before = roots.Count;
        try
        {
            roots.ImportFromPem(pem);
        }
        catch (System.Security.Cryptography.CryptographicException e)
        {
            throw new ArgumentException($"Could not read the CA certificate(s) in {source}: {e.Message}", e);
        }

        if (roots.Count == before)
            throw new ArgumentException($"{source} holds no PEM-encoded certificate.");
    }

    // The trust store's certificates without a private key.
    private X509Certificate2Collection TrustStoreCertificates(string file)
    {
        var loaded = LoadKeyStore(file, TrustStorePassword, "trust store");
        var roots = new X509Certificate2Collection();
        foreach (var certificate in loaded)
        {
            if (certificate.HasPrivateKey)
                certificate.Dispose();
            else
                roots.Add(certificate);
        }

        if (roots.Count == 0)
            throw new ArgumentException($"The trust store {file} holds no trusted certificate.");
        return roots;
    }

    // The client key store's certificate with a private key: the one ClientKeyStoreThumbprint names,
    // or its only one.
    private X509Certificate2 ClientCertificateFromStore(string file)
    {
        var loaded = LoadKeyStore(file, ClientKeyStorePassword, "client key store");
        X509Certificate2? chosen = null;
        try
        {
            foreach (var certificate in loaded)
            {
                if (!certificate.HasPrivateKey)
                    continue;
                if (ClientKeyStoreThumbprint is { } thumbprint)
                {
                    if (string.Equals(certificate.Thumbprint, thumbprint.Replace(" ", "", StringComparison.Ordinal), StringComparison.OrdinalIgnoreCase))
                        chosen = certificate;
                    continue;
                }

                if (chosen is not null)
                    throw new ArgumentException(
                        $"The client key store {file} holds more than one private key: name the certificate to present with ClientKeyStoreThumbprint.");
                chosen = certificate;
            }

            return chosen ?? throw new ArgumentException(ClientKeyStoreThumbprint is null
                ? $"The client key store {file} holds no private key."
                : $"The client key store {file} holds no private key for the certificate {ClientKeyStoreThumbprint}.");
        }
        finally
        {
            foreach (var certificate in loaded)
            {
                if (!ReferenceEquals(certificate, chosen))
                    certificate.Dispose();
            }
        }
    }

    // Reads the PKCS#12 file, unlocked with the password protectedPassword holds: decrypted into
    // pinned memory only for that, and zeroed once it has been read.
    private X509Certificate2Collection LoadKeyStore(string file, string? protectedPassword, string what)
    {
        if (string.IsNullOrEmpty(protectedPassword))
            throw new ArgumentException($"The {what} {file} needs its password, protected: VaultTlsOptions.ProtectPassword.");
        if (PasswordProtector is null)
            throw new ArgumentException($"The {what}'s password needs the protector that protected it: set PasswordProtector.");

        var password = DecryptPassword(PasswordProtector, protectedPassword, what, out var length);
        try
        {
            return ReadTrusted(file, MaxKeyStoreBytes, bytes =>
            {
                // Without a MAC, or with a key in a plain keyBag, the password protects nothing.
                if (Pkcs12Protection.Unprotected(bytes) is { } reason)
                    throw new CryptographicException($"it isn't protected by its password: {reason}");
                return X509CertificateLoader.LoadPkcs12Collection(bytes, password.AsSpan(0, length));
            });
        }
        catch (CryptographicException e)
        {
            // A wrong password is reported as a CryptographicException.
            throw new ArgumentException($"Could not read the {what} {file}: {e.Message}", e);
        }
        finally
        {
            ArrayUtility.ZeroMemory(password.AsSpan());
        }
    }

    // The password protectedPassword holds, in a pinned array the caller zeroes; its first length
    // characters are the password. The protector's exceptions aren't chained: a parser handed an
    // unprotected password could quote it.
    private static char[] DecryptPassword(IDataProtector protector, string protectedPassword, string what, out int length)
    {
        int maxLength;
        try
        {
            maxLength = protector.GetMaxDecryptedLength(protectedPassword);
        }
        catch (FormatException)
        {
            throw NotProtected(what);
        }

        var chars = ArrayUtility.AllocatePinned<char>(maxLength);
        try
        {
            length = protector.Decrypt(protectedPassword, chars);
            return chars;
        }
        catch (Exception e) when (e is FormatException or CryptographicException or KeyNotFoundException)
        {
            ArrayUtility.ZeroMemory(chars.AsSpan());
            throw NotProtected(what);
        }
    }

    private static ArgumentException NotProtected(string what)
        => new($"The {what}'s password isn't protected by PasswordProtector: give VaultTlsOptions.ProtectPassword(PasswordProtector, password), never the password itself.");

    private X509Certificate2? ClientCertificate()
    {
        var hasCertificate = ClientCertificateFile is not null || ClientCertificatePem is { Length: > 0 };
        var hasKey = ClientCertificateKeyFile is not null || ClientCertificateKeyPem is { Length: > 0 };
        if (ClientKeyStoreFile is not null)
        {
            if (hasCertificate || hasKey)
                throw new ArgumentException("A client key store and a PEM client certificate or key can't be given together.");
            return ClientCertificateFromStore(ClientKeyStoreFile);
        }

        if (hasCertificate != hasKey)
            throw new ArgumentException("A client certificate and its key must be given together.");
        if (!hasCertificate)
            return null;

        // Both PEM texts are decoded into pinned arrays, zeroed once read - never strings, which the
        // private key would then live on in until collected.
        var certificate = ReadPem(ClientCertificateFile, ClientCertificatePem, out var certificateLength);
        char[]? key = null;
        try
        {
            key = ReadPem(ClientCertificateKeyFile, ClientCertificateKeyPem, out var keyLength);
            var pair = X509Certificate2.CreateFromPem(certificate.AsSpan(0, certificateLength), key.AsSpan(0, keyLength));
            // OpenSSL signs with the in-memory key as it is. macOS's TLS signs with it too: .NET has
            // already put the key in a temporary keychain file, deleted when the certificate is
            // disposed - which is why the owner of the handler disposes it.
            if (!OperatingSystem.IsWindows())
                return pair;

            // SChannel can't sign with the ephemeral key CreateFromPem gives the certificate:
            // round-trip it through PKCS#12 so it is one it can use. That puts the key in a temporary
            // key container of the user's, deleted when the certificate is disposed - never at exit.
            // The unprotected PKCS#12 bytes are zeroed as soon as it is loaded.
            using (pair)
            {
                var pkcs12 = pair.Export(X509ContentType.Pkcs12);
                try
                {
                    return X509CertificateLoader.LoadPkcs12(pkcs12, null);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(pkcs12);
                }
            }
        }
        catch (CryptographicException e)
        {
            throw new ArgumentException($"Could not read the client certificate and key: {e.Message}", e);
        }
        finally
        {
            ArrayUtility.ZeroMemory(certificate.AsSpan());
            if (key is not null)
                ArrayUtility.ZeroMemory(key.AsSpan());
        }
    }

    // A PEM file's text, or pem's, as UTF-8 decoded into a pinned array the caller zeroes; its first
    // length chars are the text. pem is the caller's and left as it is.
    private char[] ReadPem(string? file, byte[]? pem, out int length)
    {
        if (file is null)
            return Decode(pem, out length);

        // TrustedFile's pinned buffer, zeroed once decoded.
        var (chars, decoded) = ReadTrusted(file, MaxPemBytes, utf8 => (Decode(utf8, out var n), n));
        length = decoded;
        return chars;
    }

    private static char[] Decode(ReadOnlySpan<byte> utf8, out int length)
    {
        var chars = ArrayUtility.AllocatePinned<char>(System.Text.Encoding.UTF8.GetMaxCharCount(utf8.Length));
        length = System.Text.Encoding.UTF8.GetChars(utf8, chars);
        return chars;
    }

    // A PEM file this size holds far more than any certificate chain and key.
    private const int MaxPemBytes = 1024 * 1024;

    // As is a PKCS#12 file this size.
    private const int MaxKeyStoreBytes = 1024 * 1024;
}
