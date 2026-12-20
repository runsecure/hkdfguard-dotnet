using System.Security.Cryptography;
using System.Text;
using HkdfGuard.Abstractions;
using HkdfGuard.Native.Interop;

namespace HkdfGuard.Native;

/// <summary>
/// An IProtectedReadOnlyCache over protected-secret files - passwords written by
/// <c>hkdfguard protect</c>, each wrapped under a service's KEK and bound to its secret name - for
/// CertificateOptionsLoader's password, say (spec §10). Only the native library reads the files,
/// with its ownership, permission and key file root checks.
/// <para>
/// Linux only: a certificate file there needs its password kept somewhere. On macOS a certificate
/// comes from the keychain (CertificateOptions.MacOS), and on Windows from the certificate store
/// (CertificateOptions.Windows); neither needs a password, so those libraries don't protect
/// secrets and this class can't be constructed there.
/// </para>
/// <code>
/// printf '%s' "$PFX_PASSWORD" | sudo hkdfguard protect -sn com.company.orders \
///     -sid tls-pfx-password --secret-stdin \
///     -kf /etc/hkdfguard/keys/com.company.orders/tls-pfx-password.secret -g orders
/// </code>
/// <para>
/// Nothing is cached: every lookup reads the file and unwraps the secret again, into pinned memory
/// zeroed as soon as it has been copied out, so a password protected again is picked up at the
/// next load. Names are compared ignoring ASCII case, as every IProtectedReadOnlyCache compares
/// them; the native library binds the exact lowercase name, which is the one given here. A name
/// not in the map is reported missing: Decrypt returns 0. The async members complete
/// synchronously.
/// </para>
/// </summary>
public sealed class NativeSecretSource : IProtectedReadOnlyCache
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private readonly INativeAead _native;
    private readonly string _serviceName;
    private readonly Dictionary<string, string> _files;

    /// <param name="serviceName">The service whose KEK protected the secrets</param>
    /// <param name="protectedSecretFiles">Each secret's name, as given to <c>hkdfguard protect -sid</c>,
    /// and the fully qualified path of the file it wrote. Copied: a later change to it isn't seen.</param>
    /// <exception cref="ArgumentNullException">serviceName or protectedSecretFiles is null</exception>
    /// <exception cref="ArgumentException">serviceName breaks a ServiceNames rule; a secret name isn't 1-64
    /// bytes of lowercase ASCII letters, digits, '.', '_' and '-'; or a path is empty, contains NUL, or
    /// isn't fully qualified</exception>
    /// <exception cref="PlatformNotSupportedException">This isn't Linux, or the installed native library
    /// can't unwrap secrets, or there is none for this platform</exception>
    /// <exception cref="DllNotFoundException">The native library is not installed</exception>
    public NativeSecretSource(string serviceName, IReadOnlyDictionary<string, string> protectedSecretFiles)
        : this(NativeAead.Instance, serviceName, protectedSecretFiles)
    {
    }

    internal NativeSecretSource(INativeAead native, string serviceName, IReadOnlyDictionary<string, string> protectedSecretFiles)
    {
        ServiceNames.ThrowIfInvalid(serviceName, nameof(serviceName));
        ArgumentNullException.ThrowIfNull(protectedSecretFiles);

        var files = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, path) in protectedSecretFiles)
        {
            if (!IsValidSecretName(name))
                throw new ArgumentException(
                    $"'{name}' isn't a secret name: 1 to {HkdfGuardNative.SecretNameMaxLength} lowercase ASCII letters, digits, '.', '_' and '-', exactly as given to hkdfguard protect -sid.",
                    nameof(protectedSecretFiles));
            if (string.IsNullOrEmpty(path) || path.Contains('\0') || !Path.IsPathFullyQualified(path))
                throw new ArgumentException($"The protected-secret file for '{name}' must be a fully qualified path, not '{path}'.",
                    nameof(protectedSecretFiles));
            files.Add(name, path);
        }

        if ((native.Capabilities & NativeCapabilities.Secrets) != NativeCapabilities.Secrets)
            throw new PlatformNotSupportedException(NoSecretsMessage(OperatingSystem.IsLinux()));

        _native = native;
        _serviceName = serviceName;
        _files = files;
    }

    /// <summary>
    /// Why a library without the Secrets group can't be used: on Linux, an old or broken install;
    /// elsewhere, protected secrets don't exist, and the certificate belongs in the OS store.
    /// </summary>
    internal static string NoSecretsMessage(bool isLinux)
        => isLinux
            ? "The installed native HkdfGuard library does not support protected secrets: it is older than 0.9.4, or broken. Install hkdfguard 0.9.4 or later."
            : "Protected-secret files are Linux only. On macOS, load the certificate from the keychain (CertificateOptions.MacOS); on Windows, from the certificate store (CertificateOptions.Windows). Neither needs a password.";

    /// <summary>Tests only: receives the pinned secret buffer of each Decrypt once it has been zeroed.</summary>
    internal Action<byte[]>? SecretBufferReleased { get; set; }

    /// <summary>
    /// Whether <paramref name="name"/> is a secret name the native library accepts: 1 to 64 bytes of
    /// lowercase ASCII letters, digits, '.', '_' and '-'. Uppercase is refused, not folded, because
    /// the library binds the exact name into the secret's wrapping key.
    /// </summary>
    public static bool IsValidSecretName(string? name)
        => !string.IsNullOrEmpty(name)
           && name.Length <= HkdfGuardNative.SecretNameMaxLength
           && name.All(c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c is '.' or '_' or '-');

    /// <inheritdoc/>
    /// <remarks>The secret's bytes as they were protected, with no decoding.</remarks>
    /// <exception cref="ArgumentException">result is smaller than the secret; it is zeroed</exception>
    /// <exception cref="FileNotFoundException">The protected-secret file is missing</exception>
    /// <exception cref="UnauthorizedAccessException">The file is unreadable, untrusted, or outside the policy's key file roots</exception>
    /// <exception cref="InvalidDataException">The file is not a protected-secret file</exception>
    /// <exception cref="CryptographicException">Wrong service or secret name, the file was altered, or any other refusal (spec §11)</exception>
    public int Decrypt(string name, Span<byte> result)
        => Reveal(name, result, static (secret, result) =>
        {
            if (secret.Length > result.Length)
            {
                CryptographicOperations.ZeroMemory(result);
                throw new ArgumentException($"The secret is {secret.Length} bytes; result holds {result.Length}.", nameof(result));
            }

            secret.CopyTo(result);
            return secret.Length;
        });

    /// <inheritdoc/>
    /// <remarks>The secret decoded as strict UTF-8.</remarks>
    /// <exception cref="ArgumentException">result is too small for the secret, or the secret isn't UTF-8 text; result is zeroed</exception>
    /// <exception cref="FileNotFoundException">The protected-secret file is missing</exception>
    /// <exception cref="UnauthorizedAccessException">The file is unreadable, untrusted, or outside the policy's key file roots</exception>
    /// <exception cref="InvalidDataException">The file is not a protected-secret file</exception>
    /// <exception cref="CryptographicException">Wrong service or secret name, the file was altered, or any other refusal (spec §11)</exception>
    public int Decrypt(string name, Span<char> result)
        => Reveal(name, result, static (secret, result) =>
        {
            try
            {
                var count = StrictUtf8.GetCharCount(secret);
                if (count > result.Length)
                    throw new ArgumentException($"The secret is {count} characters; result holds {result.Length}.", nameof(result));
                return StrictUtf8.GetChars(secret, result);
            }
            catch (DecoderFallbackException)
            {
                CryptographicOperations.ZeroMemory(System.Runtime.InteropServices.MemoryMarshal.AsBytes(result));
                throw new ArgumentException("The secret isn't UTF-8 text; read it as bytes.", nameof(result));
            }
        });

    /// <inheritdoc/>
    /// <remarks>For a known name, the longest secret the library protects (256 bytes): never less
    /// than the secret's length, in bytes or in chars. The file isn't read.</remarks>
    public bool TryGetMaxDecryptedLength(string name, out int maxLength)
    {
        ArgumentNullException.ThrowIfNull(name);
        maxLength = _files.ContainsKey(name) ? HkdfGuardNative.SecretMaxLength : 0;
        return maxLength > 0;
    }

    /// <inheritdoc/>
    /// <remarks>Completes synchronously: the native calls are local.</remarks>
    public ValueTask<int> DecryptAsync(string name, Memory<byte> result, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(Decrypt(name, result.Span));
    }

    /// <inheritdoc/>
    /// <remarks>Completes synchronously: the native calls are local.</remarks>
    public ValueTask<int> DecryptAsync(string name, Memory<char> result, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(Decrypt(name, result.Span));
    }

    /// <inheritdoc/>
    public ValueTask<int> GetMaxDecryptedLengthAsync(string name, CancellationToken cancellationToken = default)
        => ValueTask.FromResult(TryGetMaxDecryptedLength(name, out var maxLength) ? maxLength : 0);

    private delegate int Copy<T>(ReadOnlySpan<byte> secret, Span<T> result);

    private int Reveal<T>(string name, Span<T> result, Copy<T> copy)
    {
        ArgumentNullException.ThrowIfNull(name);
        if (!_files.TryGetValue(name, out var path))
            return 0;

        // The exact name the secret was protected under: the map's key, lowercase.
        var secretName = _files.Keys.First(k => string.Equals(k, name, StringComparison.OrdinalIgnoreCase));
        var identity = NativeKeyIdentity.ForSecret(_serviceName, path, secretName);

        // The wrapped payload is ciphertext, not the secret; the secret goes only into pinned memory.
        Span<byte> wrapped = stackalloc byte[HkdfGuardNative.SecretWrappedMaxLength];
        var secret = ArrayUtility.AllocatePinned<byte>(HkdfGuardNative.SecretMaxLength);
        try
        {
            var status = _native.OpenSecretFile(path, wrapped, out var wrappedLength);
            if (status != NativeStatus.Ok)
                throw NativeErrors.MapSecret(status, identity, _native);
            if (wrappedLength <= 0 || wrappedLength > wrapped.Length)
                throw new CryptographicException($"{identity}: the native library reported a payload of {wrappedLength} bytes.");

            status = _native.UnwrapSecret(_serviceName, secretName, wrapped[..wrappedLength], secret, out var secretLength);
            if (status != NativeStatus.Ok)
                throw NativeErrors.MapSecret(status, identity, _native);
            if (secretLength <= 0 || secretLength > secret.Length)
                throw new CryptographicException($"{identity}: the native library reported a secret of {secretLength} bytes.");

            return copy(secret.AsSpan(0, secretLength), result);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            wrapped.Clear();
            SecretBufferReleased?.Invoke(secret);
        }
    }
}
