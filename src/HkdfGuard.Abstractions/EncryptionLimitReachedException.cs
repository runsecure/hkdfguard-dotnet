using System.Security.Cryptography;

namespace HkdfGuard.Abstractions;

/// <summary>
/// A key may not encrypt any more; rotate it. Decryption still works. Thrown by Encrypt once a key
/// has performed as many encryptions as its cipher safely allows, or once the native policy's
/// encrypt_max_age_seconds has passed for its DEK. A key file's remedy is a new key file at a
/// higher version; a ring rotates its ephemeral keys itself. A CryptographicException, so code that
/// already catches one around Encrypt keeps catching it.
/// </summary>
public sealed class EncryptionLimitReachedException : CryptographicException
{
    public EncryptionLimitReachedException(string message)
        : base(message)
    {
    }

    public EncryptionLimitReachedException(string message, Exception? innerException)
        : base(message, innerException)
    {
    }
}
