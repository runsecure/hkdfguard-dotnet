using System.Text;
using HkdfGuard.Abstractions;
using HkdfGuard.DataEncryptionKey;
using HkdfGuard.Diagnostics;
using HkdfGuard.Internal;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Primitives;

namespace HkdfGuard.EncryptedConfiguration;

/// <summary>
/// Default IProtectedConfigurationRoot. Delegates every IConfigurationRoot member to the
/// wrapped root unchanged, and reveals configuration values formatted as protected secrets via
/// an IDataProtector bound to the given KeyRing. Configuration itself only ever holds formatted
/// ciphertext strings - Decrypt reveals fresh from the underlying root on every call rather
/// than caching anything, so a Reload takes effect immediately. Each value is bound to its own
/// configuration key (see ProtectedConfigurationPurpose): a value moved to a different key fails
/// authentication rather than being decrypted.
/// <para>
/// A key whose value isn't in the protected format at all - a plain setting such as a host name -
/// is reported missing, as a key with no value is: Decrypt returns 0 and TryGetMaxDecryptedLength
/// false. So the root can sit in a ProtectedCacheCollection, or supply a template's items, beside
/// sources that hold those values, and a plain value is never mistaken for a secret. A value in the
/// protected format that doesn't decrypt - altered, moved from another key, or under a key the ring
/// doesn't hold - still throws. So does one that is marked as protected (it starts <c>enc::v</c>, in
/// the default format) but doesn't parse - cut short, say: FormatException, from every member. With a
/// format provider of your own, implement IEncryptedFormatProvider.HasFormatMarker to get the same;
/// without it, a value that doesn't parse is taken for a plain one.
/// </para>
/// </summary>
public sealed class ProtectedConfigurationRoot(IConfigurationRoot configurationRoot, KeyRing keyRing)
    : IProtectedConfigurationRoot
{
    /// <inheritdoc cref="IConfiguration"/>
    public string? this[string key]
    {
        get => configurationRoot[key];
        set => configurationRoot[key] = value;
    }

    /// <inheritdoc/>
    public IEnumerable<IConfigurationProvider> Providers => configurationRoot.Providers;

    /// <inheritdoc/>
    public void Reload() => configurationRoot.Reload();

    /// <inheritdoc/>
    public IConfigurationSection GetSection(string key) => configurationRoot.GetSection(key);

    /// <inheritdoc/>
    public IEnumerable<IConfigurationSection> GetChildren() => configurationRoot.GetChildren();

    /// <inheritdoc/>
    public IChangeToken GetReloadToken() => configurationRoot.GetReloadToken();

    /// <inheritdoc/>
    public int Decrypt(string name, Span<char> result)
    {
        using var activity = HkdfGuardTelemetry.EncryptedConfiguration.ActivitySource.StartActivity(ActivityNames.EncryptedConfiguration.Decrypt);
        if (HkdfGuardTelemetry.EncryptedConfiguration.EnableSensitiveLogging)
            HkdfGuardTelemetry.EncryptedConfiguration.LogSensitiveOperation(activity, ActivityNames.EncryptedConfiguration.Decrypt, (AttributeNames.Name, name));

        try
        {
            return TryProtected(name, out var value, out var protector, out _)
                ? protector.Decrypt(value, result)
                : 0;
        }
        catch (Exception ex)
        {
            HkdfGuardTelemetry.EncryptedConfiguration.RecordFailure(activity, ex, name);
            throw;
        }
    }

    /// <inheritdoc/>
    public int Decrypt(string name, Span<byte> result)
    {
        using var activity = HkdfGuardTelemetry.EncryptedConfiguration.ActivitySource.StartActivity(ActivityNames.EncryptedConfiguration.Decrypt);
        if (HkdfGuardTelemetry.EncryptedConfiguration.EnableSensitiveLogging)
            HkdfGuardTelemetry.EncryptedConfiguration.LogSensitiveOperation(activity, ActivityNames.EncryptedConfiguration.Decrypt, (AttributeNames.Name, name));

        try
        {
            if (!TryProtected(name, out var value, out var protector, out var maxChars))
                return 0;

            // The format provider's max-length bound is computed from the ciphertext's own byte
            // length, so it's a safe upper bound for the decrypted plaintext's UTF8 byte count
            // too, not just its char count.
            // On the stack, or pinned when too large: never somewhere the GC can copy it.
            Span<char> charBuffer = maxChars <= ArrayUtility.MaxStackChars
                ? stackalloc char[maxChars]
                : ArrayUtility.AllocatePinned<char>(maxChars);
            try
            {
                var charsWritten = protector.Decrypt(value, charBuffer);
                // Counted first: a too-small buffer is never written, not left holding the secret's start.
                return Utf8Plaintext.GetBytes(charBuffer[..charsWritten], result);
            }
            finally
            {
                ArrayUtility.ZeroMemory(charBuffer);
            }
        }
        catch (Exception ex)
        {
            HkdfGuardTelemetry.EncryptedConfiguration.RecordFailure(activity, ex, name);
            throw;
        }
    }

    /// <inheritdoc/>
    public bool TryGetMaxDecryptedLength(string name, out int maxLength)
        => TryProtected(name, out _, out _, out maxLength);

    // name's value and its protector, if it has a value in the protected format; false - reported
    // missing - if it has no value, or a plain one: unmarked, and the format provider doesn't parse it.
    private bool TryProtected(string name, out string value, out IDataProtector protector, out int maxLength)
    {
        value = configurationRoot[name]!;
        protector = null!;
        maxLength = 0;
        if (value is null)
            return false;

        protector = ProtectorFor(name);
        try
        {
            maxLength = protector.GetMaxDecryptedLength(value);
            return true;
        }
        catch (FormatException) when (!keyRing.HasFormatMarker(value))
        {
            // Not a protected value at all - nothing to decrypt, and nothing to report but that. One
            // marked as protected that doesn't parse (cut short, edited, too long) is damaged, and
            // that is thrown: read as missing, a lookup would fall through to another source.
            return false;
        }
    }

    // Bound to this one key, so a value copied in from another key fails its tag check.
    private IDataProtector ProtectorFor(string name)
        => keyRing.CreateProtector(ProtectedConfigurationPurpose.For(name));
}
