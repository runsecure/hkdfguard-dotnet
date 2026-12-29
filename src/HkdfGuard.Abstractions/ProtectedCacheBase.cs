using System.Collections.Concurrent;
using System.Text;
using HkdfGuard.Diagnostics;
using HkdfGuard.Internal;

namespace HkdfGuard.Abstractions;

/// <summary>
/// Shared IProtectedReadOnlyCache plumbing for every cache in this library: an IKeyRing to encrypt
/// and decrypt through, a ConcurrentDictionary of encrypted entries keyed by name, and the
/// encrypt/decrypt/telemetry logic every concrete cache needs. Decrypt/TryGetMaxDecryptedLength
/// fall back to TryPopulate on a miss before giving up - the default implementation here just
/// returns false (nothing to pull from), but a subclass backed by an external source (e.g. a remote
/// secret store) overrides it to fetch the plaintext value and encrypt it into Data on demand, so
/// nothing here ever holds plaintext beyond the duration of a single call.
/// <para>
/// <b>Keys come from the ring, so the cache follows rotation.</b> Every value is encrypted under the
/// ring's current key at the moment it is stored, and its entry records that key's version. Decrypt
/// uses exactly that version, so values stored before a rotation still decrypt while new values use
/// the new key. The cache never owns or disposes keys; the ring does.
/// </para>
/// <para>
/// <b>An entry under a retired key.</b> Once the ring retires a version (a superseded ephemeral key
/// whose retention has run out), an entry encrypted under it can never be decrypted again. A lookup
/// that finds one calls <see cref="TryEvictRetired"/>. A cache that can get the value again - one
/// that fetches or derives it in <see cref="TryPopulate"/> - overrides that to drop the entry, and
/// the lookup carries on as for a name not in Data. By default the entry is kept and the lookup
/// throws KeyNotFoundException.
/// </para>
/// <para>
/// <b>Every entry is bound to its name.</b> Each value is encrypted with Additional Authenticated
/// Data derived from the name it is stored under (see <see cref="AadFor"/>), and decrypted with the
/// AAD of the name it is looked up by. A ciphertext that ends up under any other name - through a
/// TryPopulate bug, or an entry copied or swapped in Data - fails authentication rather than
/// decrypting as that name's value.
/// </para>
/// <para>
/// Names are matched ignoring ASCII case only (<see cref="NameComparer"/>): "Item" and "ITEM" are
/// one entry, but "café" and "CAFÉ" are two. The AAD follows exactly the same rule, so every
/// spelling that reaches an entry also authenticates against it. This is the same case rule
/// ProtectedConfigurationPurpose uses, chosen for the same reason: .NET's OrdinalIgnoreCase can't be
/// reproduced as a byte rule, so an AAD can't follow it.
/// </para>
/// </summary>
public abstract class ProtectedCacheBase(IKeyRing keyRing) : IProtectedReadOnlyCache
{
    /// <summary>The prefix of every cache entry's AAD, keeping it distinct from any other purpose.</summary>
    public const string AadPrefix = "HkdfGuard.Cache:";

    // AADs up to this many bytes are built on the stack.
    private const int MaxStackAadBytes = 512;

    // Throws on an unpaired surrogate instead of substituting U+FFFD, which would give two
    // different (invalid) names the same AAD.
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>
    /// How names are matched: ignoring ASCII case, comparing every other character exactly. Any
    /// replacement for <see cref="Data"/> must use this comparer, or a name could reach an entry
    /// whose AAD it doesn't produce.
    /// </summary>
    protected static IEqualityComparer<string> NameComparer => AsciiIgnoreCaseComparer.Instance;

    /// <summary>
    /// The encrypted entries this cache holds - each a ciphertext with the key version it was
    /// encrypted under - keyed by <see cref="NameComparer"/>. Protected so concrete caches (e.g.
    /// ProtectedCache's Add/AddOrUpdate) can populate it directly - always with an entry from
    /// <see cref="Encrypt"/> or <see cref="EncryptChars"/> for that same name.
    /// </summary>
    protected ConcurrentDictionary<string, KeyTrackingValue> Data = new(AsciiIgnoreCaseComparer.Instance);

    /// <summary>
    /// The Additional Authenticated Data a value stored under <paramref name="name"/> is bound to:
    /// the UTF-8 bytes of <see cref="AadPrefix"/> + name, with ASCII a-z upper-cased.
    /// </summary>
    /// <exception cref="ArgumentNullException">name is null</exception>
    /// <exception cref="ArgumentException">name is not valid UTF-16 (an unpaired surrogate)</exception>
    public static byte[] AadFor(string name)
    {
        var aad = new byte[AadLength(name)];
        WriteAad(name, aad);
        return aad;
    }

    /// <summary>
    /// Called when name isn't already in Data, before Decrypt/TryGetMaxDecryptedLength give
    /// up and return false. The default implementation does nothing - override to pull a value in
    /// from an external source and store it in Data (via Encrypt/EncryptChars, for this same
    /// name) before returning true.
    /// </summary>
    /// <param name="name">The name that was missing from Data</param>
    /// <returns>True if name was successfully populated into Data as a result of this call</returns>
    protected virtual bool TryPopulate(string name) => false;

    /// <summary>
    /// <see cref="TryPopulate"/> for DecryptAsync/GetMaxDecryptedLengthAsync: override it too, to do
    /// the same without blocking. The default implementation calls <see cref="TryPopulate"/>.
    /// </summary>
    /// <param name="name">The name that was missing from Data</param>
    /// <param name="cancellationToken">Cancels the population</param>
    /// <returns>True if name was successfully populated into Data as a result of this call</returns>
    protected virtual ValueTask<bool> TryPopulateAsync(string name, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(TryPopulate(name));
    }

    /// <summary>
    /// Called when a lookup finds name's entry encrypted under a key version the ring no longer holds,
    /// so it can never be decrypted again. Override to remove that entry from Data and return true:
    /// the lookup then carries on as for a name not in Data, through <see cref="TryPopulate"/> or
    /// <see cref="TryPopulateAsync"/>. Remove it only if it is still that entry
    /// (Data.TryRemove(KeyValuePair)), so a replacement stored meanwhile is kept. The default keeps it
    /// and returns false, and the lookup throws KeyNotFoundException: right for a cache that has
    /// nowhere to get the value again.
    /// </summary>
    /// <param name="name">The name looked up</param>
    /// <param name="entry">Its entry, under a retired key version</param>
    /// <returns>True if the entry was removed and the lookup should go on as a miss</returns>
    protected virtual bool TryEvictRetired(string name, KeyTrackingValue entry) => false;

    /// <summary>Whether the ring still holds <paramref name="version"/>.</summary>
    protected bool IsKeyVersionRegistered(int version) => keyRing.TryGet(version, out _);

    /// <summary>
    /// Re-encrypts, under the ring's current key, every entry whose version is older than the
    /// current one but still registered, so it outlives that version's retirement. Call it when the
    /// ring rotates (see IKeyRing.AddRotationCallback). Each entry is replaced only if it is still
    /// the one read, so a value stored meanwhile is kept. An entry that fails is left as it was and
    /// its exception returned; the rest are still re-encrypted. Each plaintext is held in memory
    /// that is zeroed afterwards, as in Decrypt.
    /// </summary>
    /// <returns>The failures, by entry; empty when every entry was re-encrypted</returns>
    protected IReadOnlyList<Exception> ReEncryptUnderCurrentKey()
    {
        int current;
        try
        {
            current = keyRing.CurrentVersion;
        }
        catch (InvalidOperationException)
        {
            return [];
        }

        List<Exception>? failures = null;
        foreach (var (name, entry) in Data)
        {
            if (entry.KeyVersion == current || !IsKeyVersionRegistered(entry.KeyVersion))
                continue;

            try
            {
                Data.TryUpdate(name, ReEncrypt(name, entry), entry);
            }
            catch (Exception ex)
            {
                // So a caller logging it (ComponentTelemetry.LoggedException) leaves the entry's name out.
                ComponentTelemetry.NoteQuotedNames(ex, name);
                (failures ??= []).Add(ex);
            }
        }

        return failures ?? (IReadOnlyList<Exception>)[];
    }

    private KeyTrackingValue ReEncrypt(string name, KeyTrackingValue entry)
    {
        var maxLength = AeadValue.GetMaxPlaintextLength(entry.Value.Length);
        Span<byte> plaintext = maxLength <= ArrayUtility.MaxStackBytes
            ? stackalloc byte[maxLength]
            : ArrayUtility.AllocatePinned<byte>(maxLength);
        try
        {
            var written = DecryptEntry(name, entry, plaintext);
            return Encrypt(name, plaintext[..written]);
        }
        finally
        {
            ArrayUtility.ZeroMemory(plaintext);
        }
    }

    /// <inheritdoc/>
    /// <exception cref="KeyNotFoundException">The entry's key version is no longer in the ring</exception>
    public int Decrypt(string name, Span<byte> result)
    {
        using var activity = StartDecryptActivity(name);
        var found = false;
        try
        {
            found = TryGetEntry(name, out var entry);
            return Decrypted(found ? DecryptEntry(name, entry, result) : 0);
        }
        catch (Exception ex)
        {
            DecryptFailed(activity, ex, name, found);
            throw;
        }
    }

    /// <inheritdoc/>
    /// <exception cref="KeyNotFoundException">The entry's key version is no longer in the ring</exception>
    public int Decrypt(string name, Span<char> result)
    {
        using var activity = StartDecryptActivity(name);
        var found = false;
        try
        {
            found = TryGetEntry(name, out var entry);
            return Decrypted(found ? DecryptEntry(name, entry, result) : 0);
        }
        catch (Exception ex)
        {
            DecryptFailed(activity, ex, name, found);
            throw;
        }
    }

    /// <inheritdoc/>
    /// <exception cref="KeyNotFoundException">The entry's key version is no longer in the ring</exception>
    public async ValueTask<int> DecryptAsync(string name, Memory<byte> result, CancellationToken cancellationToken = default)
    {
        using var activity = StartDecryptActivity(name);
        var found = false;
        try
        {
            var entry = await GetEntryAsync(name, cancellationToken).ConfigureAwait(false);
            found = entry is not null;
            return Decrypted(entry is not null ? DecryptEntry(name, entry, result.Span) : 0);
        }
        catch (Exception ex)
        {
            DecryptFailed(activity, ex, name, found);
            throw;
        }
    }

    /// <inheritdoc/>
    /// <exception cref="KeyNotFoundException">The entry's key version is no longer in the ring</exception>
    public async ValueTask<int> DecryptAsync(string name, Memory<char> result, CancellationToken cancellationToken = default)
    {
        using var activity = StartDecryptActivity(name);
        var found = false;
        try
        {
            var entry = await GetEntryAsync(name, cancellationToken).ConfigureAwait(false);
            found = entry is not null;
            return Decrypted(entry is not null ? DecryptEntry(name, entry, result.Span) : 0);
        }
        catch (Exception ex)
        {
            DecryptFailed(activity, ex, name, found);
            throw;
        }
    }

    /// <inheritdoc/>
    public bool TryGetMaxDecryptedLength(string name, out int maxLength)
    {
        if (TryGetEntry(name, out var entry))
        {
            maxLength = AeadValue.GetMaxPlaintextLength(entry.Value.Length);
            return true;
        }

        maxLength = 0;
        return false;
    }

    /// <inheritdoc/>
    public async ValueTask<int> GetMaxDecryptedLengthAsync(string name, CancellationToken cancellationToken = default)
        => await GetEntryAsync(name, cancellationToken).ConfigureAwait(false) is { } entry
            ? AeadValue.GetMaxPlaintextLength(entry.Value.Length)
            : 0;

    /// <summary>
    /// Whether each Decrypt is counted in CacheMetrics.Operations. True unless overridden, for a
    /// store that is only part of another cache, whose lookups aren't an application's.
    /// </summary>
    protected virtual bool CountsDecrypts => true;

    /// <summary>
    /// Called when an entry this cache holds couldn't be decrypted - it failed authentication, or its
    /// key version is no longer in the ring - before the exception is thrown to the caller. A cache
    /// with a logger overrides it to log <paramref name="exception"/>, through
    /// ComponentTelemetry.LoggedException so the name is left out. A failure to populate a missing
    /// name isn't reported here: whatever populates it logs that. The default does nothing.
    /// </summary>
    protected virtual void OnDecryptFailed(Exception exception)
    {
    }

    private int Decrypted(int written)
    {
        RecordDecrypt(written > 0 ? "success" : "not_found");
        return written;
    }

    private void DecryptFailed(System.Diagnostics.Activity? activity, Exception exception, string name, bool found)
    {
        HkdfGuardTelemetry.Root.RecordFailure(activity, exception, name);
        if (found)
            OnDecryptFailed(exception);
        RecordDecrypt("error");
    }

    private void RecordDecrypt(string result)
    {
        if (CountsDecrypts)
        {
            CacheMetrics.Operations.Add(1,
                new KeyValuePair<string, object?>(AttributeNames.OperationName, ActivityNames.Cache.Decrypt),
                new KeyValuePair<string, object?>(AttributeNames.Result, result));
        }
    }

    private static System.Diagnostics.Activity? StartDecryptActivity(string name)
    {
        var activity = HkdfGuardTelemetry.Root.ActivitySource.StartActivity(ActivityNames.Cache.Decrypt);
        if (HkdfGuardTelemetry.Root.EnableSensitiveLogging)
            HkdfGuardTelemetry.Root.LogSensitiveOperation(activity, ActivityNames.Cache.Decrypt, (AttributeNames.Name, name));
        return activity;
    }

    private int DecryptEntry(string name, KeyTrackingValue entry, Span<byte> result)
    {
        var key = keyRing.Get(entry.KeyVersion);
        var aadLength = AadLength(name);
        Span<byte> aad = aadLength <= MaxStackAadBytes ? stackalloc byte[aadLength] : new byte[aadLength];
        WriteAad(name, aad);

        return key.Decrypt(entry.Value, aad, result);
    }

    private int DecryptEntry(string name, KeyTrackingValue entry, Span<char> result)
    {
        // An upper bound on the decrypted UTF8 byte count, from the value's length. On the stack,
        // or pinned when too large: never somewhere the GC can copy it, nor a pooled array another
        // caller would later be handed.
        var maxLength = AeadValue.GetMaxPlaintextLength(entry.Value.Length);
        Span<byte> plaintextBytes = maxLength <= ArrayUtility.MaxStackBytes
            ? stackalloc byte[maxLength]
            : ArrayUtility.AllocatePinned<byte>(maxLength);
        try
        {
            var decryptedLength = DecryptEntry(name, entry, plaintextBytes);
            return Utf8Plaintext.GetChars(plaintextBytes[..decryptedLength], result);
        }
        finally
        {
            ArrayUtility.ZeroMemory(plaintextBytes);
        }
    }

    private bool TryGetEntry(string name, out KeyTrackingValue entry)
    {
        if (Data.TryGetValue(name, out entry!) && !WasEvictedAsRetired(name, ref entry))
            return true;

        if (TryPopulate(name) && Data.TryGetValue(name, out entry!))
            return true;

        entry = null!;
        return false;
    }

    private async ValueTask<KeyTrackingValue?> GetEntryAsync(string name, CancellationToken cancellationToken)
    {
        if (Data.TryGetValue(name, out var entry) && !WasEvictedAsRetired(name, ref entry))
            return entry;

        return await TryPopulateAsync(name, cancellationToken).ConfigureAwait(false) && Data.TryGetValue(name, out entry)
            ? entry
            : null;
    }

    // True when entry's key version has been retired and the cache dropped it, so the lookup goes on
    // as a miss - unless a concurrent lookup has already stored a live replacement, which entry is
    // then set to. An entry kept under a retired version fails in DecryptEntry with KeyNotFoundException.
    private bool WasEvictedAsRetired(string name, ref KeyTrackingValue entry)
    {
        if (IsKeyVersionRegistered(entry.KeyVersion) || !TryEvictRetired(name, entry))
            return false;

        if (Data.TryGetValue(name, out var replacement) && IsKeyVersionRegistered(replacement.KeyVersion))
        {
            entry = replacement;
            return false;
        }

        return true;
    }

    /// <summary>
    /// Encrypts plaintext under the ring's current key, bound to <paramref name="name"/> - store
    /// the result in Data under that same name. The entry records the key version, so it keeps
    /// decrypting after the ring rotates. plaintext is zeroed as a side effect.
    /// </summary>
    /// <exception cref="ArgumentException">plaintext is empty - Decrypt reports a missing name as
    /// 0 bytes, so an empty value would be indistinguishable from no value - or name is not valid
    /// UTF-16</exception>
    /// <exception cref="InvalidOperationException">The ring has no key yet</exception>
    protected KeyTrackingValue Encrypt(string name, Span<byte> plaintext)
    {
        if (plaintext.IsEmpty)
            throw new ArgumentException("An empty value cannot be cached: Decrypt reports a missing name as 0 bytes.", nameof(plaintext));

        try
        {
            var aadLength = AadLength(name);
            Span<byte> aad = aadLength <= MaxStackAadBytes ? stackalloc byte[aadLength] : new byte[aadLength];
            WriteAad(name, aad);

            // Resolved on every call, so a value stored after a rotation uses the new key.
            var (version, key) = keyRing.GetCurrent();
            return new KeyTrackingValue { KeyVersion = version, Value = key.Encrypt(plaintext, aad) };
        }
        finally
        {
            // Normally already done by the key; this covers a failure before encrypting.
            ArrayUtility.ZeroMemory(plaintext);
        }
    }

    /// <summary>
    /// Encrypts plaintext (as UTF8 bytes) under the ring's current key, bound to
    /// <paramref name="name"/> - store the result in Data under that same name. plaintext is
    /// zeroed as a side effect - callers that only hold a string must copy it into a caller-owned
    /// Span&lt;char&gt; (e.g. via stackalloc) first, since a string's own backing buffer can't be
    /// safely cleared.
    /// </summary>
    /// <exception cref="ArgumentException">plaintext is empty, or it or name is not valid UTF-16 - see <see cref="Encrypt"/></exception>
    /// <exception cref="InvalidOperationException">The ring has no key yet</exception>
    protected KeyTrackingValue EncryptChars(string name, Span<char> plaintext)
    {
        if (plaintext.IsEmpty)
            throw new ArgumentException("An empty value cannot be cached: Decrypt reports a missing name as 0 bytes.", nameof(plaintext));

        // On the stack, or pinned when too large: never somewhere the GC can copy it.
        int byteCount;
        try
        {
            byteCount = Utf8Plaintext.GetPlaintextByteCount(plaintext, nameof(plaintext));
        }
        catch
        {
            ArrayUtility.ZeroMemory(plaintext);
            throw;
        }

        Span<byte> plaintextBytes = byteCount <= ArrayUtility.MaxStackBytes
            ? stackalloc byte[byteCount]
            : ArrayUtility.AllocatePinned<byte>(byteCount);
        try
        {
            Encoding.UTF8.GetBytes(plaintext, plaintextBytes);
            return Encrypt(name, plaintextBytes);
        }
        finally
        {
            // Zeroed here, not left to whichever IDataEncryptionKey/provider is underneath.
            ArrayUtility.ZeroMemory(plaintextBytes);
            ArrayUtility.ZeroMemory(plaintext);
        }
    }

    private static int AadLength(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        return AadPrefix.Length + StrictUtf8.GetByteCount(name);
    }

    // AadPrefix + the name's UTF-8 bytes, with ASCII a-z upper-cased. Upper-casing at the byte level
    // is exact: in UTF-8, bytes 0x61-0x7A only ever encode those ASCII letters.
    private static void WriteAad(string name, Span<byte> destination)
    {
        Encoding.ASCII.GetBytes(AadPrefix, destination);
        var nameBytes = destination[AadPrefix.Length..];
        StrictUtf8.GetBytes(name, nameBytes);
        for (var i = 0; i < nameBytes.Length; i++)
        {
            if (nameBytes[i] is >= (byte)'a' and <= (byte)'z')
                nameBytes[i] -= 'a' - 'A';
        }
    }

    private sealed class AsciiIgnoreCaseComparer : IEqualityComparer<string>
    {
        public static readonly AsciiIgnoreCaseComparer Instance = new();

        public bool Equals(string? x, string? y)
        {
            if (ReferenceEquals(x, y))
                return true;
            if (x is null || y is null || x.Length != y.Length)
                return false;

            for (var i = 0; i < x.Length; i++)
            {
                if (ToUpperAscii(x[i]) != ToUpperAscii(y[i]))
                    return false;
            }

            return true;
        }

        public int GetHashCode(string obj)
        {
            var hash = new HashCode();
            foreach (var c in obj)
                hash.Add(ToUpperAscii(c));
            return hash.ToHashCode();
        }

        private static char ToUpperAscii(char c) => char.IsAsciiLetterLower(c) ? (char)(c - ('a' - 'A')) : c;
    }
}
