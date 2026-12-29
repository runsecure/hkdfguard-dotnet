using System.Collections.Concurrent;
using System.Text;
using ConfigurationResolver.Exceptions;
using ConfigurationResolver.Interfaces;
using ConfigurationResolver.Providers;
using ConfigurationResolver.Readers;
using ConfigurationResolver.Resolvers;
using ConfigurationResolver.Tokens;
using HkdfGuard.Abstractions;
using HkdfGuard.Diagnostics;

namespace HkdfGuard.Integration.ConfigurationResolver;

/// <summary>
/// ProtectedCacheCollection with templates: aggregates IProtectedReadOnlyCache sources, checked in
/// the order they were added, and resolves a value holding ConfigurationResolver items -
/// "Host=db;Password=${db-password}" - on its first lookup, from those same sources (then any value
/// providers added with <see cref="AddValueProvider"/>). The resolved value is encrypted under the
/// ring's current key, bound to its name as every ProtectedCacheBase entry is, and cached, so later
/// lookups only decrypt it. A value without items is answered by its source, unchanged.
/// <para>
/// <b>Only a template source's values are templates.</b> A template's items may name any value in
/// any source, so whoever can write a template can read, through this application, every secret the
/// application can. Sources are therefore added in one of two ways. <see cref="AddTemplateSource"/>
/// registers a source whose values are resolved when they hold items: the application's own
/// configuration, written only by its deployment pipeline. <see cref="Add"/> registers a source whose
/// values are answered exactly as stored, items or not, and are never resolved: a shared secret store
/// whose paths other parties can write. Both kinds answer names and supply a template's items. A
/// template that names a value in a plain source reads it as intended; a value in a plain source that
/// happens to hold <c>${...}</c> is returned verbatim, and nothing it names is looked up.
/// </para>
/// <para>
/// In a template source, write a literal <c>${</c> with the token's escape sequence, as
/// <c>$${name}</c> with the default token: it reads as <c>${name}</c> and nothing is looked up.
/// That holds whether or not the value also has items. A plain source's value is returned verbatim,
/// escape included.
/// </para>
/// <para>
/// Items are resolved one level deep: an item whose value is itself a template inserts that
/// template's text unresolved. A value that is a template but names a value no source or provider
/// has throws ConfigurationKeyException on lookup, rather than reporting the name missing. One that
/// resolves to nothing is reported missing, as an empty value can't be cached. No failure to read or
/// resolve a template quotes its text, which may be a secret that only looks like one: a
/// ConfigurationKeyException's message gives an item's position alone, and any other failure of the
/// template library is replaced by an InvalidDataException. (ConfigurationKeyException.Key holds the
/// item's name, taken from the text: don't log it.)
/// </para>
/// <para>
/// <b>Resolved values are kept until invalidated.</b> When a value a template uses changes - a
/// ProtectedCache.AddOrUpdate, a configuration reload, a rotated remote secret - call
/// <see cref="Invalidate"/> for the template's name, or <see cref="Clear"/>; the next lookup resolves
/// it again. A resolution already under way when either is called doesn't cache its result. Which
/// source holds a value without items is remembered too, and forgotten the same way. Add every
/// source and provider before the first lookup.
/// </para>
/// <para>
/// A resolved value is encrypted under the ring's current key. When the ring retires that key, the
/// next lookup drops the value and resolves the template again, as after <see cref="Invalidate"/>,
/// so it reads the current values of the items it names.
/// </para>
/// <para>
/// Names match exactly, so "conn" and "CONN" are kept apart, though most sources answer both with one
/// value: <see cref="Invalidate"/> forgets every spelling of a name that differs only in ASCII case,
/// and at most <see cref="MaxCachedSpellings"/> of them are kept, the oldest forgotten first.
/// </para>
/// <para>
/// A source that throws fails the lookup, as in ProtectedCacheCollection, and the same advice holds:
/// add local sources before remote ones. DecryptAsync and GetMaxDecryptedLengthAsync find the value
/// and every value its template names with each source's async members, so a remote source doesn't
/// block; the synchronous members block on a remote fetch.
/// </para>
/// </summary>
public sealed class ResolvingProtectedCacheCollection : IProtectedReadOnlyCache
{
    /// <summary>The default <see cref="MaxResolvedLength"/>: 1 MiB.</summary>
    public const int DefaultMaxResolvedLength = 1 << 20;

    /// <summary>
    /// How many spellings of one name, differing only in ASCII case, are remembered at once; a new one
    /// past that makes the oldest be looked up again.
    /// </summary>
    public const int MaxCachedSpellings = 8;

    private readonly List<IProtectedReadOnlyCache> _sources = [];
    // The sources whose values are resolved when they hold items, by identity: the same instance
    // added as a plain source and as a template source is one source, and a template source.
    private readonly HashSet<IProtectedReadOnlyCache> _templateSources = new(ReferenceEqualityComparer.Instance);
    private readonly List<IValueProvider> _valueProviders = [];
    private readonly ResolvedStore _resolved;
    private readonly ConcurrentDictionary<string, IProtectedReadOnlyCache> _plain = new(StringComparer.Ordinal);
    // The names remembered, resolved or plain, by the name in ASCII lower case, oldest first. Guarded by _gate.
    private readonly Dictionary<string, List<string>> _spellings = new(StringComparer.Ordinal);
    private readonly Lock _gate = new();
    private readonly int _maxResolvedLength = DefaultMaxResolvedLength;
    private long _generation;

    /// <summary>Creates an empty collection.</summary>
    /// <param name="keyRing">Encrypts each resolved value under its current key, and decrypts it under
    /// the version it recorded. Owned by the caller.</param>
    public ResolvingProtectedCacheCollection(IKeyRing keyRing)
    {
        ArgumentNullException.ThrowIfNull(keyRing);
        _resolved = new ResolvedStore(keyRing);
    }

    /// <summary>The token that marks an item; <c>${</c>, <c>}</c> and the escape <c>$</c> by default.</summary>
    public ConfigurationItemTokenBase Token { get; init; } = new DefaultToken();

    // Makes the reader of each template's items. Tests replace it.
    internal Func<ConfigurationItemTokenBase, IConfigurationItemReader> CreateReader { get; init; } = static token => new ConfigurationItemReader(token);

    /// <summary>
    /// The most UTF-8 bytes a resolved value may hold; <see cref="DefaultMaxResolvedLength"/> by
    /// default. A template that resolves to more throws InvalidOperationException on lookup.
    /// </summary>
    public int MaxResolvedLength
    {
        get => _maxResolvedLength;
        init
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(value, 1);
            _maxResolvedLength = value;
        }
    }

    /// <summary>
    /// Registers source as an additional lookup source, checked after every source already added -
    /// for names and for the items in templates alike. Its values are never templates: one that
    /// holds <c>${...}</c> is answered exactly as stored, and nothing it names is looked up. Use this
    /// for a source other parties can write to, such as a shared secret store; see
    /// <see cref="AddTemplateSource"/> for one whose values may be templates.
    /// </summary>
    /// <returns>This same collection, for fluent chaining</returns>
    public ResolvingProtectedCacheCollection Add(IProtectedReadOnlyCache source)
    {
        ArgumentNullException.ThrowIfNull(source);
        _sources.Add(source);
        return this;
    }

    /// <summary>
    /// Registers source as an additional lookup source, as <see cref="Add"/> does, whose values are
    /// also templates: a value of its that holds items is resolved on lookup, from every source (this
    /// one included) and then every value provider. A template can name any value the application
    /// can read, so add this way only a source written by parties trusted with every secret in the
    /// collection - the application's own configuration, say - and never a store others can write to.
    /// </summary>
    /// <returns>This same collection, for fluent chaining</returns>
    public ResolvingProtectedCacheCollection AddTemplateSource(IProtectedReadOnlyCache source)
    {
        ArgumentNullException.ThrowIfNull(source);
        _sources.Add(source);
        _templateSources.Add(source);
        return this;
    }

    /// <summary>
    /// Registers a value provider - environment variables, a dictionary - for the items in templates
    /// only, asked after every source and every provider already added. Its values are never answered
    /// by name on their own. A provider that holds its values as strings is no place for secrets.
    /// </summary>
    /// <returns>This same collection, for fluent chaining</returns>
    public ResolvingProtectedCacheCollection AddValueProvider(IValueProvider valueProvider)
    {
        ArgumentNullException.ThrowIfNull(valueProvider);
        _valueProviders.Add(valueProvider);
        return this;
    }

    /// <summary>
    /// Forgets name's resolved value, or which source holds it - and those of every spelling of it that
    /// differs only in ASCII case - so the next lookup reads it again.
    /// </summary>
    /// <returns>True if anything was remembered for name in any spelling</returns>
    public bool Invalidate(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        lock (_gate)
        {
            _generation++;
            if (!_spellings.Remove(AsciiLower(name), out var spellings))
                return false;

            var forgot = false;
            foreach (var spelling in spellings)
                forgot |= Forget(spelling);
            return forgot;
        }
    }

    // Drops what is remembered for name, in this spelling alone. The caller holds _gate.
    private bool Forget(string name)
    {
        var resolved = _resolved.Remove(StoreKey(name));
        return _plain.TryRemove(name, out _) | resolved;
    }

    // Records that something was stored for name, forgetting the oldest of its spellings when that
    // makes more than MaxCachedSpellings: whoever chooses the names looked up could otherwise have one
    // value cached once for every way of writing its name. The caller holds _gate.
    private void Remembered(string name)
    {
        var folded = AsciiLower(name);
        if (!_spellings.TryGetValue(folded, out var spellings))
            _spellings[folded] = spellings = [];
        if (spellings.Contains(name))
            return;

        if (spellings.Count >= MaxCachedSpellings)
        {
            Forget(spellings[0]);
            spellings.RemoveAt(0);
        }
        spellings.Add(name);
    }

    // name with 'A'-'Z' lowered and nothing else changed, as the caches match names.
    private static string AsciiLower(string name)
        => string.Create(name.Length, name, static (folded, original) =>
        {
            for (var i = 0; i < folded.Length; i++)
                folded[i] = original[i] is >= 'A' and <= 'Z' ? (char)(original[i] + ('a' - 'A')) : original[i];
        });

    /// <summary>Forgets every resolved value, and every source a value was found in.</summary>
    public void Clear()
    {
        lock (_gate)
        {
            _generation++;
            _resolved.Clear();
            _plain.Clear();
            _spellings.Clear();
        }
    }

    /// <inheritdoc/>
    /// <exception cref="global::ConfigurationResolver.Exceptions.ConfigurationKeyException">name's value is a template naming a value nothing has</exception>
    /// <exception cref="InvalidOperationException">name's value resolves to more than <see cref="MaxResolvedLength"/> bytes</exception>
    /// <exception cref="InvalidDataException">name's value can't be read as a template</exception>
    public int Decrypt(string name, Span<byte> result)
    {
        using var activity = StartDecryptActivity(name);
        try
        {
            var key = StoreKey(name);
            while (true)
            {
                var written = _resolved.Decrypt(key, result);
                if (written > 0)
                    return written;

                if (Locate(name, out var source) != Location.Resolved)
                    return source?.Decrypt(name, result) ?? 0;
            }
        }
        catch (Exception ex)
        {
            HkdfGuardTelemetry.Cache.RecordFailure(activity, ex, name);
            throw;
        }
    }

    /// <inheritdoc/>
    /// <exception cref="global::ConfigurationResolver.Exceptions.ConfigurationKeyException">name's value is a template naming a value nothing has</exception>
    /// <exception cref="InvalidOperationException">name's value resolves to more than <see cref="MaxResolvedLength"/> bytes</exception>
    /// <exception cref="InvalidDataException">name's value can't be read as a template</exception>
    public int Decrypt(string name, Span<char> result)
    {
        using var activity = StartDecryptActivity(name);
        try
        {
            var key = StoreKey(name);
            while (true)
            {
                var written = _resolved.Decrypt(key, result);
                if (written > 0)
                    return written;

                if (Locate(name, out var source) != Location.Resolved)
                    return source?.Decrypt(name, result) ?? 0;
            }
        }
        catch (Exception ex)
        {
            HkdfGuardTelemetry.Cache.RecordFailure(activity, ex, name);
            throw;
        }
    }

    /// <inheritdoc/>
    /// <exception cref="global::ConfigurationResolver.Exceptions.ConfigurationKeyException">name's value is a template naming a value nothing has</exception>
    /// <exception cref="InvalidOperationException">name's value resolves to more than <see cref="MaxResolvedLength"/> bytes</exception>
    /// <exception cref="InvalidDataException">name's value can't be read as a template</exception>
    public bool TryGetMaxDecryptedLength(string name, out int maxLength)
    {
        var key = StoreKey(name);
        while (true)
        {
            if (_resolved.TryGetMaxDecryptedLength(key, out maxLength))
                return true;

            if (Locate(name, out var source) != Location.Resolved)
            {
                maxLength = 0;
                return source is not null && source.TryGetMaxDecryptedLength(name, out maxLength);
            }
        }
    }

    /// <inheritdoc/>
    /// <exception cref="global::ConfigurationResolver.Exceptions.ConfigurationKeyException">name's value is a template naming a value nothing has</exception>
    /// <exception cref="InvalidOperationException">name's value resolves to more than <see cref="MaxResolvedLength"/> bytes</exception>
    /// <exception cref="InvalidDataException">name's value can't be read as a template</exception>
    public async ValueTask<int> DecryptAsync(string name, Memory<byte> result, CancellationToken cancellationToken = default)
    {
        using var activity = StartDecryptActivity(name);
        try
        {
            var key = StoreKey(name);
            while (true)
            {
                var written = _resolved.Decrypt(key, result.Span);
                if (written > 0)
                    return written;

                var (location, source) = await LocateAsync(name, cancellationToken).ConfigureAwait(false);
                if (location != Location.Resolved)
                    return source is null ? 0 : await source.DecryptAsync(name, result, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (Exception ex)
        {
            HkdfGuardTelemetry.Cache.RecordFailure(activity, ex, name);
            throw;
        }
    }

    /// <inheritdoc/>
    /// <exception cref="global::ConfigurationResolver.Exceptions.ConfigurationKeyException">name's value is a template naming a value nothing has</exception>
    /// <exception cref="InvalidOperationException">name's value resolves to more than <see cref="MaxResolvedLength"/> bytes</exception>
    /// <exception cref="InvalidDataException">name's value can't be read as a template</exception>
    public async ValueTask<int> DecryptAsync(string name, Memory<char> result, CancellationToken cancellationToken = default)
    {
        using var activity = StartDecryptActivity(name);
        try
        {
            var key = StoreKey(name);
            while (true)
            {
                var written = _resolved.Decrypt(key, result.Span);
                if (written > 0)
                    return written;

                var (location, source) = await LocateAsync(name, cancellationToken).ConfigureAwait(false);
                if (location != Location.Resolved)
                    return source is null ? 0 : await source.DecryptAsync(name, result, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (Exception ex)
        {
            HkdfGuardTelemetry.Cache.RecordFailure(activity, ex, name);
            throw;
        }
    }

    /// <inheritdoc/>
    /// <exception cref="global::ConfigurationResolver.Exceptions.ConfigurationKeyException">name's value is a template naming a value nothing has</exception>
    /// <exception cref="InvalidOperationException">name's value resolves to more than <see cref="MaxResolvedLength"/> bytes</exception>
    /// <exception cref="InvalidDataException">name's value can't be read as a template</exception>
    public async ValueTask<int> GetMaxDecryptedLengthAsync(string name, CancellationToken cancellationToken = default)
    {
        var key = StoreKey(name);
        while (true)
        {
            if (_resolved.TryGetMaxDecryptedLength(key, out var maxLength))
                return maxLength;

            var (location, source) = await LocateAsync(name, cancellationToken).ConfigureAwait(false);
            if (location != Location.Resolved)
                return source is null ? 0 : await source.GetMaxDecryptedLengthAsync(name, cancellationToken).ConfigureAwait(false);
        }
    }

    private enum Location
    {
        /// <summary>No source holds the name, or its template resolved to nothing.</summary>
        Missing,

        /// <summary>A source holds the name, and its value has no items: that source answers.</summary>
        Source,

        /// <summary>The name's template was resolved: look in the resolved store again. If an
        /// Invalidate or Clear kept the result out of it, the lookup resolves it again.</summary>
        Resolved,
    }

    /// <summary>
    /// Finds name's value outside the resolved store, resolving and caching it on the way when it is a
    /// template.
    /// </summary>
    private Location Locate(string name, out IProtectedReadOnlyCache? source)
    {
        if (_plain.TryGetValue(name, out source))
            return Location.Source;

        var generation = Volatile.Read(ref _generation);
        source = FindSource(name, out var maxLength);
        if (source is null)
            return Location.Missing;

        // A plain source's value is never a template: it isn't even read here, let alone parsed.
        if (!_templateSources.Contains(source))
            return Remember(name, source, generation);

        var template = ReadTemplate(source, name, maxLength, out var length, out var reader);
        if (template is null)
            return Remember(name, source, generation);

        source = null;
        try
        {
            long bound = length;
            foreach (var key in reader!.Keys())
            {
                FindSource(key, out var keyLength);
                bound += keyLength;
            }

            return Resolve(name, template.AsSpan(0, length), reader, bound, generation);
        }
        catch (Exception ex)
        {
            // The failure may be about one of the items, not name.
            ComponentTelemetry.NoteQuotedNames(ex, reader!.Keys());
            throw;
        }
        finally
        {
            ArrayUtility.ZeroMemory(template);
        }
    }

    private async ValueTask<(Location, IProtectedReadOnlyCache?)> LocateAsync(string name, CancellationToken cancellationToken)
    {
        if (_plain.TryGetValue(name, out var source))
            return (Location.Source, source);

        var generation = Volatile.Read(ref _generation);
        (source, var maxLength) = await FindSourceAsync(name, cancellationToken).ConfigureAwait(false);
        if (source is null)
            return (Location.Missing, null);

        // A plain source's value is never a template: it isn't even read here, let alone parsed.
        if (!_templateSources.Contains(source))
            return (Remember(name, source, generation), source);

        // The source has the value in hand now, so reading it doesn't fetch.
        var template = ReadTemplate(source, name, maxLength, out var length, out var reader);
        if (template is null)
            return (Remember(name, source, generation), source);

        try
        {
            long bound = length;
            foreach (var key in reader!.Keys())
                bound += (await FindSourceAsync(key, cancellationToken).ConfigureAwait(false)).MaxLength;

            return (Resolve(name, template.AsSpan(0, length), reader, bound, generation), null);
        }
        catch (Exception ex)
        {
            // The failure may be about one of the items, not name.
            ComponentTelemetry.NoteQuotedNames(ex, reader!.Keys());
            throw;
        }
        finally
        {
            ArrayUtility.ZeroMemory(template);
        }
    }

    // The first source holding name, as ProtectedCacheCollection finds it.
    private IProtectedReadOnlyCache? FindSource(string name, out int maxLength)
    {
        foreach (var source in _sources)
        {
            if (source.TryGetMaxDecryptedLength(name, out maxLength))
                return source;
        }

        maxLength = 0;
        return null;
    }

    private async ValueTask<(IProtectedReadOnlyCache? Source, int MaxLength)> FindSourceAsync(string name, CancellationToken cancellationToken)
    {
        foreach (var source in _sources)
        {
            var maxLength = await source.GetMaxDecryptedLengthAsync(name, cancellationToken).ConfigureAwait(false);
            if (maxLength > 0)
                return (source, maxLength);
        }

        return (null, 0);
    }

    /// <summary>
    /// Reads name's value from source into pinned memory, returning it with a reader that has read its
    /// items - or null, the memory already zeroed, when it holds none.
    /// </summary>
    private byte[]? ReadTemplate(IProtectedReadOnlyCache source, string name, int maxLength, out int length, out IConfigurationItemReader? reader)
        => ReadTemplate(source, name, ArrayUtility.AllocatePinned<byte>(maxLength), out length, out reader);

    // As above, into value - which is zeroed on every path that doesn't return it.
    internal byte[]? ReadTemplate(IProtectedReadOnlyCache source, string name, byte[] value, out int length, out IConfigurationItemReader? reader)
    {
        try
        {
            length = source.Decrypt(name, value);
            reader = CreateReader(Token);
            int items;
            try
            {
                items = reader.ReadKeys(value.AsSpan(0, length)).Count;
            }
            catch (Exception ex)
            {
                throw Unreadable(name, ex);
            }

            if (items > 0 || HasEscapedItem(value.AsSpan(0, length)))
                return value;
        }
        catch
        {
            // Decrypt may have written some or all of the value before failing, and the reader throws
            // on a template it can't parse: the plaintext is in the buffer either way.
            ArrayUtility.ZeroMemory(value);
            throw;
        }

        ArrayUtility.ZeroMemory(value);
        reader = null;
        return null;
    }

    // The failure of the template library ex, without its message or itself as the inner exception: either
    // could quote the template, which holds secrets, or is one that only looks like a template.
    private static InvalidDataException Unreadable(string name, Exception ex)
        => new($"The value of '{name}' can't be read as a template ({ex.GetType().Name}).");

    // Whether value holds an escaped start sequence ("$${" with the default token). Such a value is
    // resolved even with no items, so the escape is removed and it reads as the literal text, as it
    // does in a value that also has items.
    private bool HasEscapedItem(ReadOnlySpan<byte> value)
    {
        if (string.IsNullOrEmpty(Token.EscapeSequence))
            return false;

        var escapedStart = Encoding.UTF8.GetBytes(Token.EscapeSequence + Token.StartSequence);
        return value.IndexOf(escapedStart) >= 0;
    }

    private Location Remember(string name, IProtectedReadOnlyCache source, long generation)
    {
        lock (_gate)
        {
            if (generation == _generation)
            {
                _plain[name] = source;
                Remembered(name);
            }
        }

        return Location.Source;
    }

    /// <summary>
    /// Resolves template and caches the result under name - unless Invalidate or Clear was called
    /// since generation was read, when the result is dropped for the lookup to resolve again.
    /// </summary>
    private Location Resolve(string name, ReadOnlySpan<byte> template, IConfigurationItemReader reader, long bound, long generation)
    {
        var providers = new WatchedValueProvider(
            _sources.Select(source => (IValueProvider)new ProtectedCacheValueProvider(source)).Concat(_valueProviders));
        ConfigurationItemResolver? resolver = null;

        // The sources' bounds cover their values; a value provider's can't be known up front, so a
        // value from one may need a larger buffer.
        var capacity = (int)Math.Clamp(bound, 1, _maxResolvedLength);
        while (true)
        {
            var resolved = ArrayUtility.AllocatePinned<byte>(capacity);
            try
            {
                int written;
                try
                {
                    resolver ??= new ConfigurationItemResolver(Token, reader, [providers]); // reads reader's items
                    written = resolver.Resolve(template, resolved);
                }
                // Only the resolver's own report that resolved is too small: a source's or provider's
                // ArgumentException is a failure, which a larger buffer would only repeat.
                catch (ArgumentException ex) when (ex.ParamName == "destination" && !ReferenceEquals(ex, providers.Failure))
                {
                    if (capacity >= _maxResolvedLength)
                        throw new InvalidOperationException($"The value resolves to more than {nameof(MaxResolvedLength)} ({_maxResolvedLength}) bytes.", ex);

                    capacity = (int)Math.Min(2L * capacity, _maxResolvedLength);
                    continue;
                }
                // A ConfigurationKeyException's message is documented to give the item's position alone.
                catch (Exception ex) when (ex is not ConfigurationKeyException && !ReferenceEquals(ex, providers.Failure))
                {
                    throw Unreadable(name, ex);
                }

                if (written == 0)
                    return Location.Missing;

                lock (_gate)
                {
                    if (generation == _generation)
                    {
                        _resolved.Set(StoreKey(name), resolved.AsSpan(0, written));
                        Remembered(name);
                    }
                    return Location.Resolved;
                }
            }
            finally
            {
                ArrayUtility.ZeroMemory(resolved);
            }
        }
    }

    // The resolved store matches names ignoring ASCII case, as every ProtectedCacheBase does; this
    // collection matches them exactly, as its sources may. So each name is stored under a spelling
    // with no upper-case ASCII: '!' becomes "!!", and an upper-case letter '!' and its lower-case form.
    private static string StoreKey(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        if (!name.AsSpan().ContainsAny("!ABCDEFGHIJKLMNOPQRSTUVWXYZ"))
            return name;

        var key = new StringBuilder(name.Length + 8);
        foreach (var c in name)
        {
            if (c == '!')
                key.Append("!!");
            else if (c is >= 'A' and <= 'Z')
                key.Append('!').Append((char)(c + ('a' - 'A')));
            else
                key.Append(c);
        }

        return key.ToString();
    }

    private static System.Diagnostics.Activity? StartDecryptActivity(string name)
    {
        var activity = HkdfGuardTelemetry.Cache.ActivitySource.StartActivity(ActivityNames.Cache.Decrypt);
        if (HkdfGuardTelemetry.Cache.EnableSensitiveLogging)
            HkdfGuardTelemetry.Cache.LogSensitiveOperation(activity, ActivityNames.Cache.Decrypt, (AttributeNames.Name, name));
        return activity;
    }

    /// <summary>The first of providers with a value, keeping the exception one of them threw.</summary>
    private sealed class WatchedValueProvider(IEnumerable<IValueProvider> providers) : IValueProvider
    {
        private readonly CompositeValueProvider _providers = new(providers);

        public Exception? Failure { get; private set; }

        public ValueStatus TryGetBytes(string key, Span<byte> destination, out int bytesWritten)
        {
            try
            {
                return _providers.TryGetBytes(key, destination, out bytesWritten);
            }
            catch (Exception ex)
            {
                Failure = ex;
                throw;
            }
        }

        public ValueStatus TryGetChar(string key, Span<char> destination, out int charsWritten)
        {
            try
            {
                return _providers.TryGetChar(key, destination, out charsWritten);
            }
            catch (Exception ex)
            {
                Failure = ex;
                throw;
            }
        }

        // A string can't be zeroed; the resolver never asks for one.
        public ValueStatus TryGetValue(string key, out string? value) => throw new NotSupportedException("A resolved value is never read as a string.");
    }

    /// <summary>The resolved values, encrypted and bound to their (store-key) names.</summary>
    private sealed class ResolvedStore(IKeyRing keyRing) : ProtectedCacheBase(keyRing)
    {
        // Part of the collection's own lookup, and a miss for every name with no template.
        protected override bool CountsDecrypts => false;

        public void Set(string key, Span<byte> plaintext) => Data[key] = Encrypt(key, plaintext);

        public bool Remove(string key) => Data.TryRemove(key, out _);

        // A resolved value under a retired key is resolved again: dropping it makes the lookup a
        // miss here, and the collection then resolves the template. Removed only if it is still
        // the entry seen, so a value resolved meanwhile is kept.
        protected override bool TryEvictRetired(string name, KeyTrackingValue entry)
        {
            Data.TryRemove(new KeyValuePair<string, KeyTrackingValue>(name, entry));
            return true;
        }

        public void Clear() => Data.Clear();
    }
}
