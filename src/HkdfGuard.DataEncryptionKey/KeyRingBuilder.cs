using HkdfGuard.Abstractions;
using HkdfGuard.DataEncryptionKey.FormatProvider;
using HkdfGuard.Diagnostics;
using Microsoft.Extensions.Logging;

namespace HkdfGuard.DataEncryptionKey;

/// <summary>
/// Builds a KeyRing from key files and/or ephemeral keys, suitable for registering as a singleton in
/// a DI container at startup. Every key's ICryptoProvider comes from the ICryptoProviderFactory:
/// OpenKeyFileAsync once per key file, with the service name and the file's full path, and once per
/// ephemeral version CreateEphemeral - or CreateNativeEphemeralAsync, with
/// <see cref="EphemeralKeyStorage.Native"/>. Only the native library reads key files: this class
/// passes each path through Path.GetFullPath and does nothing else with it. Every provider is
/// wrapped in a DataEncryptionKey owned by the ring.
/// <para>
/// Each key has one algorithm (spec D7): the ring's default (<see cref="WithAlgorithm"/>,
/// AES-256-GCM unless set) or the one given for it to WithKeyFile or WithEphemeralKey. A value's key
/// version therefore decides its algorithm; switching algorithms means a new version.
/// </para>
/// <para>
/// Key files are rotated by deployment, not here: each release brings its own freshly generated
/// key files, at higher versions. Ephemeral keys are rotated here: a ring with any ephemeral key
/// adds a fresh one as its new current version every <see cref="EphemeralKeyRotationInterval"/>
/// (24 hours unless configured otherwise). Because a rotation adds its key above the current
/// version, a rotating ring must have its highest ephemeral version above every key file - Build
/// refuses a key file above every ephemeral version unless rotation is turned off. How long a key
/// file may encrypt is the native policy's to say ([payloads] encrypt_max_age_seconds), measured
/// from the DEK's authenticated creation time.
/// </para>
/// <para>
/// An ephemeral key that can no longer encrypt (its budget, or the native policy's age limit) makes
/// the ring rotate early, with or without scheduled rotation; see KeyRing.
/// </para>
/// </summary>
public sealed class KeyRingBuilder
{
    private readonly SortedDictionary<int, (string Path, AeadAlgorithm? Algorithm)> _keyFiles = [];
    private readonly List<(int Version, AeadAlgorithm? Algorithm)> _ephemeralKeys = [];
    private ICryptoProviderFactory? _cryptoProviderFactory;
    private IEncryptedFormatProvider _formatProvider = new DefaultFormatProvider();
    private ILogger<KeyRing>? _logger;

    /// <summary>How often a ring with ephemeral keys adds a fresh one as its current version, unless configured otherwise.</summary>
    public static readonly TimeSpan DefaultEphemeralKeyRotationInterval = TimeSpan.FromHours(24);

    /// <summary>
    /// Shortest rotation interval <see cref="WithEphemeralKeyRotation"/> accepts. A native
    /// ephemeral key is generated through the KEK and holds a native session, so rotating faster
    /// than this buys no security and only loads the KEK.
    /// </summary>
    public static readonly TimeSpan MinEphemeralKeyRotationInterval = TimeSpan.FromHours(1);

    /// <summary>Longest rotation interval <see cref="WithEphemeralKeyRotation"/> accepts - the longest period a timer supports, about 49.7 days.</summary>
    public static readonly TimeSpan MaxEphemeralKeyRotationInterval = TimeSpan.FromMilliseconds(uint.MaxValue - 1);

    /// <summary>
    /// How long a superseded ephemeral key stays in the ring for decryption, unless configured
    /// otherwise: values encrypted under it remain readable for at least this long after a rotation
    /// replaced it, then it is disposed (zeroing its DEK) and removed.
    /// </summary>
    public static readonly TimeSpan DefaultEphemeralKeyRetention = TimeSpan.FromHours(24);

    /// <summary>Shortest retention <see cref="WithEphemeralKeyRetention"/> accepts.</summary>
    public static readonly TimeSpan MinEphemeralKeyRetention = TimeSpan.FromMinutes(1);

    /// <summary>
    /// The service whose KEK the ring's key files (and native ephemeral keys) are wrapped under;
    /// required with any key file, and with native ephemeral keys.
    /// </summary>
    public string? ServiceName { get; private set; }

    /// <summary>
    /// The ring's default algorithm: every key registered without one of its own uses it.
    /// <see cref="AeadAlgorithm.Aes256Gcm"/> unless <see cref="WithAlgorithm"/> sets another.
    /// </summary>
    public AeadAlgorithm Algorithm { get; private set; } = AeadAlgorithm.Aes256Gcm;

    /// <summary>
    /// Where the ring's ephemeral keys live: <see cref="EphemeralKeyStorage.Managed"/> (the
    /// default) or <see cref="EphemeralKeyStorage.Native"/>. Applies to every ephemeral version,
    /// those registered and those rotation creates.
    /// </summary>
    public EphemeralKeyStorage EphemeralKeyStorage { get; private set; } = EphemeralKeyStorage.Managed;

    /// <summary>
    /// Sets the ring's default algorithm, used by every key registered without one of its own.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">algorithm is not an <see cref="AeadAlgorithm"/></exception>
    public KeyRingBuilder WithAlgorithm(AeadAlgorithm algorithm)
    {
        ThrowIfUnknown(algorithm, nameof(algorithm));
        Algorithm = algorithm;
        return this;
    }

    /// <summary>
    /// Sets where the ring's ephemeral keys live. <see cref="EphemeralKeyStorage.Managed"/>: a
    /// random DEK in pinned managed memory, protected only by the process's memory.
    /// <see cref="EphemeralKeyStorage.Native"/>: a DEK the native library generates and wraps under
    /// the service's KEK, which never enters managed memory; it needs <see cref="WithServiceName"/>,
    /// a factory that supports it, and a KEK for the service on the host. There is no fallback from
    /// one to the other.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">storage is not an <see cref="EphemeralKeyStorage"/></exception>
    public KeyRingBuilder WithEphemeralKeyStorage(EphemeralKeyStorage storage)
    {
        if (!Enum.IsDefined(storage))
            throw new ArgumentOutOfRangeException(nameof(storage), storage, "Not an EphemeralKeyStorage.");

        EphemeralKeyStorage = storage;
        return this;
    }

    private static void ThrowIfUnknown(AeadAlgorithm algorithm, string paramName)
    {
        if (!Enum.IsDefined(algorithm))
            throw new ArgumentOutOfRangeException(paramName, algorithm, "Not an AeadAlgorithm.");
    }

    /// <summary>
    /// How often the built ring adds a fresh ephemeral key as its new current version. Defaults to
    /// <see cref="DefaultEphemeralKeyRotationInterval"/>; null only after an explicit
    /// <see cref="WithoutEphemeralKeyRotation"/>. Applies only to a ring with at least one ephemeral
    /// key: a ring of key files alone never rotates, so its key-file version stays current. While
    /// set, Build refuses a ring whose highest key file is above every ephemeral version.
    /// </summary>
    public TimeSpan? EphemeralKeyRotationInterval { get; private set; } = DefaultEphemeralKeyRotationInterval;

    /// <summary>
    /// How long a superseded ephemeral key stays registered for decryption after a rotation
    /// replaces it, before the ring disposes and removes it. Defaults to
    /// <see cref="DefaultEphemeralKeyRetention"/>. Only a ring that rotates ever supersedes a key,
    /// so this has no effect without rotation.
    /// </summary>
    public TimeSpan EphemeralKeyRetention { get; private set; } = DefaultEphemeralKeyRetention;

    /// <summary>
    /// Sets how often the built ring rotates its ephemeral encryption key: each interval it
    /// generates a fresh ephemeral key and adds it at CurrentVersion + 1, so every later Encrypt
    /// uses it. Earlier keys stay registered for <see cref="EphemeralKeyRetention"/>, so what they
    /// encrypted still decrypts for that long. The first rotation would supersede a key file above
    /// every ephemeral version, so Build refuses that layout while rotation is on.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">interval is outside
    /// <see cref="MinEphemeralKeyRotationInterval"/>-<see cref="MaxEphemeralKeyRotationInterval"/></exception>
    public KeyRingBuilder WithEphemeralKeyRotation(TimeSpan interval)
    {
        if (interval < MinEphemeralKeyRotationInterval || interval > MaxEphemeralKeyRotationInterval)
            throw new ArgumentOutOfRangeException(nameof(interval), interval,
                $"The ephemeral key rotation interval must be between {MinEphemeralKeyRotationInterval} and {MaxEphemeralKeyRotationInterval}.");

        EphemeralKeyRotationInterval = interval;
        return this;
    }

    /// <summary>
    /// Turns scheduled ephemeral key rotation off: the ephemeral key built at startup stays current
    /// until the process restarts. Required for a ring whose highest key file is above every
    /// ephemeral version. A later <see cref="WithEphemeralKeyRotation"/> call replaces this.
    /// </summary>
    public KeyRingBuilder WithoutEphemeralKeyRotation()
    {
        EphemeralKeyRotationInterval = null;
        return this;
    }

    // Tests only: any positive interval, so rotation can be observed in milliseconds.
    internal KeyRingBuilder WithEphemeralKeyRotationForTesting(TimeSpan interval)
    {
        EphemeralKeyRotationInterval = interval;
        return this;
    }

    /// <summary>
    /// Sets how long a superseded ephemeral key stays registered for decryption after a rotation
    /// replaces it. Once that long has passed - checked at the next rotation - the key is disposed,
    /// zeroing its DEK, and removed: a value encrypted under it then fails with
    /// KeyNotFoundException. Keys read from key files are never retired. Not calling this keeps
    /// <see cref="DefaultEphemeralKeyRetention"/>.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">retention is below <see cref="MinEphemeralKeyRetention"/></exception>
    public KeyRingBuilder WithEphemeralKeyRetention(TimeSpan retention)
    {
        if (retention < MinEphemeralKeyRetention)
            throw new ArgumentOutOfRangeException(nameof(retention), retention,
                $"The ephemeral key retention must be at least {MinEphemeralKeyRetention}.");

        EphemeralKeyRetention = retention;
        return this;
    }

    // Tests only: any positive retention, so retirement can be observed in milliseconds.
    internal KeyRingBuilder WithEphemeralKeyRetentionForTesting(TimeSpan retention)
    {
        EphemeralKeyRetention = retention;
        return this;
    }

    /// <summary>
    /// Receives an informational entry for every ephemeral key rotation and retirement, and an
    /// error for every failed one. Optional.
    /// </summary>
    public KeyRingBuilder WithLogger(ILogger<KeyRing>? logger)
    {
        _logger = logger;
        return this;
    }

    /// <summary>
    /// The service name identifying this ring's KEK to the native library: 1-128 ASCII letters,
    /// digits or '.', not starting with '.' and without ".." (see ServiceNames). Required when any
    /// key file is registered.
    /// </summary>
    /// <exception cref="ArgumentNullException">serviceName is null</exception>
    /// <exception cref="ArgumentException">serviceName breaks a ServiceNames rule</exception>
    public KeyRingBuilder WithServiceName(string serviceName)
    {
        ServiceNames.ThrowIfInvalid(serviceName, nameof(serviceName));
        ServiceName = serviceName;
        return this;
    }

    /// <summary>
    /// Supplies the ICryptoProviderFactory Build uses to create each key's ICryptoProvider -
    /// OpenKeyFileAsync once per key file, CreateEphemeral once per ephemeral version: HkdfGuard.Native's
    /// NativeCryptoProviderFactory, or ManagedCryptoProviderFactory for a ring of ephemeral keys alone.
    /// </summary>
    public KeyRingBuilder WithCryptoProviderFactory(ICryptoProviderFactory cryptoProviderFactory)
    {
        _cryptoProviderFactory = cryptoProviderFactory;
        return this;
    }

    /// <summary>
    /// Overrides the IEncryptedFormatProvider the built KeyRing uses for CreateProtector.
    /// Defaults to DefaultFormatProvider.
    /// </summary>
    public KeyRingBuilder WithFormatProvider(IEncryptedFormatProvider formatProvider)
    {
        _formatProvider = formatProvider;
        return this;
    }

    /// <summary>
    /// Registers a version whose DEK the native library opens from pathToFile when Build runs. The
    /// highest version registered across every WithKeyFile/WithEphemeralKey call intrinsically
    /// becomes the built KeyRing's CurrentVersion. The path is passed through Path.GetFullPath and
    /// handed to the factory; .NET never reads the file.
    /// </summary>
    /// <param name="version">The KeyRing version to register this key under</param>
    /// <param name="pathToFile">Path to this version's key file</param>
    /// <param name="algorithm">The key's algorithm; null takes the ring's default (<see cref="Algorithm"/>).
    /// Every value under this version is encrypted and decrypted with it.</param>
    /// <exception cref="ArgumentOutOfRangeException">algorithm is not an <see cref="AeadAlgorithm"/></exception>
    public KeyRingBuilder WithKeyFile(int version, string pathToFile, AeadAlgorithm? algorithm = null)
    {
        if (algorithm is { } given)
            ThrowIfUnknown(given, nameof(algorithm));
        _keyFiles.Add(version, (pathToFile, algorithm));
        return this;
    }

    /// <summary>
    /// Registers a version whose DEK is generated fresh at Build time (see
    /// <see cref="WithEphemeralKeyStorage"/>) and never written to or read from disk - it lives
    /// only as long as the built KeyRing. The highest version registered across every
    /// WithKeyFile/WithEphemeralKey call intrinsically becomes the built KeyRing's CurrentVersion.
    /// </summary>
    /// <param name="version">The KeyRing version to register this key under</param>
    /// <param name="algorithm">The key's algorithm; null takes the ring's default (<see cref="Algorithm"/>).
    /// A rotation that replaces this version keeps it.</param>
    /// <exception cref="ArgumentOutOfRangeException">algorithm is not an <see cref="AeadAlgorithm"/></exception>
    public KeyRingBuilder WithEphemeralKey(int version, AeadAlgorithm? algorithm = null)
    {
        if (algorithm is { } given)
            ThrowIfUnknown(given, nameof(algorithm));
        _ephemeralKeys.Add((version, algorithm));
        return this;
    }

    /// <summary>
    /// Opens each registered key file and mints each registered ephemeral key through the
    /// factory, and returns a populated KeyRing.
    /// </summary>
    /// <param name="cancellationToken">Checked before anything is created, and cancels opening key
    /// files; anything already created is disposed.</param>
    /// <exception cref="InvalidOperationException">No crypto provider factory, or no key files/ephemeral
    /// keys were configured; a key file or native ephemeral key is registered without a service
    /// name; one key file is registered at two versions; or ephemeral key rotation is on and a key
    /// file is registered above every ephemeral version</exception>
    /// <exception cref="PlatformNotSupportedException">The factory can't create the keys asked for:
    /// a key file or a native ephemeral key from a factory without a native library</exception>
    public async Task<KeyRing> BuildAsync(CancellationToken cancellationToken = default)
    {
        if (_cryptoProviderFactory is null)
            throw new InvalidOperationException("A crypto provider factory is required - call WithCryptoProviderFactory first.");

        if (_keyFiles.Count == 0 && _ephemeralKeys.Count == 0)
            throw new InvalidOperationException("At least one key file or ephemeral key is required - call WithKeyFile or WithEphemeralKey first.");

        if (_keyFiles.Count > 0 && ServiceName is null)
            throw new InvalidOperationException("A service name is required with key files - call WithServiceName first.");

        var nativeEphemeral = EphemeralKeyStorage == EphemeralKeyStorage.Native;
        if (nativeEphemeral && _ephemeralKeys.Count > 0 && ServiceName is null)
            throw new InvalidOperationException("A service name is required with native ephemeral keys - call WithServiceName first.");

        // Path.GetFullPath works on the string alone; nothing else is done with the path. One DEK
        // under two version numbers would be one key counted twice, so the same file at two
        // versions is refused. This catches a configuration mistake, by the full path as given: it
        // can't see that a hard link, a copy, or (on macOS) another case names the same DEK, since
        // only the native library looks at key files. Symbolic links the native library refuses.
        var keyFiles = new List<(int Version, string FullPath, AeadAlgorithm Algorithm)>(_keyFiles.Count);
        var versionsByPath = new Dictionary<string, int>(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
        foreach (var (version, (path, algorithm)) in _keyFiles)
        {
            var fullPath = Path.GetFullPath(path);
            if (!versionsByPath.TryAdd(fullPath, version))
                throw new InvalidOperationException(
                    $"Key file '{fullPath}' is registered at versions {versionsByPath[fullPath]} and {version}; each key file holds one DEK and belongs at one version.");
            keyFiles.Add((version, fullPath, algorithm ?? Algorithm));
        }

        // Each rotation adds its key at CurrentVersion + 1: with a key file above every ephemeral
        // version, the first one would take over from the key file, and everything encrypted after
        // that would be lost on restart. Checked before any key file is opened.
        if (_ephemeralKeys.Count > 0 && EphemeralKeyRotationInterval is not null && _keyFiles.Count > 0)
        {
            var highestKeyFile = _keyFiles.Keys.Last();
            if (highestKeyFile > _ephemeralKeys.Max(k => k.Version))
                throw new InvalidOperationException(
                    $"Key file version {highestKeyFile} is above every ephemeral version, so the first scheduled rotation would replace it as the current version and new values would be encrypted under a key that does not survive a restart. Register the ephemeral key at a version above every key file, or call WithoutEphemeralKeyRotation.");
        }

        // A build cancelled before it starts creates nothing - even a ring of managed ephemeral
        // keys alone, whose creation never looks at the token.
        cancellationToken.ThrowIfCancellationRequested();

        // If anything fails partway (a key file that won't open, a duplicate version), dispose
        // every provider created so far.
        var factory = _cryptoProviderFactory;
        var serviceName = ServiceName;
        var ring = new KeyRing(_formatProvider);
        try
        {
            foreach (var (version, fullPath, algorithm) in keyFiles)
            {
                var provider = await factory
                    .OpenKeyFileAsync(serviceName!, fullPath, algorithm, cancellationToken)
                    .ConfigureAwait(false);
                await AddOwnedAsync(ring, version, provider).ConfigureAwait(false);
            }

            if (_ephemeralKeys.Count == 0)
                return ring;

            // Every ephemeral key, at Build and at each rotation, is made here.
            async ValueTask<IDataEncryptionKey> CreateEphemeralKeyAsync(AeadAlgorithm algorithm, CancellationToken token)
                => new DataEncryptionKey(nativeEphemeral
                    ? await factory.CreateNativeEphemeralAsync(serviceName!, algorithm, token).ConfigureAwait(false)
                    : factory.CreateEphemeral(algorithm));

            ring.ConfigureEphemeralKeyCreation(CreateEphemeralKeyAsync, _logger);
            foreach (var (version, algorithm) in _ephemeralKeys)
            {
                var key = await CreateEphemeralKeyAsync(algorithm ?? Algorithm, cancellationToken).ConfigureAwait(false);
                await AddOwnedAsync(ring, version, key).ConfigureAwait(false);
                ring.TrackEphemeralKey(version, key);
            }

            // Retention applies with or without the schedule: an early rotation supersedes keys too.
            ring.ConfigureEphemeralKeyRetention(EphemeralKeyRetention, _ephemeralKeys.Select(k => k.Version));
            if (EphemeralKeyRotationInterval is { } interval)
                ring.StartEphemeralKeyRotation(interval);

            return ring;
        }
        catch
        {
            await ring.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private static Task AddOwnedAsync(KeyRing ring, int version, ICryptoProvider provider)
        => AddOwnedAsync(ring, version, new DataEncryptionKey(provider));

    private static async Task AddOwnedAsync(KeyRing ring, int version, IDataEncryptionKey key)
    {
        try
        {
            ring.Add(version, key);
        }
        catch
        {
            if (key is IAsyncDisposable disposable)
                await disposable.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }
}
