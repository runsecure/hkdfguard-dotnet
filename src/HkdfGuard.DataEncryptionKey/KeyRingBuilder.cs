using HkdfGuard.Abstractions;
using HkdfGuard.DataEncryptionKey.FormatProvider;
using HkdfGuard.Diagnostics;
using Microsoft.Extensions.Logging;

namespace HkdfGuard.DataEncryptionKey;

/// <summary>
/// Builds a KeyRing from key files and/or ephemeral keys, suitable for registering as a singleton in
/// a DI container at startup. Every key's ICryptoProvider comes from the ICryptoProviderFactory:
/// OpenKeyFileAsync once per key file, with the service name and the file's full path, and
/// CreateEphemeral once per ephemeral version. Only the native library reads key files: this class
/// passes each path through Path.GetFullPath and does nothing else with it. Every provider is
/// wrapped in a DataEncryptionKey owned by the ring.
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
/// </summary>
public sealed class KeyRingBuilder
{
    private readonly SortedDictionary<int, string> _keyFiles = [];
    private readonly List<int> _ephemeralVersions = [];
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

    /// <summary>The service whose KEK the ring's key files are wrapped under; required with any key file.</summary>
    public string? ServiceName { get; private set; }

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
    public KeyRingBuilder WithKeyFile(int version, string pathToFile)
    {
        _keyFiles.Add(version, pathToFile);
        return this;
    }

    /// <summary>
    /// Registers a version whose DEK is generated fresh at Build time (via
    /// ICryptoProviderFactory.CreateEphemeral) and never written to or read from disk - it lives
    /// only as long as the built KeyRing. The highest version registered across every
    /// WithKeyFile/WithEphemeralKey call intrinsically becomes the built KeyRing's CurrentVersion.
    /// </summary>
    /// <param name="version">The KeyRing version to register this key under</param>
    public KeyRingBuilder WithEphemeralKey(int version)
    {
        _ephemeralVersions.Add(version);
        return this;
    }

    /// <summary>
    /// Opens each registered key file and mints each registered ephemeral key through the
    /// factory, and returns a populated KeyRing.
    /// </summary>
    /// <param name="cancellationToken">Checked before anything is created, and cancels opening key
    /// files; anything already created is disposed.</param>
    /// <exception cref="InvalidOperationException">No crypto provider factory, or no key files/ephemeral
    /// keys were configured; a key file is registered without a service name; one key file is
    /// registered at two versions; or ephemeral key rotation is on and a key file is registered
    /// above every ephemeral version</exception>
    public async Task<KeyRing> BuildAsync(CancellationToken cancellationToken = default)
    {
        if (_cryptoProviderFactory is null)
            throw new InvalidOperationException("A crypto provider factory is required - call WithCryptoProviderFactory first.");

        if (_keyFiles.Count == 0 && _ephemeralVersions.Count == 0)
            throw new InvalidOperationException("At least one key file or ephemeral key is required - call WithKeyFile or WithEphemeralKey first.");

        if (_keyFiles.Count > 0 && ServiceName is null)
            throw new InvalidOperationException("A service name is required with key files - call WithServiceName first.");

        // Path.GetFullPath works on the string alone; nothing else is done with the path. One DEK
        // under two version numbers would be one key counted twice, so the same file at two
        // versions is refused.
        var keyFiles = new List<(int Version, string FullPath)>(_keyFiles.Count);
        var versionsByPath = new Dictionary<string, int>(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);
        foreach (var (version, path) in _keyFiles)
        {
            var fullPath = Path.GetFullPath(path);
            if (!versionsByPath.TryAdd(fullPath, version))
                throw new InvalidOperationException(
                    $"Key file '{fullPath}' is registered at versions {versionsByPath[fullPath]} and {version}; each key file holds one DEK and belongs at one version.");
            keyFiles.Add((version, fullPath));
        }

        // Each rotation adds its key at CurrentVersion + 1: with a key file above every ephemeral
        // version, the first one would take over from the key file, and everything encrypted after
        // that would be lost on restart. Checked before any key file is opened.
        if (_ephemeralVersions.Count > 0 && EphemeralKeyRotationInterval is not null && _keyFiles.Count > 0)
        {
            var highestKeyFile = _keyFiles.Keys.Last();
            if (highestKeyFile > _ephemeralVersions.Max())
                throw new InvalidOperationException(
                    $"Key file version {highestKeyFile} is above every ephemeral version, so the first scheduled rotation would replace it as the current version and new values would be encrypted under a key that does not survive a restart. Register the ephemeral key at a version above every key file, or call WithoutEphemeralKeyRotation.");
        }

        // A build cancelled before it starts creates nothing - even a ring of managed ephemeral
        // keys alone, whose creation never looks at the token.
        cancellationToken.ThrowIfCancellationRequested();

        // If anything fails partway (a key file that won't open, a duplicate version), dispose
        // every provider created so far.
        var factory = _cryptoProviderFactory;
        var ring = new KeyRing(_formatProvider);
        try
        {
            foreach (var (version, fullPath) in keyFiles)
            {
                var provider = await factory
                    .OpenKeyFileAsync(ServiceName!, fullPath, DefaultAlgorithm, cancellationToken)
                    .ConfigureAwait(false);
                await AddOwnedAsync(ring, version, provider).ConfigureAwait(false);
            }

            foreach (var version in _ephemeralVersions)
                await AddOwnedAsync(ring, version, factory.CreateEphemeral(DefaultAlgorithm)).ConfigureAwait(false);

            if (_ephemeralVersions.Count > 0 && EphemeralKeyRotationInterval is { } interval)
            {
                // Each rotation creates its key exactly as an ephemeral version above was created.
                ring.ConfigureEphemeralKeyRetention(EphemeralKeyRetention, _ephemeralVersions);
                ring.StartEphemeralKeyRotation(interval,
                    _ => ValueTask.FromResult<IDataEncryptionKey>(new DataEncryptionKey(factory.CreateEphemeral(DefaultAlgorithm))),
                    _logger);
            }

            return ring;
        }
        catch
        {
            await ring.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    // Until per-key algorithms arrive, every key is AES-256-GCM, as every key has been until now.
    private const AeadAlgorithm DefaultAlgorithm = AeadAlgorithm.Aes256Gcm;

    private static async Task AddOwnedAsync(KeyRing ring, int version, ICryptoProvider provider)
    {
        var key = new DataEncryptionKey(provider);
        try
        {
            ring.Add(version, key);
        }
        catch
        {
            await key.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }
}
