using System.Collections.Concurrent;
using System.Diagnostics;
using HkdfGuard.DataEncryptionKey.Protector;
using HkdfGuard.Abstractions;
using HkdfGuard.Diagnostics;
using Microsoft.Extensions.Logging;

namespace HkdfGuard.DataEncryptionKey;

/// <summary>
/// Tracks IDataEncryptionKey instances by version for highly concurrent workloads (thousands of
/// operations per second). Get is served straight off a ConcurrentDictionary, so the hot read
/// path never blocks - no telemetry on that path either, only on a Get miss, since that's the
/// exceptional case and startup overhead there is irrelevant. Add is serialized through a
/// SemaphoreSlim - key registration only happens at startup/rotation, not per-operation, so the
/// gate (and its telemetry) costs nothing where it matters and keeps the door open for an
/// async-loaded Add later (SemaphoreSlim supports WaitAsync; lock does not).
///
/// The ring tracks its own current version intrinsically: whichever registered version number is
/// highest becomes CurrentVersion, automatically, the moment it's Added - there is no separate
/// call to designate one, so it can never fall out of sync with what's actually registered.
///
/// The ring owns every key added to it: Dispose disposes each one that is IDisposable (e.g.
/// DataEncryptionKey, which in turn disposes its provider, zeroing a managed key).
///
/// A ring built with ephemeral keys also rotates its encryption key on a schedule (see
/// KeyRingBuilder.WithEphemeralKeyRotation): every interval it generates a fresh ephemeral key and
/// Adds it at CurrentVersion + 1, so it becomes current and every later Encrypt uses it. A
/// superseded ephemeral key stays registered for <see cref="EphemeralKeyRetention"/>, so values
/// encrypted under it still decrypt for that long; then the next rotation disposes it (zeroing its
/// DEK) and removes it, so a ring never accumulates keys
/// without bound. Keys read from key files are never retired. Dispose stops the rotation before
/// disposing any key.
///
/// A ring with ephemeral keys also rotates early: when an Encrypt on its current version fails
/// because that ephemeral key can no longer encrypt (EncryptionLimitReachedException - its budget,
/// or the native policy's encrypt_max_age_seconds), the ring starts one rotation on the thread
/// pool, exactly as the timer would. The failing call still throws; reports are merged, and early
/// rotations start at most once per <see cref="EarlyRotationMinimumGap"/>. This happens with
/// scheduled rotation turned off too, and the timer's cadence is not reset. Key files never
/// rotate early. A new key has the algorithm of the version it replaces.
/// </summary>
public sealed class KeyRing(IEncryptedFormatProvider formatProvider) : IKeyRing, IDisposable, IAsyncDisposable
{
    // A long, so the "no key yet" sentinel lies outside the int range: every int, including
    // int.MinValue, is a usable version. Read and written atomically through Volatile.
    private const long NoCurrentVersion = long.MinValue;

    private readonly ConcurrentDictionary<int, IDataEncryptionKey> _keysByVersion = new();
    private readonly SemaphoreSlim _addGate = new(1, 1);
    private long _currentVersion = NoCurrentVersion;
    private int _disposed;
    private CancellationTokenSource? _rotationCts;
    private Task? _rotationTask;

    // Ephemeral key creation, shared by the timer and early rotation; null on a ring without
    // ephemeral keys, which therefore never rotates.
    private Func<AeadAlgorithm, CancellationToken, ValueTask<IDataEncryptionKey>>? _createEphemeralKey;
    private ILogger? _rotationLogger;

    // Callbacks run when an added version becomes current (AddRotationCallback), held weakly.
    private readonly Lock _rotationCallbackLock = new();
    private readonly List<WeakReference<Action<int>>> _rotationCallbacks = [];

    // One rotation at a time, whatever started it: the retention state below is the rotation's alone.
    private readonly SemaphoreSlim _rotationGate = new(1, 1);

    // Early rotation: at most one in flight, at most one start per EarlyRotationMinimumGap, none
    // after Dispose has begun. Guarded by _earlyRotationLock.
    private readonly Lock _earlyRotationLock = new();
    private bool _rotationStopped;
    private Task? _earlyRotationTask;
    private long _lastEarlyRotationStart;
    private bool _earlyRotationStarted;

    internal const string ScheduleTrigger = "schedule";
    internal const string LimitTrigger = "limit";

    // Retention state. Only the single rotation loop (or a test driving one rotation at a time)
    // touches these after construction, so they need no synchronization of their own.
    private readonly HashSet<int> _ephemeralVersions = [];
    // Version -> the Stopwatch timestamp at which a rotation first saw it superseded. Monotonic,
    // so a wall-clock jump can neither retire a key early nor keep it forever.
    private readonly Dictionary<int, long> _supersededAt = [];

    /// <summary>
    /// How often this ring adds a fresh ephemeral key as its new current version; null when it
    /// doesn't rotate (no ephemeral keys, or rotation turned off).
    /// </summary>
    public TimeSpan? EphemeralKeyRotationInterval { get; private set; }

    /// <summary>
    /// How long a superseded ephemeral key stays registered before a rotation retires it; null on a
    /// ring without ephemeral keys, since only a rotation supersedes a key.
    /// </summary>
    public TimeSpan? EphemeralKeyRetention { get; private set; }

    /// <summary>
    /// The shortest time between the starts of two early rotations (one minute): a burst of refused
    /// encrypts starts one rotation, and a key that keeps failing doesn't load the KEK. Tests set it.
    /// </summary>
    internal TimeSpan EarlyRotationMinimumGap { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>
    /// Enables retirement: <paramref name="ephemeralVersions"/> are the versions eligible for it
    /// (every version a later rotation adds is too), and <paramref name="retention"/> is how long a
    /// superseded one is kept. Called once, by KeyRingBuilder.BuildAsync, before rotation starts.
    /// </summary>
    internal void ConfigureEphemeralKeyRetention(TimeSpan retention, IEnumerable<int> ephemeralVersions)
    {
        EphemeralKeyRetention = retention;
        foreach (var version in ephemeralVersions)
            _ephemeralVersions.Add(version);
    }

    /// <summary>
    /// Enables rotation, scheduled or early: <paramref name="createKey"/> makes each new ephemeral
    /// key, given the algorithm of the version it replaces. Called once, by KeyRingBuilder.BuildAsync,
    /// on a ring with ephemeral keys, before any of them is tracked.
    /// </summary>
    internal void ConfigureEphemeralKeyCreation(
        Func<AeadAlgorithm, CancellationToken, ValueTask<IDataEncryptionKey>> createKey, ILogger? logger)
    {
        _createEphemeralKey = createKey;
        _rotationLogger = logger;
        _rotationCts ??= new CancellationTokenSource();
    }

    /// <summary>
    /// Marks <paramref name="key"/>, registered at <paramref name="version"/>, as ephemeral: if an
    /// Encrypt under it is refused while it is current, the ring rotates early. Keys that aren't a
    /// DataEncryptionKey can't report, and are left alone.
    /// </summary>
    internal void TrackEphemeralKey(int version, IDataEncryptionKey key)
    {
        if (key is DataEncryptionKey dataEncryptionKey)
            dataEncryptionKey.EncryptionLimitReached = reason => ReportEncryptionLimitReached(version, reason);
    }

    /// <summary>
    /// Starts the scheduled rotation: every <paramref name="interval"/>, create a key and Add it at
    /// CurrentVersion + 1. Called once, by KeyRingBuilder.BuildAsync, after
    /// <see cref="ConfigureEphemeralKeyCreation"/>.
    /// </summary>
    internal void StartEphemeralKeyRotation(TimeSpan interval)
    {
        var createKey = _createEphemeralKey
            ?? throw new InvalidOperationException("Ephemeral key creation must be configured before rotation starts.");
        EphemeralKeyRotationInterval = interval;
        _rotationTask = RunEphemeralKeyRotationAsync(interval, createKey, _rotationLogger, _rotationCts!.Token);
    }

    // Tests only: starts the timer with a creator that ignores the algorithm.
    internal void StartEphemeralKeyRotation(TimeSpan interval,
        Func<CancellationToken, ValueTask<IDataEncryptionKey>> createKey, ILogger? logger)
    {
        ConfigureEphemeralKeyCreation((_, cancellationToken) => createKey(cancellationToken), logger);
        StartEphemeralKeyRotation(interval);
    }

    private async Task RunEphemeralKeyRotationAsync(TimeSpan interval,
        Func<AeadAlgorithm, CancellationToken, ValueTask<IDataEncryptionKey>> createKey, ILogger? logger,
        CancellationToken cancellationToken)
    {
        using var timer = new PeriodicTimer(interval);
        try
        {
            // ConfigureAwait(false) throughout: Dispose blocks on this task, so it must never need
            // the thread that built the ring.
            while (await timer.WaitForNextTickAsync(cancellationToken).ConfigureAwait(false))
                await RotateCoreAsync(createKey, logger, ScheduleTrigger, null, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception) when (cancellationToken.IsCancellationRequested)
        {
            // Dispose stopped the rotation. Swallow whatever an in-flight rotation threw on the way
            // out (a cancellation, or a key wrapper failing because it was cancelled) - faulting
            // this task would make Dispose throw.
        }
    }

    /// <summary>
    /// The current ephemeral key at <paramref name="version"/> refused an Encrypt. Starts one early
    /// rotation on the thread pool, unless one is running, one started less than
    /// <see cref="EarlyRotationMinimumGap"/> ago, the version is no longer current, or the ring is
    /// being disposed. Never blocks the caller and never throws.
    /// </summary>
    internal void ReportEncryptionLimitReached(int version, EncryptionLimitReachedException reason)
    {
        var createKey = _createEphemeralKey;
        if (createKey is null || Volatile.Read(ref _currentVersion) != version)
            return;

        lock (_earlyRotationLock)
        {
            if (_rotationStopped || _earlyRotationTask is { IsCompleted: false })
                return;

            var now = Stopwatch.GetTimestamp();
            if (_earlyRotationStarted && Stopwatch.GetElapsedTime(_lastEarlyRotationStart, now) < EarlyRotationMinimumGap)
                return;

            _earlyRotationStarted = true;
            _lastEarlyRotationStart = now;
            var logger = _rotationLogger;
            var cancellationToken = _rotationCts!.Token;
            _earlyRotationTask = Task.Run(() => RunEarlyRotationAsync(createKey, logger, version, reason, cancellationToken));
        }
    }

    private async Task RunEarlyRotationAsync(Func<AeadAlgorithm, CancellationToken, ValueTask<IDataEncryptionKey>> createKey,
        ILogger? logger, int version, EncryptionLimitReachedException reason, CancellationToken cancellationToken)
    {
        try
        {
            await RotateCoreAsync(createKey, logger, LimitTrigger, (version, reason), cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            // Dispose stopped it, or it failed and was logged already: nothing waits on this task
            // but Dispose, which must not throw for it.
        }
    }

    /// <summary>
    /// One scheduled rotation, with a creator that ignores the algorithm (tests drive rotation
    /// through this).
    /// </summary>
    internal Task<bool> RotateEphemeralKeyAsync(Func<CancellationToken, ValueTask<IDataEncryptionKey>> createKey,
        ILogger? logger, CancellationToken cancellationToken)
        => RotateCoreAsync((_, token) => createKey(token), logger, ScheduleTrigger, null, cancellationToken);

    /// <summary>
    /// One rotation: create a fresh key, with the algorithm of the current version, and Add it at
    /// CurrentVersion + 1, then retire every ephemeral key whose retention has run out. A failure -
    /// the KEK unavailable, the next version already taken, versions exhausted - is recorded and
    /// logged, the current key stays in use, and the next interval or report tries again. Rotations
    /// run one at a time. An early one (<paramref name="early"/> set) does nothing once its version
    /// is no longer current: a rotation that finished while it waited has already replaced it.
    /// </summary>
    /// <returns>True if a new key became current.</returns>
    private async Task<bool> RotateCoreAsync(Func<AeadAlgorithm, CancellationToken, ValueTask<IDataEncryptionKey>> createKey,
        ILogger? logger, string trigger, (int Version, EncryptionLimitReachedException Reason)? early,
        CancellationToken cancellationToken)
    {
        await _rotationGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (early is { } report && report.Version != CurrentVersion)
                return false;

            return await RotateUnderGateAsync(createKey, logger, trigger, early, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _rotationGate.Release();
        }
    }

    private async Task<bool> RotateUnderGateAsync(Func<AeadAlgorithm, CancellationToken, ValueTask<IDataEncryptionKey>> createKey,
        ILogger? logger, string trigger, (int Version, EncryptionLimitReachedException Reason)? early,
        CancellationToken cancellationToken)
    {
        // The application's telemetry listeners and logger are run quietly throughout: an exception
        // from one must never end the rotation loop, nor decide what happens to a key.
        var activity = StartActivityQuietly(ActivityNames.DataProtection.KeyRingRotateEphemeral);
        try
        {
            Quietly(() => activity?.SetTag(AttributeNames.Trigger, trigger));
            var current = CurrentVersion;
            if (early is { } report)
                Quietly(() => logger?.EphemeralKeyRotationStarted(current, report.Reason.Message));

            if (current == int.MaxValue)
            {
                var exhausted = new InvalidOperationException(
                    $"Version {int.MaxValue} is current, so there is no higher version to rotate to; the current key stays in use.");
                Quietly(() => ComponentTelemetry.RecordException(activity, exhausted));
                Quietly(() => logger?.EphemeralKeyRotationFailed(current, exhausted));
                return false;
            }

            // The algorithm belongs to the key (D7): a rotation keeps the one its version had.
            var algorithm = TryGet(current, out var currentKey) ? currentKey!.Algorithm : AeadAlgorithm.Aes256Gcm;
            IDataEncryptionKey? key = null;
            try
            {
                key = await createKey(algorithm, cancellationToken).ConfigureAwait(false);
                Add(current + 1, key);
            }
            catch (Exception ex)
            {
                // Not added, so not owned by the ring: release its revealed key here, on every path.
                // A failure to release it is reported with the rotation's own, and no more stops
                // the loop than that does.
                var failure = ex;
                try
                {
                    if (key is IAsyncDisposable asyncDisposable)
                        await asyncDisposable.DisposeAsync().ConfigureAwait(false);
                }
                catch (Exception disposeFailure)
                {
                    failure = new AggregateException(ex, disposeFailure);
                }

                if (cancellationToken.IsCancellationRequested)
                    throw;

                Quietly(() => ComponentTelemetry.RecordException(activity, failure));
                Quietly(() => logger?.EphemeralKeyRotationFailed(current, failure));
                return false;
            }

            // Added: the ring owns the key and it is current. Nothing below may release it - only
            // creating and adding it are inside the try above, so a logger that throws here can't
            // dispose the key every Encrypt now uses.
            _ephemeralVersions.Add(current + 1);
            TrackEphemeralKey(current + 1, key);
            Quietly(() => activity?.SetTag(AttributeNames.KeyVersion, current + 1));
            Quietly(() => logger?.EphemeralKeyRotated(current + 1));

            await RetireSupersededEphemeralKeysAsync(Stopwatch.GetTimestamp(), logger, cancellationToken).ConfigureAwait(false);
            return true;
        }
        finally
        {
            StopActivityQuietly(activity);
        }
    }

    // Stops an activity StartActivityQuietly started. If a telemetry listener throws from it,
    // Activity.Current is moved on as stopping would have: the listeners run first, so the stopped
    // activity would otherwise stay current and parent whatever starts next.
    private static void StopActivityQuietly(Activity? activity)
    {
        if (activity is null)
            return;

        try
        {
            activity.Dispose();
        }
        catch
        {
            Activity.Current = activity.Parent;
        }
    }

    // Runs code the application supplies (its logger, telemetry) so that an exception from it can
    // never stop the rotation loop or decide what happens to a key.
    private static void Quietly(Action action)
    {
        try
        {
            action();
        }
        catch
        {
            // Deliberately ignored: see above.
        }
    }

    // Starts an activity, or returns null - as when nothing is listening - if a telemetry listener
    // throws from it. Activity.Current is put back in that case: the activity that failed to start
    // had already made itself current, and would otherwise parent everything started after it.
    private static Activity? StartActivityQuietly(string name)
    {
        var current = Activity.Current;
        try
        {
            return HkdfGuardTelemetry.DataProtection.ActivitySource.StartActivity(name);
        }
        catch
        {
            Activity.Current = current;
            return null;
        }
    }

    /// <summary>
    /// Retires every ephemeral key that stopped being current at least <see cref="EphemeralKeyRetention"/>
    /// ago: removes it from the ring, so Get/TryGet no longer find it, and disposes it, zeroing its
    /// DEK. An ephemeral key is first seen as superseded by the
    /// rotation that follows the one replacing it, so it is kept for at least the retention - never
    /// less. Does nothing on a ring without retention configured. Key-file versions are never
    /// touched.
    /// </summary>
    /// <param name="now">The current Stopwatch timestamp; a parameter so tests can move time.</param>
    internal async Task RetireSupersededEphemeralKeysAsync(long now, ILogger? logger, CancellationToken cancellationToken)
    {
        if (EphemeralKeyRetention is not { } retention)
            return;

        var current = CurrentVersion;
        foreach (var version in _ephemeralVersions)
        {
            if (version != current && !_supersededAt.ContainsKey(version))
                _supersededAt[version] = now;
        }

        foreach (var (version, supersededAt) in _supersededAt.ToArray())
        {
            if (version == current || Stopwatch.GetElapsedTime(supersededAt, now) < retention)
                continue;

            _supersededAt.Remove(version);
            _ephemeralVersions.Remove(version);
            if (!_keysByVersion.TryRemove(version, out var key))
                continue;

            try
            {
                if (key is IAsyncDisposable asyncDisposable)
                    await asyncDisposable.DisposeAsync().ConfigureAwait(false);
                else
                    (key as IDisposable)?.Dispose();
            }
            catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
            {
                // Already out of the ring; a failure to release it must not stop the rotation loop.
                Quietly(() => logger?.EphemeralKeyRetirementFailed(version, ex));
                continue;
            }

            Quietly(() => logger?.EphemeralKeyRetired(version));
        }
    }

    // Stops the rotation loop and any early rotation, and waits for one in flight, before any key
    // is disposed - so a key can't be added to a ring that is being torn down.
    private async ValueTask StopEphemeralKeyRotationAsync()
    {
        Task? early;
        lock (_earlyRotationLock)
        {
            _rotationStopped = true;
            early = _earlyRotationTask;
        }

        if (_rotationCts is null)
            return;

        await _rotationCts.CancelAsync().ConfigureAwait(false);
        if (_rotationTask is not null)
            await _rotationTask.ConfigureAwait(false);
        if (early is not null)
            await early.ConfigureAwait(false);
        _rotationCts.Dispose();
    }

    /// <summary>
    /// The highest version registered so far - what Encrypt-side operations (e.g.
    /// DataProtector.Encrypt) protect new data with.
    /// </summary>
    /// <exception cref="InvalidOperationException">No key has been added yet</exception>
    public int CurrentVersion
    {
        get
        {
            var current = Volatile.Read(ref _currentVersion);
            return current == NoCurrentVersion ? throw new InvalidOperationException("No current version has been set. Add a key first.") : (int)current;
        }
    }

    /// <summary>
    /// Registers a key for the given version. If version is higher than every version registered
    /// so far, it intrinsically becomes the new CurrentVersion. On success the ring takes
    /// ownership of <paramref name="key"/>; if Add throws, ownership stays with the caller.
    /// </summary>
    /// <param name="version">The key version to register</param>
    /// <param name="key">The IDataEncryptionKey for this version</param>
    /// <exception cref="ArgumentException">A key for this version is already registered</exception>
    /// <exception cref="ObjectDisposedException">The ring has been disposed</exception>
    public void Add(int version, IDataEncryptionKey key)
    {
        // Telemetry runs the application's listeners, so it is run quietly. Add throwing means the
        // caller still owns the key and will dispose it; an exception from a listener after the key
        // was registered would have it dispose a key the ring holds - and may be encrypting with.
        var activity = StartActivityQuietly(ActivityNames.DataProtection.KeyRingAdd);
        var superseded = false;
        try
        {
            _addGate.Wait();
            try
            {
                if (!_keysByVersion.TryAdd(version, key))
                    throw new ArgumentException($"A key for version {version} is already registered.", nameof(version));

                var current = Volatile.Read(ref _currentVersion);
                var becameCurrent = current == NoCurrentVersion || version > current;
                if (becameCurrent)
                    Volatile.Write(ref _currentVersion, version);
                superseded = becameCurrent && current != NoCurrentVersion;

                if (HkdfGuardTelemetry.DataProtection.EnableSensitiveLogging)
                    Quietly(() => HkdfGuardTelemetry.DataProtection.LogSensitiveOperation(activity, ActivityNames.DataProtection.KeyRingAdd,
                        (AttributeNames.KeyVersion, version), (AttributeNames.KeyRingBecameCurrent, becameCurrent)));
            }
            catch (Exception ex)
            {
                Quietly(() => ComponentTelemetry.RecordException(activity, ex));
                throw;
            }
            finally
            {
                _addGate.Release();
            }

            // Outside the gate, so a callback can use the ring. A rotation retires keys only after
            // its Add returns, so every callback has finished by then.
            if (superseded)
                NotifyRotated(version);
        }
        finally
        {
            StopActivityQuietly(activity);
        }
    }

    /// <inheritdoc/>
    /// <exception cref="ArgumentNullException">onRotated is null</exception>
    public void AddRotationCallback(Action<int> onRotated)
    {
        ArgumentNullException.ThrowIfNull(onRotated);
        lock (_rotationCallbackLock)
            _rotationCallbacks.Add(new WeakReference<Action<int>>(onRotated));
    }

    // Runs every live rotation callback, quietly, dropping those whose owner has been collected.
    private void NotifyRotated(int version)
    {
        List<Action<int>> live = [];
        lock (_rotationCallbackLock)
        {
            _rotationCallbacks.RemoveAll(callback =>
            {
                if (!callback.TryGetTarget(out var target))
                    return true;
                live.Add(target);
                return false;
            });
        }

        foreach (var callback in live)
            Quietly(() => callback(version));
    }

    /// <summary>
    /// Retrieves the key registered for the given version
    /// </summary>
    /// <param name="version">The key version to retrieve</param>
    /// <returns>The registered IDataEncryptionKey</returns>
    /// <exception cref="KeyNotFoundException">No key is registered for this version: it was never
    /// added, or it was a superseded ephemeral key whose retention ran out and has been retired</exception>
    public IDataEncryptionKey Get(int version)
    {
        if (_keysByVersion.TryGetValue(version, out var key))
            return key;

        var notFound = new KeyNotFoundException($"No key is registered for version {version}.");
        using var activity = HkdfGuardTelemetry.DataProtection.ActivitySource.StartActivity(ActivityNames.DataProtection.KeyRingGet);
        ComponentTelemetry.RecordException(activity, notFound);
        throw notFound;
    }

    /// <summary>
    /// Attempts to retrieve the key registered for the given version without throwing - for the
    /// high-frequency hot path, where exception overhead (and telemetry) on a routine miss is
    /// unacceptable.
    /// </summary>
    /// <param name="version">The key version to retrieve</param>
    /// <param name="key">The registered IDataEncryptionKey, if found</param>
    /// <returns>True if a key was registered for this version</returns>
    public bool TryGet(int version, out IDataEncryptionKey? key)
        => _keysByVersion.TryGetValue(version, out key);

    /// <summary>
    /// Retrieves CurrentVersion together with its IDataEncryptionKey atomically - what
    /// Encrypt-side operations (e.g. DataProtector.Encrypt) resolve fresh on every call, so they
    /// always reflect the latest rotation rather than a version captured once at construction.
    /// </summary>
    /// <returns>The current version and its registered IDataEncryptionKey</returns>
    /// <exception cref="InvalidOperationException">No key has been added yet</exception>
    public (int Version, IDataEncryptionKey Key) GetCurrent()
    {
        try
        {
            var version = CurrentVersion;
            return (version, Get(version));
        }
        catch (InvalidOperationException ex)
        {
            using var activity = HkdfGuardTelemetry.DataProtection.ActivitySource.StartActivity(ActivityNames.DataProtection.KeyRingGetCurrent);
            ComponentTelemetry.RecordException(activity, ex);
            throw;
        }
    }

    /// <summary>
    /// Creates an IDataProtector bound to this KeyRing - the only way to obtain one, since
    /// DataProtector's constructor is internal to this assembly. Encrypt resolves CurrentVersion
    /// fresh via GetCurrent on every call (not a version captured once here), and formats/parses
    /// via the IEncryptedFormatProvider this ring was constructed with.
    /// </summary>
    /// <param name="name">Used as this protector's Additional Auth Data on every Encrypt/Decrypt.
    /// ProtectedConfigurationPurpose.For(key) names the protector ProtectedConfigurationRoot reads
    /// that configuration key with, which is how pipeline-protected values decrypt; that sharing is
    /// intended.</param>
    /// <exception cref="ArgumentException">name is null or empty - an empty purpose binds nothing,
    /// and would match anything else encrypted without AAD - or starts with
    /// ProtectedCacheBase.AadPrefix, whose AADs are ProtectedCache's alone: a protector named that
    /// way could decrypt cache entries, and produce values a cache would accept - or isn't valid
    /// UTF-16 (an unpaired surrogate), which has no unambiguous AAD</exception>
    public IDataProtector CreateProtector(string name)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        if (name.StartsWith(ProtectedCacheBase.AadPrefix, StringComparison.Ordinal))
            throw new ArgumentException(
                $"Protector names starting with '{ProtectedCacheBase.AadPrefix}' are reserved for ProtectedCache's entries.", nameof(name));

        return new DataProtector(name, this, formatProvider);
    }

    /// <summary>
    /// Whether value is marked as a protected value in this ring's format
    /// (<see cref="IEncryptedFormatProvider.HasFormatMarker"/>), whether or not it parses or decrypts:
    /// what tells a damaged protected value from a plain one.
    /// </summary>
    public bool HasFormatMarker(ReadOnlySpan<char> value) => formatProvider.HasFormatMarker(value);

    /// <summary>
    /// Disposes every registered key - awaiting IAsyncDisposable ones, so a provider that has work
    /// to finish does it without blocking a thread. Safe to call more than once; keys
    /// stay registered, so a later operation fails with the key's own ObjectDisposedException.
    /// </summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 1)
            return;

        await StopEphemeralKeyRotationAsync().ConfigureAwait(false);
        await _addGate.WaitAsync().ConfigureAwait(false);
        List<Exception>? failures = null;
        try
        {
            // Every key, whatever an earlier one's disposal throws: each holds a revealed DEK, and
            // this is the only chance to zero it - a second Dispose does nothing.
            foreach (var key in _keysByVersion.Values)
            {
                try
                {
                    if (key is IAsyncDisposable asyncDisposable)
                        await asyncDisposable.DisposeAsync().ConfigureAwait(false);
                    else
                        (key as IDisposable)?.Dispose();
                }
                catch (Exception ex)
                {
                    (failures ??= []).Add(ex);
                }
            }
        }
        finally
        {
            _addGate.Release();
            _addGate.Dispose();
        }

        ThrowIfAny(failures);
    }

    // Rethrows what disposing the keys threw, once all of them have been disposed: the exception
    // itself if there was one, or all of them together.
    private static void ThrowIfAny(List<Exception>? failures)
    {
        if (failures is null)
            return;
        if (failures.Count == 1)
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(failures[0]).Throw();

        throw new AggregateException("More than one key failed to dispose; every key was still disposed.", failures);
    }

    /// <summary>
    /// Synchronous <see cref="DisposeAsync"/>, for IDisposable callers: blocks while each key's
    /// provider is disposed. Prefer DisposeAsync.
    /// </summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 1)
            return;

        StopEphemeralKeyRotationAsync().AsTask().GetAwaiter().GetResult();
        _addGate.Wait();
        List<Exception>? failures = null;
        try
        {
            // Every key, whatever an earlier one's disposal throws: see DisposeAsync.
            foreach (var key in _keysByVersion.Values)
            {
                try
                {
                    (key as IDisposable)?.Dispose();
                }
                catch (Exception ex)
                {
                    (failures ??= []).Add(ex);
                }
            }
        }
        finally
        {
            _addGate.Release();
            _addGate.Dispose();
        }

        ThrowIfAny(failures);
    }
}
