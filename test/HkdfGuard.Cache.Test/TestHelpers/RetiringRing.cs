using System.Collections.Concurrent;
using HkdfGuard.Abstractions;
using HkdfGuard.CryptoProvider.Managed;
using HkdfGuard.DataEncryptionKey;

namespace HkdfGuard.Cache.Test.TestHelpers;

/// <summary>
/// A real KeyRing that a test can rotate and then retire a version of at once, as the ring's own
/// retention does after its interval and retention have run: a retired version is gone from
/// Get/TryGet, and Get throws KeyNotFoundException for it as KeyRing does. The ring's own
/// retirement runs only on its schedule, which is at least an hour, so tests do it by hand here.
/// Rotation callbacks are the real ring's, run by <see cref="Rotate"/>; with
/// <see cref="NotifiesRotation"/> off, the ring stands in for one that never notifies.
/// </summary>
internal sealed class RetiringRing : IKeyRing, IAsyncDisposable
{
    private readonly KeyRing _ring = TestRing.For(NewKey());
    private readonly ConcurrentDictionary<int, bool> _retired = new();

    /// <summary>Whether AddRotationCallback reaches the real ring; true unless a test turns it off.</summary>
    public bool NotifiesRotation { get; init; } = true;

    public int CurrentVersion => _ring.CurrentVersion;

    public void AddRotationCallback(Action<int> onRotated)
    {
        if (NotifiesRotation)
            _ring.AddRotationCallback(onRotated);
    }

    public (int Version, IDataEncryptionKey Key) GetCurrent() => _ring.GetCurrent();

    public IDataEncryptionKey Get(int version)
        => _retired.ContainsKey(version)
            ? throw new KeyNotFoundException($"No key is registered for version {version}.")
            : _ring.Get(version);

    public bool TryGet(int version, out IDataEncryptionKey? key)
    {
        if (_retired.ContainsKey(version))
        {
            key = null;
            return false;
        }

        return _ring.TryGet(version, out key);
    }

    /// <summary>Adds a fresh key as the next version, as a scheduled rotation does.</summary>
    public int Rotate()
    {
        var version = _ring.CurrentVersion + 1;
        _ring.Add(version, NewKey());
        return version;
    }

    /// <summary>Retires every version below the current one, as retention does once it runs out.</summary>
    public void RetireSuperseded()
    {
        for (var version = 1; version < _ring.CurrentVersion; version++)
            _retired[version] = true;
    }

    public ValueTask DisposeAsync() => _ring.DisposeAsync();

    private static HkdfGuard.DataEncryptionKey.DataEncryptionKey NewKey()
        => new(InMemoryCryptoProvider.Create(AeadAlgorithm.Aes256Gcm));
}
