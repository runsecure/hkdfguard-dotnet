using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using HkdfGuard.Abstractions;
using HkdfGuard.DataEncryptionKey;
using HkdfGuard.DataEncryptionKey.FormatProvider;

namespace HkdfGuard.Integration.HashiCorpVault.Test.TestHelpers;

/// <summary>
/// A real KeyRing that a test can rotate and then retire versions of at once, as the ring's own
/// retention does once its interval and retention have run (at least an hour, so tests do it by
/// hand). A retired version is gone from Get and TryGet, which throw or miss as KeyRing does.
/// Rotation callbacks are the real ring's. <see cref="CreateProtector"/> gives a protector over this
/// ring: KeyRing's own protector reads the inner ring, which never retires anything here.
/// </summary>
internal sealed class RetiringRing : IKeyRing, IAsyncDisposable
{
    private readonly KeyRing _ring = new(new DefaultFormatProvider());
    private readonly ConcurrentDictionary<int, bool> _retired = new();

    public RetiringRing() => _ring.Add(1, NewKey());

    public int CurrentVersion => _ring.CurrentVersion;

    public void AddRotationCallback(Action<int> onRotated) => _ring.AddRotationCallback(onRotated);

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

    /// <summary>A protector on this ring, purpose bound as the ring's own is: "v{version}:{base64}".</summary>
    public IDataProtector CreateProtector(string purpose) => new Protector(this, Encoding.UTF8.GetBytes(purpose));

    public ValueTask DisposeAsync() => _ring.DisposeAsync();

    private static HkdfGuard.DataEncryptionKey.DataEncryptionKey NewKey()
        => new(CryptoProvider.Managed.InMemoryCryptoProvider.Create(AeadAlgorithm.Aes256Gcm));

    private sealed class Protector(IKeyRing ring, byte[] aad) : IDataProtector
    {
        public string Encrypt(ReadOnlySpan<char> plaintext)
        {
            var (version, key) = ring.GetCurrent();
            var bytes = Encoding.UTF8.GetBytes(plaintext.ToArray());
            var value = new byte[key.GetValueBufferLength(bytes.Length)];
            var written = key.Encrypt(bytes, aad, value);
            return $"v{version}:{Convert.ToBase64String(value, 0, written)}";
        }

        public int Decrypt(ReadOnlySpan<char> encrypted, Span<char> result)
        {
            var (version, value) = Parse(encrypted);
            var plaintext = new byte[value.Length];
            var written = ring.Get(version).Decrypt(value, aad, plaintext);
            return Encoding.UTF8.GetChars(plaintext.AsSpan(0, written), result);
        }

        public int GetMaxDecryptedLength(ReadOnlySpan<char> encrypted) => Parse(encrypted).Value.Length;

        private static (int Version, byte[] Value) Parse(ReadOnlySpan<char> encrypted)
        {
            var colon = encrypted.IndexOf(':');
            if (colon < 2 || encrypted[0] != 'v' || !int.TryParse(encrypted[1..colon], out var version))
                throw new FormatException("Not a protected value.");
            return (version, Convert.FromBase64String(encrypted[(colon + 1)..].ToString()));
        }
    }
}
