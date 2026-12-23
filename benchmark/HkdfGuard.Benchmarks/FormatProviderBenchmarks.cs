using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using HkdfGuard.Abstractions;
using HkdfGuard.DataEncryptionKey.FormatProvider;

namespace HkdfGuard.Benchmarks;

/// <summary>
/// DefaultFormatProvider alone - the "enc::v&lt;version&gt;::&lt;value&gt;" envelope every protector
/// and file-backed cache writes and parses, with no cryptography. The value is already base64 (the
/// value form), so Format only widens it into the final string; Parse validates the segments and
/// checks the value is canonical, then narrows it into a new array; GetMaxDecryptedLength is what
/// callers run first to size their result buffer, so it is paid on every lookup too. Sizes are
/// sealed-message lengths: a 64-byte secret (+28 bytes nonce and tag) and a 4 KiB blob.
/// </summary>
[MemoryDiagnoser]
public class FormatProviderBenchmarks
{
    [Params(92, 4124)]
    public int CiphertextLength { get; set; }

    private DefaultFormatProvider _format = null!;
    private byte[] _value = null!;
    private string _formatted = null!;

    [GlobalSetup]
    public void GlobalSetup()
    {
        _format = new DefaultFormatProvider(1 << 20);
        _value = System.Text.Encoding.ASCII.GetBytes(Convert.ToBase64String(RandomNumberGenerator.GetBytes(CiphertextLength)));
        _formatted = _format.Format(7, _value);
    }

    [Benchmark]
    public string Format() => _format.Format(7, _value);

    [Benchmark]
    public KeyTrackingValue Parse() => _format.Parse(_formatted);

    [Benchmark]
    public int GetMaxDecryptedLength() => _format.GetMaxDecryptedLength(_formatted);
}
