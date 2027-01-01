namespace HkdfGuard.Abstractions;

/// <summary>
/// All a pipeline's secret writers need of whatever holds the run's data encryption key (DEK): each
/// value encrypted, bound to its name. It says nothing about where the DEK is or how it is delivered.
/// Every <see cref="IPipelineDataProtector"/> is one, holding its DEK in this process, and so is
/// HkdfGuard.CryptoProvider.PipelineAgent's PipelineAgent, whose DEK stays in the hkdfguard-pipeline
/// tool's agent process and never enters .NET.
/// </summary>
public interface IPipelineValueEncryptor
{
    /// <summary>
    /// Encrypts plaintext bound to <paramref name="secretIdentifier"/>, and formats the result via
    /// the configured IEncryptedFormatProvider.
    /// </summary>
    /// <param name="plaintext">The secret to protect. Read-only, so it is not zeroed: the caller
    /// owns it and should clear it once done (its UTF-8 copy inside this call is zeroed).</param>
    /// <param name="secretIdentifier">The configuration key the value will be stored under (full
    /// path, e.g. "ConnectionStrings:Admin"); whoever decrypts it must name the same secret</param>
    /// <returns>The formatted, encrypted string</returns>
    /// <exception cref="ArgumentException">secretIdentifier is empty</exception>
    public string Encrypt(ReadOnlySpan<char> plaintext, ReadOnlySpan<char> secretIdentifier);
}
