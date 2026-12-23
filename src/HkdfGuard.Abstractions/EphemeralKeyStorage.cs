namespace HkdfGuard.Abstractions;

/// <summary>Where a ring's ephemeral keys keep their DEKs.</summary>
public enum EphemeralKeyStorage
{
    /// <summary>
    /// A random DEK in pinned managed memory, with no KEK: protected only by the process's memory.
    /// The default, and the only kind where no native library is installed.
    /// </summary>
    Managed = 0,

    /// <summary>
    /// A DEK the native library generates, wraps under the service's KEK and keeps in its protected
    /// memory; the ring holds only the wrapped payload. Needs a native library that holds wrapped keys.
    /// </summary>
    Native = 1,
}
