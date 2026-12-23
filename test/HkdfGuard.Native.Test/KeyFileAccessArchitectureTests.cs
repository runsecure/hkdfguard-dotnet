using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using HkdfGuard.DataEncryptionKey;
using HkdfGuard.Options;
using HkdfGuard.SecureFile;

namespace HkdfGuard.Native.Test;

/// <summary>
/// D13: only the native library reads a key file. The packages a key file's path passes through -
/// HkdfGuard.DataEncryptionKey, HkdfGuard.Native and HkdfGuard.Options - hold it as a string, so
/// none may reference a type that could open, read, stat, watch or check the trust of a file
/// (spec §14.3). Checked in their compiled metadata, so a use hidden in any method body, signature
/// or attribute fails.
/// </summary>
public class KeyFileAccessArchitectureTests
{
    // System.IO types that open or inspect a file or folder by path.
    private static readonly HashSet<string> ForbiddenSystemIoTypes =
    [
        "File", "FileInfo", "FileStream", "FileSystemWatcher", "FileSystemInfo", "Directory", "DirectoryInfo",
        "RandomAccess", "StreamReader", "StreamWriter",
    ];

    // HkdfGuard.SecureFile's trust checks, which are for secrets files and certificates only.
    private static readonly HashSet<string> ForbiddenHkdfGuardTypes = [nameof(KeyFileTrust), nameof(TrustedFile)];

    public static TheoryData<string> KeyFilePathPackages => new()
    {
        typeof(KeyRingBuilder).Assembly.Location,
        typeof(NativeCryptoProviderFactory).Assembly.Location,
        typeof(HkdfGuardOptions).Assembly.Location,
    };

    [Theory]
    [MemberData(nameof(KeyFilePathPackages))]
    public void APackageAKeyFilePathPassesThrough_ReferencesNoFileApi(string assemblyPath)
    {
        var forbidden = ForbiddenReferences(assemblyPath);

        Assert.True(forbidden.Count == 0,
            $"{Path.GetFileName(assemblyPath)} references {string.Join(", ", forbidden)}: only the native library reads a key file (D13).");
    }

    [Fact]
    public void TheCheck_FindsAFileApi_WhereOneIsUsed()
    {
        // HkdfGuard.SecureFile opens and checks files: the check must see that, or it proves nothing.
        var forbidden = ForbiddenReferences(typeof(TrustedFile).Assembly.Location);

        Assert.Contains("System.IO.FileStream", forbidden);
    }

    private static List<string> ForbiddenReferences(string assemblyPath)
    {
        using var stream = File.OpenRead(assemblyPath);
        using var pe = new PEReader(stream);
        var metadata = pe.GetMetadataReader();
        var found = new SortedSet<string>(StringComparer.Ordinal);

        foreach (var handle in metadata.TypeReferences)
        {
            var type = metadata.GetTypeReference(handle);
            var ns = metadata.GetString(type.Namespace);
            var name = metadata.GetString(type.Name);
            if ((ns == "System.IO" && ForbiddenSystemIoTypes.Contains(name))
                || (ns.StartsWith("HkdfGuard", StringComparison.Ordinal) && ForbiddenHkdfGuardTypes.Contains(name)))
                found.Add($"{ns}.{name}");
        }

        // Nested or same-assembly definitions can't name these types, but a package must not define
        // its own either: TrustedFile and KeyFileTrust live in HkdfGuard.SecureFile only.
        foreach (var handle in metadata.TypeDefinitions)
        {
            var name = metadata.GetString(metadata.GetTypeDefinition(handle).Name);
            if (ForbiddenHkdfGuardTypes.Contains(name) && !IsSecureFile(metadata))
                found.Add(name);
        }

        return [.. found];
    }

    private static bool IsSecureFile(MetadataReader metadata)
        => metadata.GetString(metadata.GetAssemblyDefinition().Name) == typeof(TrustedFile).Assembly.GetName().Name;
}
