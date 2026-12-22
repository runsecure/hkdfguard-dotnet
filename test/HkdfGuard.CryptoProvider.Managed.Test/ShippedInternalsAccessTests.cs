using System.Xml.Linq;

namespace HkdfGuard.CryptoProvider.Managed.Test;

/// <summary>
/// The shipped assemblies may open their internals to this repository's test assemblies only
/// (finding L14). A grant to anything else - the benchmarks, a tool - would be a name any assembly
/// can take, giving it the internal constructor that takes a DEK, with nothing in the build to show
/// for it. Internals are no barrier against code already in the process (reflection reaches them),
/// so this keeps the grants to what the tests need, and the documentation's claim about the
/// public API accurate.
/// </summary>
public class ShippedInternalsAccessTests
{
    [Fact]
    public void EveryInternalsVisibleToGrant_NamesOneOfThisRepositorysTestAssemblies()
    {
        var root = RepositoryRoot();
        var testProjects = Directory.GetFiles(Path.Combine(root, "test"), "*.csproj", SearchOption.AllDirectories)
            .Select(Path.GetFileNameWithoutExtension)
            .ToHashSet(StringComparer.Ordinal);
        var shipped = Directory.GetFiles(Path.Combine(root, "src"), "*.csproj", SearchOption.AllDirectories);

        var grants = shipped
            .SelectMany(project => XDocument.Load(project).Descendants("InternalsVisibleTo")
                .Select(item => (Project: Path.GetFileNameWithoutExtension(project), Friend: (string?)item.Attribute("Include") ?? "")))
            .ToList();

        Assert.NotEmpty(grants);
        Assert.Empty(grants.Where(g => !g.Friend.EndsWith(".Test", StringComparison.Ordinal) || !testProjects.Contains(g.Friend))
            .Select(g => $"{g.Project} -> {g.Friend}"));
    }

    private static string RepositoryRoot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            if (File.Exists(Path.Combine(dir.FullName, "HkdfGuard.sln")))
                return dir.FullName;
        }

        throw new InvalidOperationException("HkdfGuard.sln not found above the test output.");
    }
}
