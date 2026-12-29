using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security;
using System.Text;

namespace HkdfGuard.Native.Interop.Internal;

/// <summary>
/// The Linux library's version floor. From 0.9.5 on, libhkdfguard.so.1 states its version in an ELF
/// note, read from the file itself before it is loaded
/// (<see cref="ElfDependencies.ReadVersionNote(string)"/>). So the version is the loaded file's own,
/// however it was installed: by a package, from the container overlay image, or from the standalone
/// tarball. It is the file's word about itself, not proof; the path checks are what stop anyone but
/// root from replacing the file.
/// <para>
/// An older library has no note, and its version is the package manager's record: dpkg's status file,
/// which is root's, like the library; or, where dpkg has no record of it, rpm, asked which installed
/// package owns the file (/usr/bin/rpm, run only if it passes the same path checks, with an
/// environment of its own). A library with neither a note nor an installed record has no version that
/// can be established, and is refused. So is one without a note whose package is recorded at
/// <see cref="FirstWithNote"/> or later: that release's file has one, so this file is not the package's.
/// </para>
/// </summary>
internal static class LinuxLibraryVersion
{
    /// <summary>The Debian package that installs the library.</summary>
    internal const string PackageName = "libhkdfguard1";

    /// <summary>dpkg's record of every package and its installed version.</summary>
    internal const string PackageStatusPath = "/var/lib/dpkg/status";

    /// <summary>How much of that file is read at most. A desktop install's is a few megabytes.</summary>
    internal const int PackageStatusLimit = 256 << 20;

    /// <summary>rpm, asked which package owns the library where dpkg has no record of it.</summary>
    internal const string RpmPath = "/usr/bin/rpm";

    /// <summary>What rpm prints for each package that owns a file: its name and version (without the release), one per line.</summary>
    internal const string RpmQueryFormat = "%{NAME} %{VERSION}\n";

    /// <summary>
    /// The RPM packages that install the library: Fedora-family distributions' hkdfguard-libs, and
    /// SUSE's libhkdfguard1 (named after the SONAME).
    /// </summary>
    internal static readonly string[] RpmPackageNames = ["hkdfguard-libs", PackageName];

    /// <summary>
    /// The oldest Linux native library release this package loads: 0.9.4, the first with native
    /// encrypt and decrypt, wrapped-key sessions and the current wrapped-payload format. A release
    /// that fixes a security issue raises it, so a host still carrying an older package is refused
    /// rather than used.
    /// </summary>
    internal static readonly Version Minimum = new(0, 9, 4);

    /// <summary>The first release whose library states its own version.</summary>
    internal static readonly Version FirstWithNote = new(0, 9, 5);

    private static readonly TimeSpan RpmTimeout = TimeSpan.FromSeconds(30);

    // A real answer is one short line.
    private const int RpmOutputLimit = 64 << 10;

    /// <summary>
    /// Refuses the library unless it is <see cref="Minimum"/> or later: by the version it states itself,
    /// or, for a release too old to, by its package's, from dpkg or failing that rpm.
    /// </summary>
    /// <param name="path">The library's resolved path.</param>
    /// <param name="chosen">The path it was found at, before symbolic links were followed.</param>
    /// <exception cref="SecurityException">Its version is too old or can't be established.</exception>
    [SupportedOSPlatform("linux")]
    [ExcludeFromCodeCoverage(Justification = "Wires the covered methods to dpkg's and rpm's databases; its parts run against the real ones in the Linux-only tests.")]
    internal static void Verify(string path, string chosen)
    {
        if (ElfDependencies.ReadVersionNote(path) is { } stated)
        {
            RequireStated(path, stated);
            return;
        }

        var architecture = PackageArchitecture(RuntimeInformation.ProcessArchitecture);
        var version = ReadPackageStatus() is { } status ? InstalledVersion(status, PackageName, architecture) : null;
        version ??= QueryRpm(RpmPath, path == chosen ? [path] : [path, chosen], RpmPackageNames);
        RequireMinimum(path, architecture, version);
    }

    /// <summary>dpkg's name for the architecture of a process, which is the architecture of the library it can load.</summary>
    internal static string? PackageArchitecture(Architecture processArchitecture) => processArchitecture switch
    {
        Architecture.X64 => "amd64",
        Architecture.Arm64 => "arm64",
        _ => null,
    };

    /// <summary>
    /// Refuses the library at <paramref name="path"/> unless <paramref name="version"/>, which its own
    /// note states, is <see cref="Minimum"/> or later.
    /// </summary>
    /// <exception cref="SecurityException">It isn't.</exception>
    internal static void RequireStated(string path, string version)
    {
        if (!TryParseStated(version, out var parsed, out var prerelease))
            throw new SecurityException(
                $"'{path}' states a version this package can't read, '{Printable(version)}' (expected major.minor.patch), so it can't be shown to be version {Minimum} or later.");

        if (IsOlder(parsed, prerelease, Minimum))
            throw new SecurityException(
                $"'{path}' is HkdfGuard native library version {version}, older than the minimum this package accepts ({Minimum}); install a current release.");
    }

    // The start of text that could be anything, for a message.
    private static string Printable(string text)
        => string.Concat(text.Take(64).Select(c => c is >= ' ' and <= '~' ? c : '?'));

    // A pre-release (1.0.0~rc1) sorts before the release it names.
    private static bool IsOlder(Version version, bool prerelease, Version other)
        => version.CompareTo(other) is var order && (order < 0 || (order == 0 && prerelease));

    /// <summary>
    /// Refuses the library at <paramref name="path"/>, which has no version note, unless
    /// <paramref name="version"/> - its installed package's, from dpkg or rpm; null if neither has a
    /// record - is <see cref="Minimum"/> or later, and before <see cref="FirstWithNote"/>.
    /// </summary>
    /// <exception cref="SecurityException">It isn't.</exception>
    internal static void RequireMinimum(string path, string? architecture, string? version)
    {
        if (version is null)
            throw new SecurityException(
                $"'{path}' doesn't state its version, as the library does from {FirstWithNote} on, and neither dpkg nor rpm records it as installed by the {PackageName} package for {architecture} (hkdfguard-libs on Fedora-family RPM distributions), so its version can't be established; this package accepts only version {Minimum} or later. Install a current {PackageName} package, or the library from a current release's overlay image or tarball.");

        if (!TryParse(version, out var parsed, out var prerelease))
            throw new SecurityException(
                $"The installed {PackageName} package's version, '{version}', is not one this package can read (expected major.minor.patch), so '{path}' can't be shown to be version {Minimum} or later.");

        if (IsOlder(parsed, prerelease, Minimum))
            throw new SecurityException(
                $"'{path}' is HkdfGuard native library version {version} (the installed {PackageName} package), older than the minimum this package accepts ({Minimum}); install a current release.");

        if (!IsOlder(parsed, prerelease, FirstWithNote))
            throw new SecurityException(
                $"The installed {PackageName} package is version {version}, but '{path}' doesn't state its version, as the library does from {FirstWithNote} on: the file is not that package's, and may be older. Reinstall the package.");
    }

    /// <summary>
    /// The Version of the <paramref name="name"/> package's stanza for <paramref name="architecture"/>
    /// in <paramref name="status"/>, the contents of dpkg's status file, if that stanza says the
    /// package is installed; else null.
    /// <para>
    /// dpkg's Status is "want flag state": only the error flag (ok, not reinstreq) and the state
    /// (installed: not half-unpacked, not removed with its configuration left behind) say what is
    /// on disk. The selection (install, hold, deinstall, purge) is only what apt is to do next - a
    /// held package is as installed as any other - so it is not checked.
    /// </para>
    /// </summary>
    internal static string? InstalledVersion(ReadOnlySpan<byte> status, string? name, string? architecture)
    {
        if (string.IsNullOrEmpty(name) || string.IsNullOrEmpty(architecture))
            return null;

        // Stanzas are separated by blank lines; a field is "Name: value" at the start of a line, and
        // a line that starts with a space or tab continues the field above it.
        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        var repeated = false;
        while (true)
        {
            var newline = status.IndexOf((byte)'\n');
            var line = newline < 0 ? status : status[..newline];
            if (!line.IsEmpty && line[^1] == (byte)'\r')
                line = line[..^1];

            if (line.IsEmpty)
            {
                // dpkg never writes a field twice; a stanza that does can't be trusted to mean what
                // its first, or its last, copy says.
                if (!repeated && fields.GetValueOrDefault("Package") == name && fields.GetValueOrDefault("Architecture") == architecture)
                    return Installed(fields);
                fields.Clear();
                repeated = false;
            }
            else if (line[0] is not ((byte)' ' or (byte)'\t') && line.IndexOf((byte)':') is >= 0 and var colon)
            {
                repeated |= !fields.TryAdd(Encoding.Latin1.GetString(line[..colon]), Encoding.Latin1.GetString(line[(colon + 1)..]).Trim());
            }

            if (newline < 0 && line.IsEmpty)
                return null;
            // The end of the file ends the last stanza, whether or not a blank line does.
            status = newline < 0 ? [] : status[(newline + 1)..];
        }

        static string? Installed(Dictionary<string, string> fields)
        {
            var state = fields.GetValueOrDefault("Status", string.Empty).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            return state is [_, "ok", "installed"] && fields.GetValueOrDefault("Version") is { Length: > 0 } version ? version : null;
        }
    }

    /// <summary>
    /// What <c>rpm --query --file --queryformat <see cref="RpmQueryFormat"/></c> printed for the
    /// library, reduced to the version of the one package that owns it, when that is one of
    /// <paramref name="names"/>. Several owners, another package, or anything that isn't
    /// "name version" is no version.
    /// </summary>
    internal static string? RpmOwnerVersion(string output, IReadOnlyList<string> names)
    {
        var lines = output.TrimEnd('\n').Split('\n');
        return lines.Length == 1
               && lines[0].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries) is [var name, var version]
               && names.Contains(name, StringComparer.Ordinal)
            ? version
            : null;
    }

    /// <summary>
    /// Reads the version in the library's note, as Cargo writes it: major.minor.patch and optionally
    /// "-" and a pre-release. Unlike a package's version (<see cref="TryParse"/>), it has no epoch or
    /// revision, and "-" starts a pre-release. Anything else is not a version.
    /// </summary>
    internal static bool TryParseStated(string text, [NotNullWhen(true)] out Version? version, out bool prerelease)
    {
        version = null;
        var dash = text.IndexOf('-');
        prerelease = dash >= 0;
        if (prerelease)
        {
            var suffix = text[(dash + 1)..];
            if (suffix.Length == 0 || !suffix.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-'))
                return false;
            text = text[..dash];
        }

        var parts = text.Split('.');
        var numbers = new ushort[3];
        if (parts.Length != numbers.Length)
            return false;
        for (var i = 0; i < numbers.Length; i++)
        {
            // Checked for digits first: TryParse ignores NULs at the end, whatever the style.
            if (!parts[i].All(char.IsAsciiDigit) || !ushort.TryParse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture, out numbers[i]))
                return false;
        }

        version = new Version(numbers[0], numbers[1], numbers[2]);
        return true;
    }

    /// <summary>
    /// Reads major.minor.patch from a Debian package version ([epoch:]upstream[-revision]).
    /// <paramref name="prerelease"/> is true when the upstream version continues with '~', which sorts
    /// before the plain version (0.9.2~rc1 is older than 0.9.2). Anything else after the patch number
    /// (+build, a fourth field) is at or after it and is ignored.
    /// </summary>
    internal static bool TryParse(string text, [NotNullWhen(true)] out Version? version, out bool prerelease)
    {
        version = null;
        prerelease = false;
        var rest = text.AsSpan(text.IndexOf(':') + 1);
        if (rest.LastIndexOf('-') is >= 0 and var revision)
            rest = rest[..revision];

        Span<ushort> parts = stackalloc ushort[3];
        for (var i = 0; i < parts.Length; i++)
        {
            var end = rest.IndexOfAnyExceptInRange('0', '9');
            var digits = end < 0 ? rest : rest[..end];
            if (!ushort.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out parts[i]))
                return false;
            rest = rest[digits.Length..];
            if (i == parts.Length - 1)
                break;
            if (!rest.StartsWith('.'))
                return false;
            rest = rest[1..];
        }

        version = new Version(parts[0], parts[1], parts[2]);
        prerelease = rest.StartsWith('~');
        return true;
    }

    /// <summary>
    /// dpkg's status file, which says which release the installed library is and so must pass the
    /// same path checks as the library itself; null on a host with no dpkg database.
    /// </summary>
    /// <exception cref="SecurityException">It isn't trusted, or can't be read.</exception>
    [SupportedOSPlatform("linux")]
    [ExcludeFromCodeCoverage(Justification = "Reads dpkg's database; exercised by the Linux-only tests.")]
    internal static byte[]? ReadPackageStatus()
    {
        if (LinuxNativeLibraryLoader.ResolveTrusted(PackageStatusPath, UnixFileType.RegularFile, LinuxNative.GetStatusOrNull, LinuxNative.ReadLink, allowMissing: true) is not { } resolved)
            return null;

        try
        {
            using var stream = new FileStream(resolved, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, bufferSize: 0);
            if (stream.Length > PackageStatusLimit)
                throw new SecurityException($"'{resolved}' is larger than {PackageStatusLimit} bytes; refusing to read it to find the installed {PackageName} package's version.");
            var status = new byte[stream.Length];
            stream.ReadExactly(status);
            return status;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new SecurityException($"Could not read '{resolved}' to find the installed {PackageName} package's version: {e.Message}", e);
        }
    }

    /// <summary>
    /// Asks <paramref name="rpm"/> which package owns each of <paramref name="paths"/>, and returns the
    /// version of the first owned by one of <paramref name="names"/>. Null on a host with no rpm, or
    /// when rpm fails, doesn't answer in time, or no such package owns any of them. rpm never runs
    /// through a shell; it has an environment of its own (no PATH, no HOME, so no ~/.rpmmacros,
    /// nothing from this process's) and nothing on its standard input.
    /// </summary>
    /// <exception cref="SecurityException">There is an rpm, and it fails the path checks.</exception>
    [SupportedOSPlatform("linux")]
    [ExcludeFromCodeCoverage(Justification = "Starts rpm; exercised by the Linux-only tests.")]
    internal static string? QueryRpm(string rpm, IReadOnlyList<string> paths, IReadOnlyList<string> names)
    {
        if (LinuxNativeLibraryLoader.ResolveTrusted(rpm, UnixFileType.RegularFile, LinuxNative.GetStatusOrNull, LinuxNative.ReadLink, allowMissing: true) is not { } resolved)
            return null;

        foreach (var path in paths)
        {
            if (RunRpm(resolved, path) is { } output && RpmOwnerVersion(output, names) is { } version)
                return version;
        }

        return null;
    }

    // What rpm printed, or null if it failed, timed out or printed too much.
    [ExcludeFromCodeCoverage(Justification = "Starts rpm; exercised by the Linux-only tests.")]
    private static string? RunRpm(string rpm, string path)
    {
        var startInfo = new ProcessStartInfo(rpm)
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
        };
        foreach (var argument in (ReadOnlySpan<string>)["--query", "--file", "--queryformat", RpmQueryFormat, "--", path])
            startInfo.ArgumentList.Add(argument);
        startInfo.Environment.Clear();
        startInfo.Environment["LC_ALL"] = "C";

        using var process = new Process { StartInfo = startInfo };
        try
        {
            process.Start();
        }
        catch (Exception e) when (e is Win32Exception or InvalidOperationException)
        {
            return null;
        }

        process.StandardInput.Close();
        // Both pipes are drained concurrently, so neither can fill and stall the run.
        var output = ReadLimitedAsync(process.StandardOutput);
        var errors = ReadLimitedAsync(process.StandardError);
        if (!process.WaitForExit(RpmTimeout) || !Task.WaitAll([output, errors], RpmTimeout))
        {
            try
            {
                process.Kill(entireProcessTree: true);
            }
            catch (Exception e) when (e is InvalidOperationException or Win32Exception)
            {
                // It exited on its own in the meantime.
            }

            return null;
        }

        return process.ExitCode == 0 ? output.Result : null;
    }

    /// <summary>Everything <paramref name="reader"/> yields, or null if that is more than a real answer could be; it is read to its end either way.</summary>
    internal static async Task<string?> ReadLimitedAsync(TextReader reader)
    {
        var text = new StringBuilder();
        var buffer = new char[4096];
        var exceeded = false;
        int read;
        while ((read = await reader.ReadAsync(buffer).ConfigureAwait(false)) > 0)
        {
            exceeded |= text.Length + read > RpmOutputLimit;
            if (!exceeded)
                text.Append(buffer, 0, read);
        }

        return exceeded ? null : text.ToString();
    }
}
