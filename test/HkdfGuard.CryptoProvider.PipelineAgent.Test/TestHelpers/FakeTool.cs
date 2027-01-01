using System.Text;
using HkdfGuard.Abstractions;

namespace HkdfGuard.CryptoProvider.PipelineAgent.Test.TestHelpers;

/// <summary>
/// A shell script in hkdfguard-pipeline's place: it records how it was called, and answers from files
/// beside it.
/// </summary>
internal sealed class FakeTool : IDisposable
{
    private const string Script = """
        #!/bin/sh
        here=$(dirname "$0")
        command=$1
        { for a in "$@"; do printf '%s\n' "$a"; done; } > "$here/$command.args"
        env > "$here/$command.env"
        [ "$command" = encrypt ] && [ ! -f "$here/unread" ] && cat > "$here/encrypt.stdin"
        echo "$command" >> "$here/calls"
        [ -f "$here/$command.sh" ] && . "$here/$command.sh"
        [ -f "$here/$command.out" ] && cat "$here/$command.out"
        exit 0

        """;

    public FakeTool()
    {
        // Short: a socket's path has at most 107 characters.
        Folder = Directory.CreateTempSubdirectory("hkg-").FullName;
        ToolPath = Path.Join(Folder, "tool");
        Socket = Path.Join(Folder, "agent.sock");
        // Written by a process of its own: a test in parallel that starts a process while this one has
        // the script open for writing would have running it fail with "text file busy".
        using (var install = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("/bin/sh",
            ["-c", "printf %s \"$2\" > \"$1\" && chmod 700 \"$1\"", "sh", ToolPath, Script.ReplaceLineEndings("\n")]))!)
        {
            install.WaitForExit();
            Assert.Equal(0, install.ExitCode);
        }

        Write("start.out", $"HKDFGUARD_PIPELINE_AGENT={Socket}\n");
    }

    public string Folder { get; }

    public string ToolPath { get; }

    public string Socket { get; }

    /// <summary>The folder ExportsAsync's release goes in.</summary>
    public string Out => Path.Join(Folder, "out");

    public string[] Calls => Lines("calls");

    public void Dispose() => Directory.Delete(Folder, recursive: true);

    public bool Has(string name) => File.Exists(Path.Join(Folder, name));

    public void Write(string name, string contents) => File.WriteAllText(Path.Join(Folder, name), contents);

    public void Remove(string name) => File.Delete(Path.Join(Folder, name));

    public byte[] Read(string name) => File.ReadAllBytes(Path.Join(Folder, name));

    public string[] Lines(string name) => Has(name) ? Encoding.UTF8.GetString(Read(name)).Split('\n')[..^1] : [];

    /// <summary>Has encrypt print a value of the form a plaintext of length bytes has.</summary>
    public string Answers(int version, int length)
    {
        var value = $"enc::v{version}::{Convert.ToBase64String(new byte[length + AeadValue.Overhead])}";
        Write("encrypt.out", value + "\n");
        return value;
    }

    /// <summary>Has export write a release for one host, orders-01, with this manifest.</summary>
    public void Exports(string manifest)
    {
        Write("manifest", manifest);
        Write("export.sh", """
            out=$5; mkdir -p "$out/hosts/orders-01"; cp "$here/manifest" "$out/manifest.json"
            for n in envelope message mu; do echo x > "$out/hosts/orders-01/dek.$n"; done
            """.ReplaceLineEndings("\n"));
    }

    public static string Manifest(bool signed = true, string host = "orders-01") => $$"""
        {"format":"hkdfguard-pipeline-manifest-v1","mode":"sealed","signer_fingerprint":"ab","signed":{{(signed ? "true" : "false")}},"values":[],
        "hosts":[{"name":"{{host}}","delivery_key_id":"cd","envelope_id":"ef","created_at":100,"expires_at":1000}],"added_later":1}
        """;

    public PipelineAgentOptions Options(string? toolPath = null, string? agentFolder = "/run/agents", string serviceName = "com.company.orders",
        string hostsFile = "/deploy/hosts.toml", int keyVersion = 3, AeadAlgorithm algorithm = AeadAlgorithm.Aes256Gcm, TimeSpan? lifetime = null,
        IEncryptedFormatProvider? formatProvider = null, TimeSpan? callTimeout = null) => new()
    {
        ServiceName = serviceName, HostsFile = hostsFile, KeyVersion = keyVersion, Algorithm = algorithm, FormatProvider = formatProvider,
        ToolPath = toolPath ?? ToolPath, AgentFolder = agentFolder, Lifetime = lifetime ?? TimeSpan.FromHours(1),
        CallTimeout = callTimeout ?? TimeSpan.FromSeconds(60),
    };

    public Task<PipelineAgent> StartAsync() => PipelineAgent.StartAsync(Options());

    public static async Task UntilAsync(Func<bool> condition)
    {
        for (var deadline = DateTime.UtcNow.AddSeconds(30); !condition(); await Task.Delay(5))
            Assert.True(DateTime.UtcNow < deadline, "It never happened.");
    }
}
