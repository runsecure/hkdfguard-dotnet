using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using HkdfGuard.Abstractions;
using HkdfGuard.CryptoProvider.PipelineAgent.Test.TestHelpers;
using HkdfGuard.Pipeline;

namespace HkdfGuard.CryptoProvider.PipelineAgent.Test;

/// <summary>
/// End to end over the real hkdfguard-pipeline: a pipeline whose DEK never enters .NET encrypts a secret
/// store's values and seals the DEK, and a host wraps it from the envelope and decrypts them. The host is
/// hkdfguard built with --cfg hkdfguard_test_paths, so that it reads the policy a test writes and needs no
/// root, TPM or installed policy. scripts/check-pipeline-agent.sh builds both tools and runs these.
/// </summary>
[SupportedOSPlatform("linux")]
public sealed class RealToolTests
{
    private const string Service = "com.example.orders";
    private const int KeyVersion = 3;

    [RealToolTheory]
    [InlineData(AeadAlgorithm.Aes256Gcm, "aesgcm256")]
    [InlineData(AeadAlgorithm.ChaCha20Poly1305, "chachapoly")]
    public async Task Secrets_AreReadOnTheHostTheDekWasSealedTo(AeadAlgorithm algorithm, string toolName)
    {
        await using var host = new Host();
        var secrets = new Dictionary<string, string> { ["prod/api-key"] = "k-0123456789", ["prod/greeting"] = "pässwörd with a newline\n" };
        var agent = await host.StartAgentAsync(algorithm);
        using (var writer = new InMemoryStoreWriter(agent, secrets))
        {
            await writer.PullSecretsAsync();
            writer.WriteProtectedSecretFiles(host.PathOf("out"));
        }

        var release = await agent.ExportSealedAsync(host.PathOf("release"),
            new ExportSealedOptions { ExpiresIn = TimeSpan.FromMinutes(10), SigningKeyFile = host.PathOf("signer.key") });
        await host.RequireNoAgentAsync();

        Assert.True(release.Signed);
        Assert.Equal(host.SignerFingerprint, release.SignerFingerprint);
        var sealedHost = Assert.Single(release.Hosts);
        Assert.Equal(("host-01", TimeSpan.FromMinutes(10)), (sealedHost.Name, sealedHost.ExpiresAt - sealedHost.CreatedAt));
        var keyFile = host.Wrap(sealedHost.EnvelopeFile);
        foreach (var (secret, want) in secrets)
        {
            var fileName = SecretPipelineWriter.GetFileName(secret);
            var value = Regex.Match(File.ReadAllText(Path.Join(host.PathOf("out"), fileName)), $"^enc::v{KeyVersion}::(.+)$").Groups[1].Value;
            string Decrypt(string name) => host.Run("decrypt", "-sn", Service, "-kf", keyFile, "--secret-name", name,
                "--algorithm", toolName, "--value", value, "--raw");
            Assert.Equal(want, Decrypt(fileName));
            Assert.Throws<InvalidOperationException>(() => Decrypt("another"));
        }
    }

    [RealToolFact]
    public async Task WithAnOutsideSigner_TheEnvelopesAreUnsigned()
    {
        await using var host = new Host();
        var agent = await host.StartAgentAsync();
        var release = await agent.ExportSealedAsync(host.PathOf("release"),
            new ExportSealedOptions { ExpiresIn = TimeSpan.FromMinutes(1), SignerPublicKeyFile = host.PathOf("signer.pub") });

        Assert.False(release.Signed);
        Assert.Equal(host.SignerFingerprint, release.SignerFingerprint);
        Assert.Equal(64, new FileInfo(release.Hosts[0].MuFile!).Length);
        Assert.Throws<InvalidOperationException>(() => host.Wrap(release.Hosts[0].EnvelopeFile));
    }

    [RealToolFact]
    public async Task Stopped_ItExportsNothing()
    {
        await using var host = new Host();
        var agent = await host.StartAgentAsync();
        agent.Encrypt("", "empty");
        // A signing key that isn't there leaves the agent running, to be asked again.
        await Assert.ThrowsAsync<PipelineToolException>(() => agent.ExportSealedAsync(host.PathOf("release"),
            new ExportSealedOptions { ExpiresIn = TimeSpan.FromMinutes(1), SigningKeyFile = host.PathOf("absent") }));
        agent.Encrypt("x", "café-🔑");
        await agent.StopAsync();
        await host.RequireNoAgentAsync();
        Assert.False(Directory.Exists(host.PathOf("release")));
    }

    private sealed class InMemoryStoreWriter(IPipelineValueEncryptor protector, Dictionary<string, string> secrets)
        : SecretPipelineWriter(protector, [.. secrets.Keys], static _ => true)
    {
        protected override Task ReadSecretAsync(string name, IReadOnlyList<SecretRequest> requests, IDictionary<string, string> values,
            CancellationToken cancellationToken)
        {
            ProtectSecret(Encoding.UTF8.GetBytes(secrets[name]), requests, values);
            return Task.CompletedTask;
        }
    }

    /// <summary>A host and its pipeline, on this machine.</summary>
    private sealed class Host : IAsyncDisposable
    {
        private readonly string _folder;
        private readonly List<PipelineAgent> _agents = [];

        public Host()
        {
            // Neither the agent nor the host uses a folder beneath /tmp.
            var parent = Environment.GetEnvironmentVariable("HKDFGUARD_TEST_TMPDIR") is { Length: > 0 } set
                ? set
                : Path.Join(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".cache");
            _folder = Path.Join(parent, $"hkg-{Guid.NewGuid():N}"[..12]);
            foreach (var name in (string[])["", "secrets", "delivery", "delivery/state", "keys", "run"])
                Directory.CreateDirectory(PathOf(name), UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

            Write($"secrets/{Service}", RandomNumberGenerator.GetBytes(32));
            Run("signer-key", "create", "--private-key-out", PathOf("signer.key"), "--public-key-out", PathOf("signer.pub"));
            SignerFingerprint = Run("delivery-signer", "fingerprint", "--public-key", PathOf("signer.pub")).Trim();
            Write("policy.toml", Encoding.UTF8.GetBytes($"""
                security_model = "developer"
                [selection]
                mode = "require"
                provider = "external-secret"
                [external_secret]
                dir = "{_folder}/secrets"
                [startup_behavior]
                setup_min_delay_ms = 0
                [key_files]
                roots = ["{_folder}"]
                [delivery]
                key_dir = "{_folder}/delivery"
                [delivery.pinned_signers]
                "{Service}" = ["{SignerFingerprint}"]

                """));
            var key = Run("delivery-key", "create", "--service-name", Service, "--public-key-out", PathOf("host-01.ek")).Trim();
            Write("hosts.toml", Encoding.UTF8.GetBytes($"""
                [[hosts]]
                name = "host-01"
                encapsulation_key = "host-01.ek"
                fingerprint = "{key}"

                """));
        }

        public string SignerFingerprint { get; }

        public string PathOf(string name) => Path.Join(_folder, name);

        public async ValueTask DisposeAsync()
        {
            // First: an agent whose socket has been deleted can't be told to end.
            foreach (var agent in _agents)
                await agent.StopAsync();
            Directory.Delete(_folder, recursive: true);
        }

        public async Task<PipelineAgent> StartAgentAsync(AeadAlgorithm algorithm = AeadAlgorithm.Aes256Gcm)
        {
            var agent = await PipelineAgent.StartAsync(new PipelineAgentOptions
            {
                ServiceName = Service, HostsFile = PathOf("hosts.toml"), KeyVersion = KeyVersion, Algorithm = algorithm,
                ToolPath = RealTools.Pipeline!, AgentFolder = PathOf("run"), Lifetime = TimeSpan.FromMinutes(2),
            });
            _agents.Add(agent);
            return agent;
        }

        public string Wrap(string envelope)
        {
            var keyFile = PathOf("keys/orders.key");
            Run("wrap", "-sn", Service, "-kf", keyFile, "--dek-envelope-file", envelope);
            return keyFile;
        }

        /// <summary>Runs hkdfguard; its standard error is in the message of the exception a failure throws.</summary>
        public string Run(params string[] arguments)
        {
            var start = new ProcessStartInfo(RealTools.Host!, arguments) { RedirectStandardOutput = true, RedirectStandardError = true };
            start.Environment["HKDFGUARD_POLICY_FILE"] = PathOf("policy.toml");
            using var process = Process.Start(start)!;
            var error = process.StandardError.ReadToEndAsync();
            var output = process.StandardOutput.ReadToEnd();
            process.WaitForExit();
            return process.ExitCode == 0 ? output : throw new InvalidOperationException($"hkdfguard {arguments[0]}: {error.Result}");
        }

        public async Task RequireNoAgentAsync()
            // The agent answers just before it removes its folder.
            => await FakeTool.UntilAsync(() => Directory.GetFileSystemEntries(PathOf("run")).Length == 0);

        private void Write(string name, byte[] contents)
        {
            using var file = new FileStream(PathOf(name), new FileStreamOptions
            {
                Mode = FileMode.CreateNew, Access = FileAccess.Write, UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
            });
            file.Write(contents);
        }
    }
}
