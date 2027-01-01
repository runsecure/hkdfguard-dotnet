using System.Diagnostics;
using System.Net.Sockets;
using System.Text;
using HkdfGuard.Abstractions;
using HkdfGuard.CryptoProvider.PipelineAgent.Test.TestHelpers;
using HkdfGuard.DataEncryptionKey.FormatProvider;
using HkdfGuard.Diagnostics;

namespace HkdfGuard.CryptoProvider.PipelineAgent.Test;

/// <summary>PipelineAgent against a fake tool. RealToolTests runs the real one.</summary>
public sealed class PipelineAgentTests : IDisposable
{
    private static readonly ExportSealedOptions Seal = new() { ExpiresIn = TimeSpan.FromMinutes(15), SigningKeyFile = "/k/s.key" };

    private readonly FakeTool? _fake = OperatingSystem.IsLinux() ? new FakeTool() : null;

    private FakeTool Tool => _fake!;

    public void Dispose() => _fake?.Dispose();

    [NotLinuxFact]
    public async Task Start_ElsewhereThanLinux_SaysWhatToUse()
    {
        var error = await Assert.ThrowsAsync<PlatformNotSupportedException>(() => PipelineAgent.StartAsync(new PipelineAgentOptions
        {
            ServiceName = "s", HostsFile = "h", KeyVersion = 1, Algorithm = AeadAlgorithm.Aes256Gcm,
        }));
        Assert.Contains("PipelineDataProtector", error.Message);
    }

    [LinuxFact]
    public async Task Start_RunsASealedAgent_WithNoCredentialInItsEnvironment()
    {
        // Read by nothing else in this process, so it can be set beside other tests.
        Environment.SetEnvironmentVariable("HKDFGUARD_TEST_FAKE_CREDENTIAL", "do-not-pass-on");
        await using var agent = await PipelineAgent.StartAsync(Tool.Options(lifetime: TimeSpan.FromMinutes(5)));

        Assert.Equal(["start", "--service-name", "com.company.orders", "--export", "sealed", "--hosts", "/deploy/hosts.toml",
            "--ttl", "300", "--agent-dir", "/run/agents"], Tool.Lines("start.args"));
        // PWD, SHLVL, OLDPWD and _ are the fake's shell's own.
        string[] allowed = ["PATH", "HOME", "LANG", "TZ", "PWD", "SHLVL", "OLDPWD", "_"];
        Assert.Empty(Tool.Lines("start.env").Select(line => line.Split('=')[0]).Except(allowed));
        Assert.Contains(Tool.Lines("start.env"), line => line.StartsWith("PATH=", StringComparison.Ordinal));
        Assert.Equal((3, AeadAlgorithm.Aes256Gcm), (agent.KeyVersion, agent.Algorithm));
        Assert.Equal("PipelineAgent(Aes256Gcm, key version 3)", agent.ToString());
    }

    [LinuxFact]
    public async Task Start_RefusesOptions_BeforeRunningTheTool()
    {
        await Assert.ThrowsAsync<ArgumentNullException>(() => PipelineAgent.StartAsync(null!));
        PipelineAgentOptions[] refused =
        [
            Tool.Options(serviceName: ""), Tool.Options(serviceName: null!), Tool.Options(serviceName: "a b"),
            Tool.Options(hostsFile: ""), Tool.Options(hostsFile: null!), Tool.Options(hostsFile: "a\0b"),
            Tool.Options(keyVersion: -1), Tool.Options(algorithm: (AeadAlgorithm)99),
            Tool.Options(toolPath: "hkdfguard-pipeline"), Tool.Options(toolPath: ""), Tool.Options(agentFolder: ""),
            Tool.Options(lifetime: TimeSpan.FromSeconds(1)), Tool.Options(lifetime: TimeSpan.FromHours(25)), Tool.Options(lifetime: TimeSpan.FromMilliseconds(60_001)),
        ];
        foreach (var options in refused)
            await Assert.ThrowsAnyAsync<ArgumentException>(() => PipelineAgent.StartAsync(options));
        Assert.Empty(Tool.Calls);
    }

    [LinuxFact]
    public async Task Start_UsesTheUsersRuntimeFolder()
    {
        // The only test that reads or sets it.
        var before = Environment.GetEnvironmentVariable("XDG_RUNTIME_DIR");
        try
        {
            Environment.SetEnvironmentVariable("XDG_RUNTIME_DIR", null);
            await Assert.ThrowsAsync<ArgumentException>(() => PipelineAgent.StartAsync(Tool.Options(agentFolder: null)));
            Environment.SetEnvironmentVariable("XDG_RUNTIME_DIR", "/run/user/7");
            await using var agent = await PipelineAgent.StartAsync(Tool.Options(agentFolder: null));
            Assert.Equal("/run/user/7", Tool.Lines("start.args")[^1]);
        }
        finally
        {
            Environment.SetEnvironmentVariable("XDG_RUNTIME_DIR", before);
        }
    }

    [LinuxFact]
    public async Task Start_ReportsTheToolsRefusal_MadePrintable()
    {
        Tool.Write("start.sh", @"printf 'error: RLIMIT_MEMLOCK is \033[31mtoo low\nraise it\n' >&2; exit 1");
        var error = await Assert.ThrowsAsync<PipelineToolException>(Tool.StartAsync);
        Assert.Equal(("start", 1, @"RLIMIT_MEMLOCK is \u{1b}[31mtoo low raise it"), (error.Command, error.ExitCode, error.ToolMessage));

        Tool.Write("start.sh", "kill -9 $$");
        Assert.Equal(137, (await Assert.ThrowsAsync<PipelineToolException>(Tool.StartAsync)).ExitCode);
    }

    [LinuxFact]
    public async Task Start_ReportsAMissingTool()
    {
        var absent = Path.Join(Tool.Folder, "absent");
        var error = await Assert.ThrowsAsync<FileNotFoundException>(() => PipelineAgent.StartAsync(Tool.Options(toolPath: absent)));
        Assert.Equal(absent, error.FileName);
    }

    [LinuxTheory]
    [InlineData("")]
    [InlineData("HKDFGUARD_PIPELINE_AGENT=\n")]
    [InlineData("HKDFGUARD_PIPELINE_AGENT=relative\n")]
    [InlineData("OTHER=/a\n")]
    [InlineData("/a\n")]
    [InlineData("HKDFGUARD_PIPELINE_AGENT=/a\n/b\n")]
    public async Task Start_RefusesAnAnswerThatIsNotASocket(string answer)
    {
        Tool.Write("start.out", answer);
        await Assert.ThrowsAsync<PipelineAgentException>(Tool.StartAsync);
    }

    [LinuxFact]
    public async Task Start_Cancelled_LeavesNoAgent()
    {
        using var already = new CancellationTokenSource();
        await already.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => PipelineAgent.StartAsync(Tool.Options(), already.Token));
        Assert.Empty(Tool.Calls);

        using var midway = new CancellationTokenSource();
        Tool.Write("start.sh", "sleep 0.3");
        var starting = PipelineAgent.StartAsync(Tool.Options(), midway.Token);
        await FakeTool.UntilAsync(() => Tool.Calls is ["start"]);
        await midway.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => starting);
        Assert.Equal(["start", "stop"], Tool.Calls);
    }

    [LinuxFact]
    public async Task Encrypt_SendsTheValueOnStandardInputOnly()
    {
        await using var agent = await Tool.StartAsync();
        const string value = "pässwörd\n";
        var want = Tool.Answers(3, Encoding.UTF8.GetByteCount(value));

        Assert.Equal(want, ((IPipelineValueEncryptor)agent).Encrypt(value, "prod__orders__key"));

        Assert.Equal(value, Encoding.UTF8.GetString(Tool.Read("encrypt.stdin")));
        Assert.Equal(["encrypt", "--agent", Tool.Socket, "--secret-name", "prod__orders__key", "--purpose", "configuration",
            "--algorithm", "aesgcm256", "--key-version", "3", "--value-stdin"], Tool.Lines("encrypt.args"));
    }

    [LinuxFact]
    public async Task Encrypt_TakesAnEmptyValue_AndTheLongest()
    {
        await using var agent = await PipelineAgent.StartAsync(Tool.Options(formatProvider: new DefaultFormatProvider(2 << 20)));
        foreach (var value in (string[])["", new string('x', PipelineAgent.MaxPlaintextLength)])
        {
            var want = Tool.Answers(3, value.Length);
            Assert.Equal(want, agent.Encrypt(value, "name"));
            Assert.Equal(value, Encoding.UTF8.GetString(Tool.Read("encrypt.stdin")));
        }
    }

    [LinuxFact]
    public async Task Encrypt_NamesChaCha20Poly1305_AndAUtf8Name_AsTheToolDoes()
    {
        await using var agent = await PipelineAgent.StartAsync(Tool.Options(algorithm: AeadAlgorithm.ChaCha20Poly1305));
        Tool.Answers(3, 1);
        agent.Encrypt("x", "café-🔑");
        Assert.Contains("chachapoly", Tool.Lines("encrypt.args"));
        Assert.Contains("café-🔑", Tool.Lines("encrypt.args"));
    }

    [LinuxFact]
    public async Task Encrypt_RefusesAnythingButTheValueEncrypted()
    {
        await using var agent = await Tool.StartAsync();
        var value = Tool.Answers(3, 1);
        foreach (var answer in (string[])["", value["enc::v3::".Length..], value + "\nmore"])
        {
            Tool.Write("encrypt.out", answer + "\n");
            Assert.Throws<FormatException>(() => agent.Encrypt("x", "name"));
        }

        // Another version, and lengths that take as many characters.
        foreach (var (version, length) in ((int, int)[])[(4, 1), (3, 0), (3, 2)])
        {
            Tool.Answers(version, length);
            Assert.Throws<PipelineAgentException>(() => agent.Encrypt("x", "name"));
        }
    }

    [LinuxFact]
    public async Task Encrypt_RefusesAValueOverTheHostsFormatLimit()
    {
        await using var agent = await Tool.StartAsync();
        await using var wider = await PipelineAgent.StartAsync(Tool.Options(formatProvider: new DefaultFormatProvider(8192)));
        var value = new string('x', 4000);
        var want = Tool.Answers(3, value.Length);
        Assert.Throws<FormatException>(() => agent.Encrypt(value, "name"));
        Assert.Equal(want, wider.Encrypt(value, "name"));
    }

    [LinuxFact]
    public async Task Encrypt_RefusesBadArguments_WithoutRunningTheTool()
    {
        await using var agent = await Tool.StartAsync();
        foreach (var name in (string[])["", "\ud800", "private\0name"])
            Assert.DoesNotContain("private", Assert.ThrowsAny<ArgumentException>(() => agent.Encrypt("x", name)).ToString());
        foreach (var value in (string[])["\ud800", new string('x', PipelineAgent.MaxPlaintextLength + 1)])
            Assert.Throws<ArgumentException>(() => agent.Encrypt(value, "name"));
        Assert.Equal(["start"], Tool.Calls);
    }

    [LinuxFact]
    public async Task Encrypt_NeverQuotesTheNameOrTheValue_WhenTheToolHangsOrIsGone()
    {
        await using var agent = await PipelineAgent.StartAsync(Tool.Options(callTimeout: TimeSpan.FromSeconds(3)));
        Tool.Write("encrypt.sh", "sleep 30"); // sleep, left behind, holds the pipes open
        var started = Stopwatch.StartNew();
        var hung = Assert.Throws<PipelineAgentException>(() => agent.Encrypt("s3cret", "private-name"));
        Assert.True(started.Elapsed < TimeSpan.FromSeconds(20));
        Assert.Contains("took over 3 seconds", hung.Message);

        Tool.Remove("tool");
        var gone = Assert.Throws<FileNotFoundException>(() => agent.Encrypt("s3cret", "private-name"));
        foreach (var error in (Exception[])[hung, gone])
        {
            Assert.DoesNotContain("private-name", error.ToString());
            Assert.DoesNotContain("s3cret", error.ToString());
        }
    }

    [LinuxFact]
    public async Task Encrypt_GivesTheReason_OfAToolThatEndsWithoutReadingTheValue()
    {
        await using var agent = await Tool.StartAsync();
        Tool.Write("unread", "");
        Tool.Write("encrypt.sh", "echo 'the agent has ended' >&2; exit 1");
        var error = Assert.Throws<PipelineToolException>(() => agent.Encrypt(new string('x', PipelineAgent.MaxPlaintextLength), "name"));
        Assert.Equal("the agent has ended", error.ToolMessage);
    }

    [LinuxFact]
    public async Task Encrypt_RefusesOutputPastTheLimit()
    {
        await using var agent = await Tool.StartAsync();
        Tool.Write("encrypt.sh", "head -c 5000000 /dev/zero");
        Assert.Contains("printed over", Assert.Throws<PipelineAgentException>(() => agent.Encrypt("x", "name")).Message);
    }

    [LinuxFact]
    public async Task Encrypt_TracesAFailure_WithoutTheName()
    {
        var recorded = new List<string>();
        using var listener = new ActivityListener
        {
            ShouldListenTo = source => source == HkdfGuardTelemetry.DataProtection.ActivitySource,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = activity =>
            {
                lock (recorded)
                    recorded.Add(activity.StatusDescription + string.Join(' ', activity.Events.SelectMany(e => e.Tags).Select(t => t.Value)));
            },
        };
        ActivitySource.AddActivityListener(listener);

        await using var agent = await Tool.StartAsync();
        Tool.Write("encrypt.sh", "echo 'error: private-name is refused' >&2; exit 1");
        Assert.Contains("private-name", Assert.Throws<PipelineToolException>(() => agent.Encrypt("x", "private-name")).Message);
        lock (recorded)
        {
            Assert.Contains(recorded, text => text.Contains("[redacted] is refused"));
            Assert.DoesNotContain(recorded, text => text.Contains("private-name"));
            recorded.Clear();
        }

        // Asked to, it names it; the value, never.
        HkdfGuardTelemetry.DataProtection.EnableSensitiveLogging = true;
        try
        {
            Assert.Throws<PipelineToolException>(() => agent.Encrypt("s3cret", "private-name"));
        }
        finally
        {
            HkdfGuardTelemetry.DataProtection.EnableSensitiveLogging = false;
        }

        lock (recorded)
        {
            Assert.Contains(recorded, text => text.Contains("private-name"));
            Assert.DoesNotContain(recorded, text => text.Contains("s3cret"));
        }
    }

    [LinuxFact]
    public async Task Stop_EndsTheAgentOnce_AndEncryptingAndExporting()
    {
        var agent = await Tool.StartAsync();
        await Task.WhenAll(agent.StopAsync(), agent.StopAsync());
        Assert.Equal(["start", "stop"], Tool.Calls);
        Assert.Contains("has been", Assert.Throws<InvalidOperationException>(() => agent.Encrypt("x", "name")).Message);
        await Assert.ThrowsAsync<InvalidOperationException>(() => agent.ExportSealedAsync("out", Seal));

        await agent.DisposeAsync();
        await agent.DisposeAsync();
        Assert.Equal(["start", "stop"], Tool.Calls);
        Assert.Throws<ObjectDisposedException>(() => agent.Encrypt("x", "name"));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => agent.ExportSealedAsync("out", Seal));
    }

    [LinuxFact]
    public async Task Stop_WaitsForAnEncryptUnderWay_AndLetsNoOtherBegin()
    {
        await using var agent = await Tool.StartAsync();
        var want = Tool.Answers(3, 1);
        Tool.Write("encrypt.sh", "while [ ! -f \"$here/go\" ]; do sleep 0.01; done");
        var encrypting = Task.Run(() => agent.Encrypt("x", "name"));
        await FakeTool.UntilAsync(() => Tool.Calls is ["start", "encrypt"]);

        var stopping = agent.StopAsync();
        Assert.Contains("is being", Assert.Throws<InvalidOperationException>(() => agent.Encrypt("x", "name")).Message);
        Assert.False(stopping.IsCompleted);
        Assert.Equal(["start", "encrypt"], Tool.Calls);

        Tool.Write("go", "");
        Assert.Equal(want, await encrypting);
        await stopping;
        Assert.Equal(["start", "encrypt", "stop"], Tool.Calls);
    }

    [LinuxFact]
    public async Task Stop_SucceedsOnceTheAgentIsGone_AndOnlyThen()
    {
        Tool.Write("stop.sh", "echo 'error: no' >&2; exit 1");
        var agent = await Tool.StartAsync();
        var disposed = await Tool.StartAsync();
        using (var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified))
        {
            listener.Bind(new UnixDomainSocketEndPoint(Tool.Socket));
            listener.Listen();
            await Assert.ThrowsAsync<PipelineToolException>(() => agent.StopAsync());

            // Disposing reports it only to a trace.
            using var activity = new Activity("test").Start();
            await disposed.DisposeAsync();
            Assert.Single(activity.Events);
        }

        // Its socket deleted, as an agent does when its lifetime is over.
        File.Delete(Tool.Socket);
        await agent.StopAsync();

        // Killed, an agent leaves its socket behind with nothing listening.
        var killed = await Tool.StartAsync();
        using (var unlistened = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified))
        {
            unlistened.Bind(new UnixDomainSocketEndPoint(Tool.Socket));
            await killed.StopAsync();
        }
    }

    [LinuxTheory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Export_ReturnsEachHostsFiles_AndEndsTheAgent(bool signed)
    {
        await using var agent = await Tool.StartAsync();
        Tool.Exports(FakeTool.Manifest(signed));
        var release = await agent.ExportSealedAsync(Tool.Out, signed ? Seal : new ExportSealedOptions { ExpiresIn = Seal.ExpiresIn, SignerPublicKeyFile = "/k/s.pub" });

        string[] signer = signed ? ["--sign-key", "/k/s.key"] : ["--unsigned", "--signer-public-key", "/k/s.pub"];
        Assert.Equal(["export", "--agent", Tool.Socket, "--out", Tool.Out, "--expires-in", "900", .. signer], Tool.Lines("export.args"));
        Assert.Equal((Tool.Out, Path.Join(Tool.Out, "manifest.json"), "ab", signed),
            (release.Folder, release.ManifestFile, release.SignerFingerprint, release.Signed));
        var host = Assert.Single(release.Hosts);
        var folder = Path.Join(Tool.Out, "hosts", "orders-01");
        Assert.Equal(("orders-01", Path.Join(folder, "dek.envelope"), "cd", "ef"), (host.Name, host.EnvelopeFile, host.DeliveryKeyId, host.EnvelopeId));
        Assert.Equal(signed ? (null, null) : (Path.Join(folder, "dek.message"), Path.Join(folder, "dek.mu")), (host.MessageFile, host.MuFile));
        Assert.Equal((100, 1000), (host.CreatedAt.ToUnixTimeSeconds(), host.ExpiresAt.ToUnixTimeSeconds()));

        Assert.Throws<InvalidOperationException>(() => agent.Encrypt("x", "name"));
        await agent.StopAsync();
        Assert.DoesNotContain("stop", Tool.Calls);
    }

    [LinuxFact]
    public async Task Export_CanBeMadeAgain_OnceRefusedOrCancelled()
    {
        await using var agent = await Tool.StartAsync();
        Tool.Write("export.sh", "echo 'error: no key' >&2; exit 1");
        Assert.Equal("no key", (await Assert.ThrowsAsync<PipelineToolException>(() => agent.ExportSealedAsync(Tool.Out, Seal))).ToolMessage);

        Tool.Write("export.sh", "sleep 30"); // sleep, left behind, holds the pipes open
        using var cancel = new CancellationTokenSource();
        var started = Stopwatch.StartNew();
        var exporting = agent.ExportSealedAsync(Tool.Out, Seal, cancel.Token);
        await FakeTool.UntilAsync(() => Tool.Calls is ["start", "export", "export"]);
        await cancel.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => exporting);
        Assert.True(started.Elapsed < TimeSpan.FromSeconds(20));

        Tool.Answers(3, 1);
        agent.Encrypt("x", "name");
        Tool.Exports(FakeTool.Manifest());
        await agent.ExportSealedAsync(Tool.Out, Seal);
    }

    [LinuxFact]
    public async Task Export_RefusesOptions_WithoutRunningTheTool()
    {
        await using var agent = await Tool.StartAsync();
        var time = Seal.ExpiresIn;
        (string, ExportSealedOptions)[] refused =
        [
            ("out", null!), ("", Seal), (null!, Seal), ("out", new() { ExpiresIn = TimeSpan.Zero, SigningKeyFile = "k" }), ("out", new() { ExpiresIn = time }),
            ("out", new() { ExpiresIn = time, SigningKeyFile = "k", SignerPublicKeyFile = "p" }), ("out", new() { ExpiresIn = time, SigningKeyFile = "" }),
        ];
        foreach (var (folder, options) in refused)
            await Assert.ThrowsAnyAsync<ArgumentException>(() => agent.ExportSealedAsync(folder, options));
        Assert.Equal(["start"], Tool.Calls);
    }

    [LinuxFact]
    public async Task Export_RefusesAReleaseItCannotTrust()
    {
        var good = FakeTool.Manifest();
        string[] refused =
        [
            "", "{", "[]", "null", new string('[', 200_000), good.Replace("manifest-v1", "manifest-v2"), good.Replace("\"sealed\"", "\"plain\""),
            FakeTool.Manifest(signed: false), good.Replace("true", "1"), good.Replace("\"hosts\"", "\"others\""),
            FakeTool.Manifest(host: "../orders-01"), FakeTool.Manifest(host: "."), FakeTool.Manifest(host: ".."), FakeTool.Manifest(host: ""),
            FakeTool.Manifest(host: "orders-02"), FakeTool.Manifest(host: "/" + new string('x', 200)),
            good.Replace("1000", "\"1000\""), good.Replace("1000", "1.5"), good.Replace("1000", new string('9', 15)),
            good.Replace("\"cd\"", "1"), good.Replace("\"cd\"", "null"), good.Replace("{\"name\"", "1, {\"name\""),
            good[..good.IndexOf("[{", StringComparison.Ordinal)] + "[]}",
        ];
        foreach (var manifest in refused)
        {
            Assert.NotEqual(good, manifest);
            await using var agent = await Tool.StartAsync();
            Tool.Exports(manifest);
            var error = await Assert.ThrowsAsync<PipelineAgentException>(() => agent.ExportSealedAsync(Tool.Out, Seal));
            Assert.Contains("start again with a new agent", error.Message);
        }

        Assert.DoesNotContain("stop", Tool.Calls);
    }

    [LinuxTheory]
    [InlineData(": > \"$out/hosts/orders-01/dek.envelope\"")]                                                 // empty
    [InlineData("ln -sf /etc/hostname \"$out/hosts/orders-01/dek.envelope\"")]                                // a link
    [InlineData("rm \"$out/hosts/orders-01/dek.envelope\"; mkdir \"$out/hosts/orders-01/dek.envelope\"")]     // a folder
    [InlineData("rm \"$out/manifest.json\"")]
    [InlineData("truncate -s 67108865 \"$out/manifest.json\"")]                                               // over the limit
    public async Task Export_RefusesAReleaseWithoutItsFiles(string damage)
    {
        await using var agent = await Tool.StartAsync();
        Tool.Exports(FakeTool.Manifest());
        Tool.Write("export.sh", Encoding.UTF8.GetString(Tool.Read("export.sh")) + "\n" + damage);
        await Assert.ThrowsAsync<PipelineAgentException>(() => agent.ExportSealedAsync(Tool.Out, Seal));
    }
}
