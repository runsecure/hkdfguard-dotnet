using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using HkdfGuard.Integration.HashiCorpVault.Test.TestHelpers;
using Microsoft.Extensions.Logging;

namespace HkdfGuard.Integration.HashiCorpVault.Test;

/// <summary>
/// How the client secures its connection beyond the defaults: a custom CA only vouches for TLS
/// server certificates, a supplied handler is never reconfigured behind its owner's back, skipping
/// verification is always logged, and a handler whose redirect behaviour can't be read is refused.
/// </summary>
public class VaultTlsHardeningTests
{
    private const string ServerAuth = "1.3.6.1.5.5.7.3.1";
    private const string ClientAuth = "1.3.6.1.5.5.7.3.2";

    private static async Task<HkdfGuard.Abstractions.IDataProtector> ProtectorAsync()
        => (await TestRing.CreateAsync()).CreateProtector(VaultClient.TokenPurpose);

    [Theory]
    [InlineData(null, true)] // no EKU extension: valid for every purpose, as RFC 5280 says
    [InlineData(ServerAuth, true)]
    [InlineData(ClientAuth, false)]
    public void ACustomCa_VouchesOnlyForCertificatesIssuedForTlsServers(string? eku, bool trusted)
    {
        using var ca = CreateCa();
        using var leaf = CreateLeaf(ca, "vault.test", eku);
        var handler = new SocketsHttpHandler();
        new VaultTlsOptions { ServerCertificatePem = Encoding.UTF8.GetBytes(ca.ExportCertificatePem()) }.ApplyTo(handler, supplied: false);

        Assert.Equal(trusted, handler.SslOptions.RemoteCertificateValidationCallback!(this, leaf, null, SslPolicyErrors.RemoteCertificateChainErrors));
    }

    [Fact]
    public async Task InsecureSkipVerify_IsRefusedForASuppliedHandler_AndLeavesItUntouched()
    {
        var supplied = new SocketsHttpHandler { AllowAutoRedirect = false };
        var protector = await ProtectorAsync();

        var ex = Assert.Throws<ArgumentException>(() => new VaultClient(protector, new VaultClientOptions
        {
            HttpMessageHandler = supplied,
            Tls = new VaultTlsOptions { InsecureSkipVerify = true },
        }));

        Assert.Contains("InsecureSkipVerify", ex.Message);
        Assert.Null(supplied.SslOptions.RemoteCertificateValidationCallback);
        Assert.Throws<ArgumentException>(() => VaultHttp.CreateHttpClient(null, supplied, new VaultTlsOptions { InsecureSkipVerify = true }));
    }

    [Fact]
    public async Task InsecureSkipVerify_OnTheClientsOwnHandler_IsLoggedAsAWarning()
    {
        var logger = new ListLogger();

        using var client = new VaultClient(await ProtectorAsync(),
            new VaultClientOptions { Tls = new VaultTlsOptions { InsecureSkipVerify = true } }, logger);
        using var http = VaultHttp.CreateHttpClient(null, null, new VaultTlsOptions { InsecureSkipVerify = true }, logger);

        Assert.Equal(2, logger.Entries.Count(e => e.Level == LogLevel.Warning && e.Message.Contains("not being verified", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task ASuppliedHandlersOwnValidationCallback_IsNeverReplaced()
    {
        using var ca = CreateCa();
        RemoteCertificateValidationCallback owners = (_, _, _, _) => false;
        var supplied = new SocketsHttpHandler { AllowAutoRedirect = false, SslOptions = { RemoteCertificateValidationCallback = owners } };
        var tls = new VaultTlsOptions { ServerCertificatePem = Encoding.UTF8.GetBytes(ca.ExportCertificatePem()) };

        var protector = await ProtectorAsync();
        Assert.Throws<ArgumentException>(() => new VaultClient(protector, new VaultClientOptions { HttpMessageHandler = supplied, Tls = tls }));
        Assert.Throws<ArgumentException>(() => VaultHttp.CreateHttpClient(null, supplied, tls));

        Assert.Same(owners, supplied.SslOptions.RemoteCertificateValidationCallback);
    }

    [Fact]
    public async Task TwoClientsSharingOneSuppliedHandler_TheSecondIsRefused()
    {
        using var ca = CreateCa();
        using var otherCa = CreateCa();
        var supplied = new SocketsHttpHandler { AllowAutoRedirect = false };
        var protector = await ProtectorAsync();

        using var first = new VaultClient(protector, new VaultClientOptions
        {
            HttpMessageHandler = supplied,
            Tls = new VaultTlsOptions { ServerCertificatePem = Encoding.UTF8.GetBytes(ca.ExportCertificatePem()) },
        });
        var configured = supplied.SslOptions.RemoteCertificateValidationCallback;
        Assert.NotNull(configured);

        // A second client trusting another CA would otherwise silently change what the first trusts.
        Assert.Throws<ArgumentException>(() => new VaultClient(protector, new VaultClientOptions
        {
            HttpMessageHandler = supplied,
            Tls = new VaultTlsOptions { ServerCertificatePem = Encoding.UTF8.GetBytes(otherCa.ExportCertificatePem()) },
        }));
        Assert.Same(configured, supplied.SslOptions.RemoteCertificateValidationCallback);
    }

    [Fact]
    public async Task ASuppliedHandlersOwnClientCertificateAndConnectCallbacks_AreNeverReplaced()
    {
        using var ca = CreateCa();
        using var leaf = CreateLeaf(ca, "client", eku: null, out var key);
        var tls = new VaultTlsOptions
        {
            ClientCertificatePem = Encoding.UTF8.GetBytes(leaf.ExportCertificatePem()),
            ClientCertificateKeyPem = Encoding.UTF8.GetBytes(key.ExportPkcs8PrivateKeyPem()),
        };
        LocalCertificateSelectionCallback select = (_, _, _, _, _) => null!;
        var withSelection = new SocketsHttpHandler { AllowAutoRedirect = false, SslOptions = { LocalCertificateSelectionCallback = select } };
        Func<SocketsHttpConnectionContext, CancellationToken, ValueTask<Stream>> connect = (_, _) => throw new NotSupportedException();
        var withConnect = new SocketsHttpHandler { AllowAutoRedirect = false, ConnectCallback = connect };
        var protector = await ProtectorAsync();

        Assert.Throws<ArgumentException>(() => new VaultClient(protector, new VaultClientOptions { HttpMessageHandler = withSelection, Tls = tls }));
        Assert.Throws<ArgumentException>(() => new VaultClient(protector, new VaultClientOptions
        {
            HttpMessageHandler = withConnect,
            Address = new Uri("unix:///var/run/vault.sock"),
        }));

        Assert.Same(select, withSelection.SslOptions.LocalCertificateSelectionCallback);
        Assert.Same(connect, withConnect.ConnectCallback);
    }

    [Fact]
    public async Task AClientCertificateFromPem_IsStillPresented_WithItsKey()
    {
        using var ca = CreateCa();
        using var leaf = CreateLeaf(ca, "client", eku: ClientAuth, out var key);
        var handler = new SocketsHttpHandler();
        new VaultTlsOptions
        {
            ClientCertificatePem = Encoding.UTF8.GetBytes(leaf.ExportCertificatePem()),
            ClientCertificateKeyPem = Encoding.UTF8.GetBytes(key.ExportPkcs8PrivateKeyPem()),
        }.ApplyTo(handler, supplied: false);

        var presented = Assert.IsType<X509Certificate2>(handler.SslOptions.LocalCertificateSelectionCallback!(this, "vault.test", [], null, []));
        Assert.Equal(leaf.Thumbprint, presented.Thumbprint);
        Assert.True(presented.HasPrivateKey);
        using var signer = presented.GetECDsaPrivateKey()!;
        Assert.True(key.VerifyData("probe"u8, signer.SignData("probe"u8, HashAlgorithmName.SHA256), HashAlgorithmName.SHA256));
        await Task.CompletedTask;
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(false, false)]
    public void AnUnknownHandler_IsAskedThroughItsOwnRedirectProperty(bool automaticRedirection, bool follows)
        => Assert.Equal(follows, VaultHttp.FollowsRedirects(new WinHttpLikeHandler { AutomaticRedirection = automaticRedirection }));

    [Fact]
    public async Task AnUnknownHandlerWithNoRedirectProperty_CountsAsFollowingRedirects_AndIsRefused()
    {
        var opaque = new PassThrough { InnerHandler = new OpaqueHandler() };

        Assert.True(VaultHttp.FollowsRedirects(opaque));
        Assert.Throws<ArgumentException>(() => VaultHttp.CheckRedirects(opaque, allowRedirects: false, "options"));
        VaultHttp.CheckRedirects(opaque, allowRedirects: true, "options");
        var protector = await ProtectorAsync();
        Assert.Throws<ArgumentException>(() => new VaultClient(protector, new VaultClientOptions { HttpMessageHandler = opaque }));
    }

    [HkdfGuard.SecureFile.Test.TestHelpers.NotRootFact]
    public async Task EveryTlsFile_IsReadThroughTrustedFile_RefusedUnlessItsWriterIsTrusted()
    {
        // The test's own files, which only an administrator - or a FileTrust naming their owner -
        // is trusted to have written.
        using var folder = new HkdfGuard.SecureFile.Test.TestHelpers.TrustedTempDirectory();
        using var ca = CreateCa();
        using var leaf = CreateLeaf(ca, "client", ClientAuth, out var key);
        var caFile = folder.Write("ca.pem", ca.ExportCertificatePem());
        var caDirectory = Path.Combine(folder.Path, "cas");
        Directory.CreateDirectory(caDirectory);
        File.WriteAllText(Path.Combine(caDirectory, "ca.pem"), ca.ExportCertificatePem());
        var certificateFile = folder.Write("cert.pem", leaf.ExportCertificatePem());
        var keyFile = folder.Write("key.pem", key.ExportPkcs8PrivateKeyPem());
        var protector = (await TestRing.CreateAsync()).CreateProtector(VaultTlsOptions.PasswordPurpose);
        var password = VaultTlsOptions.ProtectPassword(protector, "store-secret");
        using (var withKey = leaf.CopyWithPrivateKey(key))
            folder.Write("client.p12", withKey.Export(X509ContentType.Pkcs12, "store-secret")!);
        folder.Write("trust.p12", new X509Certificate2Collection(X509CertificateLoader.LoadCertificate(ca.RawData)).Export(X509ContentType.Pkcs12, "store-secret")!);

        Func<VaultTlsOptions>[] everyFile =
        [
            () => new VaultTlsOptions { ServerCertificateFile = caFile },
            () => new VaultTlsOptions { ServerCertificateDirectory = caDirectory },
            () => new VaultTlsOptions { ClientCertificateFile = certificateFile, ClientCertificateKeyPem = Encoding.UTF8.GetBytes(key.ExportPkcs8PrivateKeyPem()) },
            () => new VaultTlsOptions { ClientCertificatePem = Encoding.UTF8.GetBytes(leaf.ExportCertificatePem()), ClientCertificateKeyFile = keyFile },
            () => new VaultTlsOptions { TrustStoreFile = Path.Combine(folder.Path, "trust.p12"), TrustStorePassword = password, PasswordProtector = protector },
            () => new VaultTlsOptions { ClientKeyStoreFile = Path.Combine(folder.Path, "client.p12"), ClientKeyStorePassword = password, PasswordProtector = protector },
        ];
        foreach (var tls in everyFile)
        {
            var refused = Assert.Throws<ArgumentException>(() => tls().ApplyTo(new SocketsHttpHandler(), supplied: false));
            Assert.IsType<UnauthorizedAccessException>(refused.InnerException);

            var trusted = tls();
            trusted.FileTrust = folder.Trust;
            trusted.ApplyTo(new SocketsHttpHandler(), supplied: false);
        }
    }

    [Fact]
    public async Task TheClientCertificate_IsDisposedWithTheClient_NotBefore_AndASuppliedHandlerOutlivesIt()
    {
        using var ca = CreateCa();
        using var leaf = CreateLeaf(ca, "client", ClientAuth, out var key);
        var tls = new VaultTlsOptions
        {
            ClientCertificatePem = Encoding.UTF8.GetBytes(leaf.ExportCertificatePem()),
            ClientCertificateKeyPem = Encoding.UTF8.GetBytes(key.ExportPkcs8PrivateKeyPem()),
        };
        using var handler = new SocketsHttpHandler { AllowAutoRedirect = false };
        var client = new VaultClient(await ProtectorAsync(), new VaultClientOptions { HttpMessageHandler = handler, Tls = tls });
        var presented = Assert.IsType<X509Certificate2>(handler.SslOptions.LocalCertificateSelectionCallback!(this, "vault.test", [], null, []));
        Assert.True(presented.HasPrivateKey);

        client.Clone().Dispose();
        Assert.NotEqual(IntPtr.Zero, presented.Handle);

        client.Dispose();
        Assert.Equal(IntPtr.Zero, presented.Handle);
        handler.SslOptions = handler.SslOptions; // not disposed: this would throw ObjectDisposedException
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void CreateHttpClient_DisposesItsClientCertificateWithTheHttpClient_AndOnlyItsOwnHandler(bool supply)
    {
        using var ca = CreateCa();
        using var leaf = CreateLeaf(ca, "client", ClientAuth, out var key);
        var tls = new VaultTlsOptions
        {
            ClientCertificatePem = Encoding.UTF8.GetBytes(leaf.ExportCertificatePem()),
            ClientCertificateKeyPem = Encoding.UTF8.GetBytes(key.ExportPkcs8PrivateKeyPem()),
        };
        using var supplied = new SocketsHttpHandler { AllowAutoRedirect = false };

        var http = VaultHttp.CreateHttpClient(null, supply ? supplied : null, tls);
        var owner = Assert.IsType<VaultHttp.CertificateOwner>(typeof(HttpMessageInvoker)
            .GetField("_handler", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!.GetValue(http));
        var sockets = VaultHttp.SocketsHandler(owner, "test");
        var presented = Assert.IsType<X509Certificate2>(sockets.SslOptions.LocalCertificateSelectionCallback!(this, "vault.test", [], null, []));

        http.Dispose();

        Assert.Equal(IntPtr.Zero, presented.Handle);
        if (supply)
            sockets.SslOptions = sockets.SslOptions; // the caller's: still usable
        else
            Assert.Throws<ObjectDisposedException>(() => sockets.SslOptions = sockets.SslOptions);
    }

    [MacOsFact]
    public async Task OnMacOs_TheClientKeysTemporaryKeychain_IsGoneOnceTheClientIsDisposed()
    {
        // .NET keeps a certificate's private key on macOS in a temporary keychain file, deleted only
        // when the certificate is disposed: a client that never disposed it left one per process.
        using var ca = CreateCa();
        using var leaf = CreateLeaf(ca, "client", ClientAuth, out var key);
        var tls = new VaultTlsOptions
        {
            ClientCertificatePem = Encoding.UTF8.GetBytes(leaf.ExportCertificatePem()),
            ClientCertificateKeyPem = Encoding.UTF8.GetBytes(key.ExportPkcs8PrivateKeyPem()),
        };
        var protector = await ProtectorAsync();
        var before = Keychains();

        var client = new VaultClient(protector, new VaultClientOptions { Tls = tls });
        Assert.NotEmpty(Keychains().Except(before));
        client.Dispose();

        Assert.Empty(Keychains().Except(before));

        static string[] Keychains() => Directory.GetFiles(Path.GetTempPath(), "*.keychain");
    }

    [Fact]
    public async Task APemClientCertificate_IsPresentedInARealHandshake()
    {
        // The PEM key as CreateFromPem gives it - re-imported through PKCS#12 on Windows only, whose
        // SChannel can't sign with it - must still sign the handshake.
        using var ca = CreateCa();
        using var client = CreateLeaf(ca, "client", ClientAuth, out var key);
        using var server = TlsServer.Start(ca, "localhost", requireClientCertificate: true);
        using var handler = new SocketsHttpHandler { AllowAutoRedirect = false };
        // Disposed at the end, after the request: the handler presents it until then.
        using var presented = new VaultTlsOptions
        {
            ServerCertificatePem = Encoding.UTF8.GetBytes(ca.ExportCertificatePem()),
            ClientCertificatePem = Encoding.UTF8.GetBytes(client.ExportCertificatePem()),
            ClientCertificateKeyPem = Encoding.UTF8.GetBytes(key.ExportPkcs8PrivateKeyPem()),
        }.ApplyTo(handler, supplied: false);
        using var http = new HttpClient(handler, disposeHandler: false);

        using var response = await http.GetAsync($"https://localhost:{server.Port}/");

        Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(client.Subject, server.ClientSubject);
    }

    [Fact]
    public async Task TlsOptions_AppliedBeforeTheFirstRequest_TrustTheirCa()
    {
        using var ca = CreateCa();
        using var server = TlsServer.Start(ca, "localhost");
        var handler = new SocketsHttpHandler();
        new VaultTlsOptions { ServerCertificatePem = Encoding.UTF8.GetBytes(ca.ExportCertificatePem()) }.ApplyTo(handler, supplied: true);
        using var http = new HttpClient(handler, disposeHandler: true);

        using var response = await http.GetAsync($"https://localhost:{server.Port}/");
        Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task TlsOptions_ForAHandlerThatHasAlreadySentARequest_AreRefused_NotSilentlyIgnored()
    {
        // The runtime copies a handler's TLS settings at its first request, so these, set
        // afterwards, would never be used: the connection below would be checked against the
        // operating system's trust instead of the CA given.
        using var ca = CreateCa();
        using var server = TlsServer.Start(ca, "localhost");
        var handler = new SocketsHttpHandler();
        using var http = new HttpClient(handler, disposeHandler: true);
        // Any request starts the handler, even one that can't connect.
        await Assert.ThrowsAnyAsync<HttpRequestException>(() => http.GetAsync($"http://127.0.0.1:{TlsServer.ClosedPort()}/"));
        var tls = new VaultTlsOptions { ServerCertificatePem = Encoding.UTF8.GetBytes(ca.ExportCertificatePem()) };

        var refused = Assert.Throws<ArgumentException>(() => tls.ApplyTo(handler, supplied: true));
        Assert.Contains("already sent a request", refused.Message);
        Assert.Null(handler.SslOptions.RemoteCertificateValidationCallback);

        var protector = await ProtectorAsync();
        Assert.Throws<ArgumentException>(() => new VaultClient(protector, new VaultClientOptions
        {
            Address = new Uri($"https://localhost:{server.Port}"), HttpMessageHandler = handler, Tls = tls,
        }));
        Assert.Throws<ArgumentException>(() => VaultHttp.CreateHttpClient(null, handler, tls));
        Assert.Throws<ArgumentException>(() => new VaultClient(protector, new VaultClientOptions
        {
            Address = new Uri("unix:///run/vault.sock"), HttpMessageHandler = handler,
        }));
    }

    [Fact]
    public void TlsOptions_ForADisposedHandler_AreRefused()
    {
        var handler = new SocketsHttpHandler();
        handler.Dispose();

        Assert.Throws<ObjectDisposedException>(() => new VaultTlsOptions { ServerName = "vault.test" }.ApplyTo(handler, supplied: true));
    }

    private static X509Certificate2 CreateCa()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN=Test CA {Guid.NewGuid():N}", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    }

    private static X509Certificate2 CreateLeaf(X509Certificate2 ca, string dnsName, string? eku) => CreateLeaf(ca, dnsName, eku, out _);

    private static X509Certificate2 CreateLeaf(X509Certificate2 ca, string dnsName, string? eku, out ECDsa key)
    {
        key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={dnsName}", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(dnsName);
        request.CertificateExtensions.Add(names.Build());
        if (eku is not null)
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(eku)], false));
        return request.Create(ca, DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddHours(12), RandomNumberGenerator.GetBytes(8));
    }

    private sealed class PassThrough : DelegatingHandler;

    // Like WinHttpHandler: not a SocketsHttpHandler, with its own redirect switch.
    private sealed class WinHttpLikeHandler : HttpMessageHandler
    {
        public bool AutomaticRedirection { get; set; } = true;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => throw new NotSupportedException();
    }

    // A handler whose redirect behaviour can't be read at all.
    private sealed class OpaqueHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => throw new NotSupportedException();
    }

    private sealed class ListLogger : ILogger<VaultClient>
    {
        public List<(LogLevel Level, string Message)> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            => Entries.Add((logLevel, formatter(state, exception)));
    }

    // One HTTPS server on loopback answering every request with an empty 200, its certificate issued
    // by ca for dnsName.
    private sealed class TlsServer : IDisposable
    {
        private readonly System.Net.Sockets.TcpListener _listener;
        private readonly X509Certificate2 _certificate;
        private readonly CancellationTokenSource _stop = new();

        private TlsServer(X509Certificate2 certificate, bool requireClientCertificate = false)
        {
            _certificate = certificate;
            _requireClientCertificate = requireClientCertificate;
            _listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
            _listener.Start();
            _ = Task.Run(ServeAsync);
        }

        public int Port => ((System.Net.IPEndPoint)_listener.LocalEndpoint).Port;

        private readonly bool _requireClientCertificate;

        /// <summary>The subject of the client certificate presented last, when one is required.</summary>
        public string? ClientSubject { get; private set; }

        public static TlsServer Start(X509Certificate2 ca, string dnsName, bool requireClientCertificate)
        {
            using var leaf = CreateLeaf(ca, dnsName, ServerAuth, out var key);
            using (key)
            using (var withKey = leaf.CopyWithPrivateKey(key))
                return new TlsServer(X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pfx), null), requireClientCertificate);
        }

        public static TlsServer Start(X509Certificate2 ca, string dnsName)
        {
            using var leaf = CreateLeaf(ca, dnsName, ServerAuth, out var key);
            using (key)
            using (var withKey = leaf.CopyWithPrivateKey(key))
                // Through PKCS#12, as SslStream needs a key it can use as a server on every platform.
                return new TlsServer(X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pfx), null));
        }

        public static int ClosedPort()
        {
            var probe = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
            probe.Start();
            var port = ((System.Net.IPEndPoint)probe.LocalEndpoint).Port;
            probe.Stop();
            return port;
        }

        private async Task ServeAsync()
        {
            while (!_stop.IsCancellationRequested)
            {
                System.Net.Sockets.TcpClient connection;
                try
                {
                    connection = await _listener.AcceptTcpClientAsync(_stop.Token);
                }
                catch (Exception)
                {
                    return;
                }

                _ = Task.Run(async () =>
                {
                    using (connection)
                    {
                        try
                        {
                            await using var tls = new SslStream(connection.GetStream(), false, (_, presented, _, _) =>
                            {
                                ClientSubject = presented?.Subject;
                                return !_requireClientCertificate || presented is not null;
                            });
                            await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                            {
                                ServerCertificate = _certificate,
                                ClientCertificateRequired = _requireClientCertificate,
                            });
                            var buffer = new byte[4096];
                            var read = 0;
                            while (!Encoding.ASCII.GetString(buffer, 0, read).Contains("\r\n\r\n", StringComparison.Ordinal))
                            {
                                var n = await tls.ReadAsync(buffer.AsMemory(read));
                                if (n == 0)
                                    return;
                                read += n;
                            }
                            await tls.WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8.ToArray());
                        }
                        catch (Exception)
                        {
                            // The client refused the certificate, or went away.
                        }
                    }
                });
            }
        }

        public void Dispose()
        {
            _stop.Cancel();
            _listener.Stop();
            _certificate.Dispose();
            _stop.Dispose();
        }
    }

    private sealed class MacOsFactAttribute : FactAttribute
    {
        public override string? Skip
        {
            get => base.Skip ?? (OperatingSystem.IsMacOS() ? null : "macOS only: its temporary keychain files.");
            set => base.Skip = value;
        }
    }
}
