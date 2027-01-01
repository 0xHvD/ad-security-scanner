using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ADSecurityScanner.Core.Adapters.Helpers;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>
/// The probes that talk to real endpoints, run against local servers: a TLS listener with a generated certificate, an HTTP listener
/// that imitates the web enrollment site, and the parser of the CA security descriptor.
/// </summary>
public class HostProbeTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);

    private static X509Certificate2 CreateCertificate(string commonName, params string[] dnsNames)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest($"CN={commonName}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var alternative = new SubjectAlternativeNameBuilder();
        foreach (var name in dnsNames)
        {
            alternative.AddDnsName(name);
        }

        request.CertificateExtensions.Add(alternative.Build());
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), null);
    }

    /// <summary>Starts a TLS server that completes handshakes with the given certificate and protocols until disposed.</summary>
    private sealed class TlsServer : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _stop = new();
        private readonly Task _loop;

        public TlsServer(X509Certificate2 certificate, SslProtocols protocols)
        {
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _loop = Task.Run(async () =>
            {
                while (!_stop.IsCancellationRequested)
                {
                    TcpClient client;
                    try
                    {
                        client = await _listener.AcceptTcpClientAsync(_stop.Token);
                    }
                    catch (OperationCanceledException)
                    {
                        return;
                    }

                    _ = Task.Run(async () =>
                    {
                        using (client)
                        {
                            try
                            {
                                using var ssl = new SslStream(client.GetStream(), false);
                                await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = certificate, EnabledSslProtocols = protocols }, _stop.Token);
                            }
                            catch (Exception)
                            {
                                // a failed handshake is exactly what the probe provokes for protocols the server refuses
                            }
                        }
                    });
                }
            });
        }

        public int Port { get; }

        public void Dispose()
        {
            _stop.Cancel();
            _listener.Stop();
            try
            {
                _loop.Wait(TimeSpan.FromSeconds(2));
            }
            catch (AggregateException)
            {
            }
        }
    }

    // ---- TLS probe ----

    [Fact]
    public async Task The_probe_reads_protocol_support_and_the_certificate_of_a_tls_server()
    {
        using var certificate = CreateCertificate("localhost", "localhost", "ldap.test");
        using var server = new TlsServer(certificate, SslProtocols.Tls12);

        var endpoint = await TlsEndpointProbe.ProbeAsync("localhost", server.Port, "LDAPS", Timeout, CancellationToken.None);

        Assert.True(endpoint.Reachable);
        Assert.Equal("LDAPS", endpoint.Role);
        Assert.True(endpoint.Accepts("TLS 1.2"));
        Assert.False(endpoint.Accepts("TLS 1.3"));
        Assert.False(endpoint.Accepts("TLS 1.0"));
        Assert.False(endpoint.Accepts("TLS 1.1"));
        Assert.Equal(TlsEndpointInfo.ProtocolNames, endpoint.Protocols.Select(p => p.Protocol));
        Assert.NotNull(endpoint.Certificate);
        Assert.Equal("CN=localhost", endpoint.Certificate!.Subject);
        Assert.True(endpoint.Certificate.IsSelfSigned);
        Assert.Equal("RSA", endpoint.Certificate.KeyAlgorithm);
        Assert.Equal(2048, endpoint.Certificate.KeySize);
        Assert.Equal("sha256", endpoint.Certificate.SignatureHash);
        Assert.Equal(new[] { "localhost", "ldap.test" }, endpoint.DnsNames);
        Assert.True(endpoint.HostNameMatches);
        Assert.False(endpoint.ChainTrusted);
    }

    [Theory]
    [InlineData("TLS 1.0")]
    [InlineData("TLS 1.1")]
    public async Task The_probe_reports_a_legacy_protocol_the_server_accepts_or_says_it_could_not_test_it(string name)
    {
#pragma warning disable SYSLIB0039 // the legacy protocols are what the probe has to find
        var protocol = name == "TLS 1.0" ? SslProtocols.Tls : SslProtocols.Tls11;
#pragma warning restore SYSLIB0039
        var localStackCanDoIt = await TlsEndpointProbe.LocalStackOffersAsync(protocol);
        using var certificate = CreateCertificate("localhost", "localhost");
        // a stack that cannot do the legacy protocol cannot serve it either, so the server then offers TLS 1.2 only; the enabled range
        // is contiguous because some platforms reject a gap (TLS 1.0 and 1.2 without 1.1)
#pragma warning disable SYSLIB0039
        var legacyRange = protocol == SslProtocols.Tls ? SslProtocols.Tls | SslProtocols.Tls11 : SslProtocols.Tls11;
#pragma warning restore SYSLIB0039
        using var server = new TlsServer(certificate, localStackCanDoIt ? legacyRange | SslProtocols.Tls12 : SslProtocols.Tls12);

        var endpoint = await TlsEndpointProbe.ProbeAsync("localhost", server.Port, "LDAPS", Timeout, CancellationToken.None);

        Assert.True(endpoint.Reachable);
        Assert.True(endpoint.Accepts("TLS 1.2"));
        var probe = Assert.Single(endpoint.Protocols, p => p.Protocol == name);
        if (localStackCanDoIt)
        {
            // the server offers the protocol and this host can ask for it: the probe must see it, and the check must fail on it
            Assert.Equal(TlsProtocolResult.Accepted, probe.Result);
            Assert.True(endpoint.Accepts(name));
        }
        else
        {
            // a stack that cannot offer the protocol must say so instead of reporting the server as safe
            Assert.Equal(TlsProtocolResult.NotTested, probe.Result);
            Assert.False(endpoint.Accepts(name));
        }
    }

    [Fact]
    public async Task The_probe_reports_a_name_mismatch()
    {
        using var certificate = CreateCertificate("other.example", "other.example");
        using var server = new TlsServer(certificate, SslProtocols.Tls12 | SslProtocols.Tls13);

        var endpoint = await TlsEndpointProbe.ProbeAsync("localhost", server.Port, "LDAPS", Timeout, CancellationToken.None);

        Assert.True(endpoint.Reachable);
        Assert.False(endpoint.HostNameMatches);
        Assert.True(endpoint.Accepts("TLS 1.2"));
    }

    [Fact]
    public async Task The_probe_reports_a_closed_port_as_not_reachable()
    {
        using var closed = new ClosedPort();

        var endpoint = await TlsEndpointProbe.ProbeAsync("127.0.0.1", closed.Port, "LDAPS", Timeout, CancellationToken.None);

        Assert.False(endpoint.Reachable);
        Assert.False(string.IsNullOrWhiteSpace(endpoint.Error));
        Assert.Null(endpoint.Certificate);
        Assert.All(endpoint.Protocols, p => Assert.NotEqual(TlsProtocolResult.Accepted, p.Result));
    }

    [Fact]
    public async Task The_probe_distinguishes_a_listener_that_does_not_speak_tls_from_a_closed_port()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var stop = new CancellationTokenSource();
        var accept = Task.Run(async () =>
        {
            try
            {
                while (!stop.IsCancellationRequested)
                {
                    using var client = await listener.AcceptTcpClientAsync(stop.Token);
                    await client.GetStream().WriteAsync("not tls\r\n"u8.ToArray(), stop.Token);
                }
            }
            catch (Exception)
            {
            }
        });

        try
        {
            var endpoint = await TlsEndpointProbe.ProbeAsync("127.0.0.1", port, "LDAPS", Timeout, CancellationToken.None);

            Assert.True(endpoint.Reachable);
            Assert.Null(endpoint.Certificate);
            Assert.Contains("handshake", endpoint.Error);
        }
        finally
        {
            stop.Cancel();
            listener.Stop();
            await accept;
        }
    }

    [Fact]
    public void Dns_names_are_read_from_the_subject_alternative_name_extension()
    {
        using var certificate = CreateCertificate("a", "a.example", "b.example");
        using var without = CreateCertificate("c");

        Assert.Equal(new[] { "a.example", "b.example" }, TlsEndpointProbe.ReadDnsNames(certificate));
        Assert.Empty(TlsEndpointProbe.ReadDnsNames(without));
    }

    // ---- CA security descriptor ----

    /// <summary>Builds a self-relative security descriptor with a DACL of (type, mask, sid bytes) entries.</summary>
    private static byte[] Descriptor(params (byte Type, uint Mask, byte[] Sid)[] aces)
    {
        var body = new List<byte>();
        foreach (var (type, mask, sid) in aces)
        {
            var size = (ushort)(8 + sid.Length);
            body.AddRange(new byte[] { type, 0 });
            body.AddRange(BitConverter.GetBytes(size));
            body.AddRange(BitConverter.GetBytes(mask));
            body.AddRange(sid);
        }

        var acl = new List<byte> { 2, 0 };
        acl.AddRange(BitConverter.GetBytes((ushort)(8 + body.Count)));
        acl.AddRange(BitConverter.GetBytes((ushort)aces.Length));
        acl.AddRange(new byte[] { 0, 0 });
        acl.AddRange(body);

        var header = new List<byte> { 1, 0 };
        header.AddRange(BitConverter.GetBytes((ushort)0x8004)); // self-relative, DACL present
        header.AddRange(new byte[12]);                          // no owner, group or SACL
        header.AddRange(BitConverter.GetBytes(20u));            // DACL directly behind the header
        header.AddRange(acl);
        return header.ToArray();
    }

    /// <summary>A copy of the descriptor whose control field (bytes 2 and 3 of the header) no longer says that a DACL is present.</summary>
    private static byte[] WithoutDacl(byte[] descriptor)
    {
        const int controlOffset = 2;
        var copy = (byte[])descriptor.Clone();
        BitConverter.GetBytes((ushort)0x8000).CopyTo(copy, controlOffset);   // self-relative only
        return copy;
    }

    private static byte[] Sid(ulong authority, params uint[] subAuthorities)
    {
        var bytes = new List<byte> { 1, (byte)subAuthorities.Length };
        for (var shift = 40; shift >= 0; shift -= 8)
        {
            bytes.Add((byte)(authority >> shift));
        }

        foreach (var sub in subAuthorities)
        {
            bytes.AddRange(BitConverter.GetBytes(sub));
        }

        return bytes.ToArray();
    }

    [Fact]
    public void The_ca_security_descriptor_is_read_into_rights_per_principal()
    {
        var bytes = Descriptor(
            (0, 0x1 | 0x2 | 0x100 | 0x200, Sid(5, 32, 544)),
            (0, 0x2 | 0x10000, Sid(5, 21, 1, 2, 3, 1150)),
            (1, 0x1, Sid(1, 0)),
            (2, 0xFFFF, Sid(5, 18)));

        var entries = CaSecurityDescriptorParser.Parse(bytes, sid => "name:" + sid);

        Assert.Equal(3, entries.Count);
        var admin = Assert.Single(entries, e => e.PrincipalSid == "S-1-5-32-544");
        Assert.Equal(CaAccessRights.ManageCa | CaAccessRights.ManageCertificates | CaAccessRights.Read | CaAccessRights.Enroll, admin.Rights);
        Assert.True(admin.IsAllow);
        Assert.Equal("name:S-1-5-32-544", admin.Principal);
        var delegated = Assert.Single(entries, e => e.PrincipalSid == "S-1-5-21-1-2-3-1150");
        Assert.Equal(CaAccessRights.ManageCertificates, delegated.Rights);
        var denied = Assert.Single(entries, e => e.PrincipalSid == "S-1-1-0");
        Assert.False(denied.IsAllow);
        Assert.Equal(CaAccessRights.ManageCa, denied.Rights);
    }

    [Fact]
    public void A_truncated_or_empty_ca_security_descriptor_yields_no_entries_instead_of_throwing()
    {
        var bytes = Descriptor((0, 0x1, Sid(5, 32, 544)), (0, 0x2, Sid(5, 32, 545)));

        Assert.Empty(CaSecurityDescriptorParser.Parse(Array.Empty<byte>(), sid => sid));
        Assert.Empty(CaSecurityDescriptorParser.Parse(bytes[..12], sid => sid));
        Assert.Single(CaSecurityDescriptorParser.Parse(bytes[..(bytes.Length - 6)], sid => sid));
        Assert.Empty(CaSecurityDescriptorParser.Parse(WithoutDacl(bytes), sid => sid));
    }

    // ---- web enrollment probe ----

    /// <summary>
    /// A loopback port that refuses connections and stays reserved: the socket is bound but never listens, so the port cannot be handed
    /// to another test between choosing it and probing it (a port that was only "free a moment ago" can be taken by then).
    /// </summary>
    private sealed class ClosedPort : IDisposable
    {
        private readonly Socket _socket = new(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);

        public ClosedPort()
        {
            _socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            Port = ((IPEndPoint)_socket.LocalEndPoint!).Port;
        }

        public int Port { get; }

        public void Dispose() => _socket.Dispose();
    }

    /// <summary>Starts the imitated enrollment site on a port the listener itself claimed; a port taken in the meantime is retried.</summary>
    private static async Task<(HttpListener Listener, Task Loop, int Port)> StartSiteAsync(Func<HttpListenerResponse, string> respond)
    {
        HttpListener? listener = null;
        var port = 0;
        for (var attempt = 0; listener is null; attempt++)
        {
            var candidate = new HttpListener();
            var probe = new TcpListener(IPAddress.Loopback, 0);
            probe.Start();
            port = ((IPEndPoint)probe.LocalEndpoint).Port;
            probe.Stop();
            candidate.Prefixes.Add($"http://localhost:{port}/");
            try
            {
                candidate.Start();
                listener = candidate;
            }
            catch (HttpListenerException) when (attempt < 10)
            {
                candidate.Close();
            }
        }

        var loop = Task.Run(async () =>
        {
            while (listener.IsListening)
            {
                HttpListenerContext context;
                try
                {
                    context = await listener.GetContextAsync();
                }
                catch (Exception)
                {
                    return;
                }

                var body = System.Text.Encoding.UTF8.GetBytes(respond(context.Response));
                context.Response.OutputStream.Write(body, 0, body.Length);
                context.Response.Close();
            }
        });
        await Task.Yield();
        return (listener, loop, port);
    }

    [Fact]
    public async Task The_web_enrollment_probe_reads_the_authentication_schemes_of_a_site_that_asks_for_credentials()
    {
        using var closedHttps = new ClosedPort();
        var (listener, loop, port) = await StartSiteAsync(response =>
        {
            response.StatusCode = 401;
            response.Headers.Add("WWW-Authenticate", "NTLM");
            response.Headers.Add("WWW-Authenticate", "Negotiate");
            return string.Empty;
        });
        try
        {
            var web = await CaWebEnrollmentProbe.ProbeAsync("localhost", Timeout, CancellationToken.None, httpPort: port, httpsPort: closedHttps.Port);

            Assert.True(web.HttpAvailable);
            Assert.Equal(new[] { "NTLM", "Negotiate" }, web.HttpAuthSchemes);
            Assert.False(web.AllowsAnonymous);
            Assert.False(web.HttpsAvailable);
            Assert.True(web.IsInstalled);
        }
        finally
        {
            listener.Stop();
            await loop;
        }
    }

    [Fact]
    public async Task The_web_enrollment_probe_treats_404_403_and_redirects_to_https_as_not_served_over_http()
    {
        foreach (var (status, redirects) in new[] { (404, false), (403, false), (302, true) })
        {
            using var closedHttps = new ClosedPort();
            var (listener, loop, port) = await StartSiteAsync(response =>
            {
                response.StatusCode = status;
                if (status == 302)
                {
                    response.RedirectLocation = "https://localhost/certsrv/";
                }

                return string.Empty;
            });
            try
            {
                var web = await CaWebEnrollmentProbe.ProbeAsync("localhost", Timeout, CancellationToken.None, httpPort: port, httpsPort: closedHttps.Port);

                Assert.False(web.HttpAvailable, $"status {status}");
                Assert.Equal(redirects, web.HttpRedirectsToHttps);
                Assert.False(web.IsInstalled);
            }
            finally
            {
                listener.Stop();
                await loop;
            }
        }
    }

    [Fact]
    public async Task The_web_enrollment_probe_flags_a_site_that_answers_without_credentials()
    {
        using var closedHttps = new ClosedPort();
        var (listener, loop, port) = await StartSiteAsync(response =>
        {
            response.StatusCode = 200;
            return "Microsoft Active Directory Certificate Services";
        });
        try
        {
            var web = await CaWebEnrollmentProbe.ProbeAsync("localhost", Timeout, CancellationToken.None, httpPort: port, httpsPort: closedHttps.Port);

            Assert.True(web.HttpAvailable);
            Assert.True(web.AllowsAnonymous);
        }
        finally
        {
            listener.Stop();
            await loop;
        }
    }

    [Fact]
    public async Task A_web_server_that_never_answers_is_reported_as_no_answer()
    {
        var silent = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        silent.Start();
        try
        {
            var port = ((System.Net.IPEndPoint)silent.LocalEndpoint).Port;

            var web = await CaWebEnrollmentProbe.ProbeAsync("127.0.0.1", TimeSpan.FromMilliseconds(300), CancellationToken.None, httpPort: port, httpsPort: port);

            Assert.False(web.IsInstalled);
            Assert.Equal(new[] { "HTTP", "HTTPS" }, web.NoAnswer);

            // a refused connection is an answer: nothing listens there
            silent.Stop();
            Assert.Empty((await CaWebEnrollmentProbe.ProbeAsync("127.0.0.1", Timeout, CancellationToken.None, httpPort: port, httpsPort: port)).NoAnswer);
        }
        finally
        {
            silent.Stop();
        }
    }
}
