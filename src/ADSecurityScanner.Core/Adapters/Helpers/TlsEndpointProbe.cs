using System.Collections.Concurrent;
using System.Formats.Asn1;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Adapters.Helpers;

/// <summary>
/// Connects to a TLS endpoint and records which protocol versions it accepts and the certificate it presents. It sends no
/// application data, so an LDAPS port sees only handshakes. The result describes what the assessing host can negotiate: a
/// protocol that the local TLS stack refuses to offer is reported as not tested.
/// </summary>
internal static class TlsEndpointProbe
{
    private static readonly (string Name, SslProtocols Protocol)[] Protocols =
    {
        ("TLS 1.0", LegacyTls10),
        ("TLS 1.1", LegacyTls11),
        ("TLS 1.2", SslProtocols.Tls12),
        ("TLS 1.3", SslProtocols.Tls13)
    };

#pragma warning disable SYSLIB0039 // TLS 1.0 and 1.1 are obsolete; the probe offers them on purpose to see whether the server accepts them
    private const SslProtocols LegacyTls10 = SslProtocols.Tls;
    private const SslProtocols LegacyTls11 = SslProtocols.Tls11;
#pragma warning restore SYSLIB0039

    private sealed record Handshake(TlsProtocolResult Result, string? Error, X509Certificate2? Certificate, SslPolicyErrors PolicyErrors, string? ChainStatus);

    public static async Task<TlsEndpointInfo> ProbeAsync(string host, int port, string role, TimeSpan timeout, CancellationToken cancellationToken)
    {
        var results = new List<TlsProtocolProbe>();
        Handshake? best = null;
        string? reachError = null;

        // from the newest protocol down: the first success provides the certificate
        foreach (var (name, protocol) in Protocols.OrderByDescending(p => p.Name))
        {
            var handshake = await TryHandshakeAsync(host, port, protocol, timeout, cancellationToken);
            results.Add(new TlsProtocolProbe(name, handshake.Result));
            if (handshake.Certificate is not null && best?.Certificate is null)
            {
                best = handshake;
            }
            else
            {
                handshake.Certificate?.Dispose();
            }

            if (handshake.Error is not null && handshake.Result == TlsProtocolResult.NotAccepted && IsConnectionFailure(handshake.Error))
            {
                reachError = handshake.Error;
            }
        }

        var ordered = TlsEndpointInfo.ProtocolNames.Select(n => results.First(r => r.Protocol == n)).ToList();
        var anyAccepted = ordered.Any(r => r.Result == TlsProtocolResult.Accepted);
        if (!anyAccepted)
        {
            var reachable = reachError is null || !reachError.StartsWith("connect:", StringComparison.Ordinal);
            return new TlsEndpointInfo
            {
                Host = host, Port = port, Role = role, Reachable = reachable,
                Error = reachable ? "The server did not complete a TLS handshake with any protocol version." : reachError![8..].Trim(),
                Protocols = ordered
            };
        }

        using var certificate = best!.Certificate!;
        var errors = best.PolicyErrors;
        return new TlsEndpointInfo
        {
            Host = host, Port = port, Role = role, Reachable = true,
            Protocols = ordered,
            Certificate = TryParseCertificate(certificate),
            DnsNames = ReadDnsNames(certificate),
            HostNameMatches = !errors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch),
            ChainTrusted = !errors.HasFlag(SslPolicyErrors.RemoteCertificateChainErrors),
            ChainStatus = best.ChainStatus
        };
    }

    private static readonly ConcurrentDictionary<SslProtocols, Lazy<Task<bool>>> LocalSupport = new();

    /// <summary>
    /// Whether the local TLS stack can negotiate the protocol at all, proven once per process with a handshake against a
    /// loopback listener. Without it a refusal by the local stack (OpenSSL 3, a hardened Windows host) looks exactly like a
    /// refusal by the server and a legacy protocol would be reported as "not accepted".
    /// </summary>
    internal static Task<bool> LocalStackOffersAsync(SslProtocols protocol) =>
        LocalSupport.GetOrAdd(protocol, p => new Lazy<Task<bool>>(() => SelfTestAsync(p))).Value;

    private static async Task<bool> SelfTestAsync(SslProtocols protocol)
    {
        try
        {
            using var rsa = RSA.Create(2048);
            var request = new CertificateRequest("CN=adsecscan-selftest", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            using var generated = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
            using var serverCertificate = X509CertificateLoader.LoadPkcs12(generated.Export(X509ContentType.Pfx), null);   // an ephemeral key cannot serve on Windows
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            try
            {
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                var port = ((IPEndPoint)listener.LocalEndpoint).Port;
                var serverSide = Task.Run(async () =>
                {
                    using var accepted = await listener.AcceptTcpClientAsync(timeout.Token);
                    using var serverStream = new SslStream(accepted.GetStream());
                    await serverStream.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                    {
                        ServerCertificate = serverCertificate,
                        EnabledSslProtocols = protocol,
                        ClientCertificateRequired = false
                    }, timeout.Token);
                }, timeout.Token);

                using var client = new TcpClient();
                await client.ConnectAsync(IPAddress.Loopback, port, timeout.Token);
                using var clientStream = new SslStream(client.GetStream(), false, (_, _, _, _) => true);
                await clientStream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = "localhost",
                    EnabledSslProtocols = protocol,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck
                }, timeout.Token);
                await serverSide;
                return true;
            }
            finally
            {
                listener.Stop();
            }
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>An exotic certificate (unsupported curve, odd key) must not fail the endpoint, let alone the whole collection.</summary>
    private static CaCertificateInfo? TryParseCertificate(X509Certificate2 certificate)
    {
        try
        {
            return CaCertificateParser.Parse(certificate.RawData, "TLS endpoint");
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException or InvalidOperationException)
        {
            return null;
        }
    }

    private static bool IsConnectionFailure(string error) => error.StartsWith("connect:", StringComparison.Ordinal);

    private static async Task<Handshake> TryHandshakeAsync(string host, int port, SslProtocols protocol, TimeSpan timeout, CancellationToken cancellationToken)
    {
        using var timeoutSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutSource.CancelAfter(timeout);

        X509Certificate2? captured = null;
        var errors = SslPolicyErrors.None;
        string? chainStatus = null;

        if (!await LocalStackOffersAsync(protocol))
        {
            return new Handshake(TlsProtocolResult.NotTested, "the assessing host's TLS stack cannot negotiate this protocol", null, SslPolicyErrors.None, null);
        }

        try
        {
            using var tcp = new TcpClient();
            try
            {
                await tcp.ConnectAsync(host, port, timeoutSource.Token);
            }
            catch (Exception ex) when (ex is SocketException or OperationCanceledException && !cancellationToken.IsCancellationRequested)
            {
                return new Handshake(TlsProtocolResult.NotAccepted, "connect: " + (ex is SocketException s ? s.Message : "timeout"), null, SslPolicyErrors.None, null);
            }

            using var ssl = new SslStream(tcp.GetStream(), false, (_, certificate, chain, policyErrors) =>
            {
                errors = policyErrors;
                if (certificate is not null)
                {
                    captured = new X509Certificate2(certificate);
                }

                chainStatus = chain is { ChainStatus.Length: > 0 }
                    ? string.Join("; ", chain.ChainStatus.Select(s => s.StatusInformation.Trim()).Where(s => s.Length > 0).Distinct())
                    : null;
                return true;
            });

            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = host,
                EnabledSslProtocols = protocol,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck
            }, timeoutSource.Token);

            return new Handshake(TlsProtocolResult.Accepted, null, captured, errors, chainStatus);
        }
        catch (Exception ex) when (ex is NotSupportedException or PlatformNotSupportedException or ArgumentException)
        {
            captured?.Dispose();
            return new Handshake(TlsProtocolResult.NotTested, ex.Message, null, SslPolicyErrors.None, null);
        }
        catch (Exception ex) when (ex is AuthenticationException or IOException or SocketException or OperationCanceledException && !cancellationToken.IsCancellationRequested)
        {
            captured?.Dispose();
            return new Handshake(TlsProtocolResult.NotAccepted, ex.InnerException?.Message ?? ex.Message, null, SslPolicyErrors.None, null);
        }
    }

    /// <summary>The DNS names of the subject alternative name extension.</summary>
    internal static IReadOnlyList<string> ReadDnsNames(X509Certificate2 certificate)
    {
        var names = new List<string>();
        var extension = certificate.Extensions["2.5.29.17"];
        if (extension is null)
        {
            return names;
        }

        try
        {
            var sequence = new AsnReader(extension.RawData, AsnEncodingRules.DER).ReadSequence();
            var dnsName = new Asn1Tag(TagClass.ContextSpecific, 2);
            while (sequence.HasData)
            {
                if (sequence.PeekTag() == dnsName)
                {
                    names.Add(sequence.ReadCharacterString(UniversalTagNumber.IA5String, dnsName));
                }
                else
                {
                    sequence.ReadEncodedValue();
                }
            }
        }
        catch (AsnContentException)
        {
            // malformed extension: no names
        }

        return names;
    }
}
