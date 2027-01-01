namespace ADSecurityScanner.Core.Models;

/// <summary>Outcome of a handshake attempt with one TLS protocol version.</summary>
public enum TlsProtocolResult
{
    /// <summary>The server completed the handshake with this protocol.</summary>
    Accepted,

    /// <summary>The handshake failed: the server does not offer this protocol (or the assessing host refused to offer it).</summary>
    NotAccepted,

    /// <summary>The TLS stack of the assessing host cannot offer this protocol, so nothing is known.</summary>
    NotTested
}

public sealed record TlsProtocolProbe(string Protocol, TlsProtocolResult Result);

/// <summary>
/// A TLS endpoint of the environment (LDAPS on a domain controller, the web enrollment site of a CA) as seen from the
/// assessing host: which protocol versions it accepts and which certificate it presents.
/// </summary>
public sealed record TlsEndpointInfo
{
    public string Host { get; init; } = string.Empty;

    public int Port { get; init; }

    /// <summary>What the endpoint is for: "LDAPS" or "CA web enrollment".</summary>
    public string Role { get; init; } = string.Empty;

    /// <summary><c>true</c> when a TCP connection could be made; the rest is only meaningful then.</summary>
    public bool Reachable { get; init; }

    /// <summary>Why the endpoint could not be probed (connection refused, timeout), or the handshake error.</summary>
    public string? Error { get; init; }

    public IReadOnlyList<TlsProtocolProbe> Protocols { get; init; } = Array.Empty<TlsProtocolProbe>();

    /// <summary>The certificate the server presented, when a handshake succeeded.</summary>
    public CaCertificateInfo? Certificate { get; init; }

    /// <summary>Names in the subject alternative name extension (DNS names).</summary>
    public IReadOnlyList<string> DnsNames { get; init; } = Array.Empty<string>();

    /// <summary>The certificate matches the host name that was probed.</summary>
    public bool HostNameMatches { get; init; } = true;

    /// <summary>The certificate chains to a root that the assessing host trusts.</summary>
    public bool ChainTrusted { get; init; } = true;

    /// <summary>Chain validation errors reported by the TLS stack, empty when the chain is trusted.</summary>
    public string? ChainStatus { get; init; }

    public bool Accepts(string protocol) =>
        Protocols.Any(p => p.Protocol == protocol && p.Result == TlsProtocolResult.Accepted);

    public static IReadOnlyList<string> ProtocolNames { get; } = new[] { "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3" };
}
