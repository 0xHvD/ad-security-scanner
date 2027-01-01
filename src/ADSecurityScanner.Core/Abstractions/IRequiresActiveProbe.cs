namespace ADSecurityScanner.Core.Abstractions;

/// <summary>
/// Marks a check that needs a connection to an individual server (remote registry, TLS or HTTP probe, replication RPC). Passive mode
/// (<c>--passive</c>) skips such checks: they would be the only ones that touch the domain controllers or certification authorities
/// beyond reading the directory and SYSVOL.
/// </summary>
public interface IRequiresActiveProbe
{
    /// <summary>What the check does on the servers, in a few words (shown as the reason of the skipped result).</summary>
    string ProbeDescription { get; }
}
