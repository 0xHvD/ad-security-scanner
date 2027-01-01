namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Simplified representation of a domain controller replication state.
/// </summary>
public sealed record DomainControllerReplicationStatus(
    string Name,
    bool HasReplicationErrors,
    string? Detail);
