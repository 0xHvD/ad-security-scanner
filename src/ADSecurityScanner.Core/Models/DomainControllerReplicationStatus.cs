namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Simplified representation of a domain controller replication state.
/// </summary>
public sealed record DomainControllerReplicationStatus(
    string Name,
    bool HasReplicationErrors,
    string? Detail)
{
    /// <summary><c>false</c> when the state could not be read (missing rights, controller not reachable); <see cref="HasReplicationErrors"/> then says nothing.</summary>
    public bool IsKnown { get; init; } = true;
}
