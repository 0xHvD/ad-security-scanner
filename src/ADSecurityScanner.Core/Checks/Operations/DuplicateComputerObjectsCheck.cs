using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Operations;

/// <summary>AD-0505 – computers that share a DNS host name and replication conflict objects of computers.</summary>
public sealed class DuplicateComputerObjectsCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0505",
        Title: "Duplicate Computer Objects",
        Category: "Operations",
        Description: "Detects computers that share a DNS host name and replication conflict objects.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 4.3m,
        ExtendedDescription = "Duplicate computer objects come from reimaged systems whose old account was not removed, from restored virtual machines and from replication conflicts. Nobody maintains the old object, but it stays a valid identity of the domain.",
        MitigationGuidance = "Find out which object belongs to the running computer (last logon, DNS record). Disable the other one first and delete it after a waiting period. Correct replication errors before the cleanup."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var computers = await adapter.GetComputerAccountsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Delete stale and conflict computer objects after verifying replication health, and clean up computer accounts when systems are reimaged or decommissioned.",
            TechnicalBackground = "When two domain controllers create an object with the same name at the same time, the replication renames one of them (CNF). Computers with the same dNSHostName are two accounts for one host name.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/manage/component-updates/spn-and-upn-uniqueness"
        };

        if (computers.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No computer data returned by the adapter.";
            return result;
        }

        var duplicateHosts = computers
            .Where(c => !string.IsNullOrWhiteSpace(c.DnsHostName) && !c.IsReplicationConflict)   // conflict objects carry the winner's name and are listed below
            .GroupBy(c => c.DnsHostName!, StringComparer.OrdinalIgnoreCase)
            .Where(g => g.Count() > 1)
            .OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var conflicts = computers.Where(c => c.IsReplicationConflict).ToList();

        var warnings = duplicateHosts
            .Select(g => $"DNS host name {g.Key} is used by {g.Count()} computer objects ({string.Join(", ", g.Select(c => c.Name.Replace("\n", " ")))})")
            .Concat(conflicts.Select(c => $"Replication conflict object: {c.Name.Replace("\n", " ")}"))
            .ToList();

        return result.Conclude(Array.Empty<string>(), warnings, "No duplicate host names or conflict objects found.",
            (_, _) => $"Duplicate host names: {duplicateHosts.Count}; conflict objects: {conflicts.Count}.", warningRisk: 50);
    }
}
