using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Operations;

/// <summary>
/// AD-0503 – service principal names that are registered on more than one account, duplicate DNS host names and replication
/// conflict objects of computers. Kerberos cannot pick a key for a duplicated SPN and falls back to NTLM or fails.
/// </summary>
public sealed class DuplicateSpnCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0503",
        Title: "Duplicate SPNs and Duplicate Computer Objects",
        Category: "Operations",
        Description: "Detects SPNs registered on several accounts, computers that share a DNS host name and replication conflict objects.",
        Severity: CheckSeverity.High);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var users = await adapter.GetUserAccountsAsync(cancellationToken);
        var computers = await adapter.GetComputerAccountsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Remove the SPN from every account except the one that runs the service (setspn -D), delete stale and conflict computer objects after verifying replication health, and clean up computer accounts when systems are reimaged or decommissioned.",
            TechnicalBackground = "A Kerberos ticket for an SPN is encrypted with the key of one account. If the SPN exists on two accounts the KDC cannot decide, clients fall back to NTLM or fail, and an attacker who can write an SPN can intercept the tickets of a service by registering the same name.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/manage/ad-ds-duplicate-spn"
        };

        if (users.Count == 0 && computers.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No account data returned by the adapter.";
            return result;
        }

        var owners = users.SelectMany(u => u.ServicePrincipalNames.Select(spn => (Spn: spn, Owner: u.SamAccountName)))
            .Concat(computers.Where(c => !c.IsReplicationConflict).SelectMany(c => c.ServicePrincipalNames.Select(spn => (Spn: spn, Owner: c.Name + "$"))))
            .GroupBy(x => x.Spn, StringComparer.OrdinalIgnoreCase)
            .Select(g => (Spn: g.Key, Owners: g.Select(x => x.Owner).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(o => o, StringComparer.OrdinalIgnoreCase).ToList()))
            .Where(g => g.Owners.Count > 1)
            .OrderBy(g => g.Spn, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var duplicateHosts = computers
            .Where(c => !string.IsNullOrWhiteSpace(c.DnsHostName) && !c.IsReplicationConflict)   // conflict objects carry the winner's name and are listed below
            .GroupBy(c => c.DnsHostName!, StringComparer.OrdinalIgnoreCase)
            .Where(g => g.Count() > 1)
            .OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var conflicts = computers.Where(c => c.IsReplicationConflict).ToList();

        var failures = owners.Select(o => $"SPN {o.Spn} is registered on {string.Join(", ", o.Owners)}").ToList();
        var warnings = duplicateHosts
            .Select(g => $"DNS host name {g.Key} is used by {g.Count()} computer objects ({string.Join(", ", g.Select(c => c.Name.Replace("\n", " ")))})")
            .Concat(conflicts.Select(c => $"Replication conflict object: {c.Name.Replace("\n", " ")}"))
            .ToList();

        if (failures.Count == 0 && warnings.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "No duplicate SPNs, duplicate host names or conflict objects found.";
            return result;
        }

        result.AddDetails(failures.Concat(warnings).ToList());
        result.Outcome = failures.Count > 0 ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = failures.Count > 0 ? CheckHelpers.CvssRisk(Definition, 77) : 50;
        result.Summary = $"Duplicate SPNs: {failures.Count}; duplicate host names: {duplicateHosts.Count}; conflict objects: {conflicts.Count}.";
        return result;
    }
}
