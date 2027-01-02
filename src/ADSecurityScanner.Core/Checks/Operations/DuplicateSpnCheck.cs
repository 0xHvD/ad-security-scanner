using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Operations;

/// <summary>
/// AD-0503 – service principal names that are registered on more than one account. Kerberos cannot pick a key for a duplicated SPN and falls back to NTLM or fails.
/// </summary>
public sealed class DuplicateSpnCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0503",
        Title: "Duplicate SPNs",
        Category: "Operations",
        Description: "Detects SPNs that are registered on several accounts.",
        Severity: CheckSeverity.High)
    {
        ExtendedDescription = "A service principal name (SPN) connects a service with the account that runs it. Duplicates arise when a service moves to another account and the old entry stays, or when a system is set up again under another account.",
        MitigationGuidance = "Find out which account runs the service, remove the SPN from all other accounts (setspn -D) and register new SPNs only with setspn -S, which refuses duplicates.",
        DetectionGuidance = "List the duplicates of the domain with setspn -X and the owner of one SPN with setspn -Q.",
        ValidationSteps = "Run setspn -X again. It must report no duplicates.",
        RiskAndImpact = "Kerberos cannot decide which key belongs to a duplicate SPN. Logons to the service fail or fall back to the weaker NTLM. An attacker who can write SPNs can use the same effect to disturb a service on purpose."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var users = await adapter.GetUserAccountsAsync(cancellationToken);
        var computers = await adapter.GetComputerAccountsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Remove the SPN from every account except the one that runs the service (setspn -D) and register new SPNs with the duplicate check (setspn -S).",
            TechnicalBackground = "A Kerberos ticket for an SPN is encrypted with the key of one account. If the SPN exists on two accounts the KDC cannot decide, clients fall back to NTLM or fail, and an attacker who can write an SPN can intercept the tickets of a service by registering the same name.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/manage/component-updates/spn-and-upn-uniqueness"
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

        var failures = owners.Select(o => $"SPN {o.Spn} is registered on {string.Join(", ", o.Owners)}").ToList();

        return result.Conclude(failures, Array.Empty<string>(), "No duplicate SPNs found.", (f, _) => $"Duplicate SPNs: {f}.")
            .NoPassWithout("account data", users.Count, computers.Count);
    }
}
