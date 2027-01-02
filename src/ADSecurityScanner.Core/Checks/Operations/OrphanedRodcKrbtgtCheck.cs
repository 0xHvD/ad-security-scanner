using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Operations;

/// <summary>
/// AD-0404 – krbtgt_&lt;number&gt; accounts that no read-only domain controller uses any more. Demoting an RODC the wrong way leaves
/// its Kerberos account behind with a valid key.
/// </summary>
public sealed class OrphanedRodcKrbtgtCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0404",
        Title: "Orphaned RODC krbtgt Accounts",
        Category: "Operations",
        Description: "Finds krbtgt_<number> accounts that are not linked to an existing read-only domain controller.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 5.3m,
        CvssVector = "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        ExtendedDescription = "Every read-only domain controller has its own krbtgt account (krbtgt_12345) whose key signs the tickets the RODC issues. When the RODC is removed without a clean demotion, the account stays in the directory. It is no longer rotated or monitored, but keeps a key that was exposed on a branch server, and it clutters reviews of privileged and Kerberos accounts.",
        MitigationGuidance = "1. Confirm that the RODC the account belonged to no longer exists.\n2. Delete the orphaned krbtgt_<number> accounts, or reset their password once if they must stay.\n3. Demote RODCs with the demotion wizard or `Uninstall-ADDSDomainController`, which removes the account."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var users = await adapter.GetUserAccountsAsync(cancellationToken);
        var rodcs = await adapter.GetRodcPoliciesAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Delete the krbtgt_<number> accounts of read-only domain controllers that no longer exist.",
            TechnicalBackground = "The accounts are matched by the msDS-KrbTgtLink attribute of the existing read-only domain controllers.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/deploy/rodc/rodc-guidance"
        };

        if (rodcs.Count == 0 && adapter.CollectionWarnings.Any(w => w.StartsWith(ADSecurityScanner.Core.Adapters.CollectionMessages.RodcsUnreadable, StringComparison.Ordinal)))
        {
            return result.NoData("read-only domain controllers");
        }

        var rodcAccounts = users.Where(u => u.SamAccountName.StartsWith("krbtgt_", StringComparison.OrdinalIgnoreCase)).ToList();
        if (rodcAccounts.Count == 0)
        {
            result.Outcome = rodcs.Count == 0 ? CheckOutcome.NotApplicable : CheckOutcome.Pass;
            result.Summary = rodcs.Count == 0 ? "The domain has no read-only domain controllers and no krbtgt_<number> accounts." : "Every read-only domain controller has its krbtgt account and no other exists.";
            return result.NoPassWithout("account data", users.Count);
        }

        var linked = rodcs.Select(r => r.KrbtgtAccount).Where(n => n.Length > 0).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var orphans = rodcAccounts.Where(a => !linked.Contains(a.SamAccountName)).OrderBy(a => a.SamAccountName, StringComparer.OrdinalIgnoreCase).ToList();

        if (orphans.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = rodcAccounts.Count == 1
                ? "The only krbtgt_<number> account belongs to an existing read-only domain controller."
                : $"All {rodcAccounts.Count} krbtgt_<number> accounts belong to an existing read-only domain controller.";
            return result;
        }

        result.AddDetails(orphans.Select(o => $"{o.SamAccountName}: not linked to any read-only domain controller{(o.Enabled ? string.Empty : " (disabled)")}").ToList());
        result.Outcome = CheckOutcome.Warning;
        result.RiskScore = CheckHelpers.CvssRisk(Definition, 53) - 5;
        result.Summary = orphans.Count == 1
            ? "1 krbtgt_<number> account has no read-only domain controller."
            : $"{orphans.Count} krbtgt_<number> accounts have no read-only domain controller.";
        return result;
    }
}
