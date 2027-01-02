using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.AccountSecurity;

/// <summary>
/// AD-0317 – accounts whose sIDHistory contains a privileged SID (Domain Admins, Enterprise Admins, Administrators, ...). The
/// account then carries that group's rights without being a member of it, which group reports do not show.
/// </summary>
public sealed class PrivilegedSidHistoryCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0317",
        Title: "Privileged SIDs in SID History",
        Category: "Account Security",
        Description: "Finds user and computer accounts whose sIDHistory contains the SID of a privileged group or account.",
        Severity: CheckSeverity.Critical)
    {
        CvssScore = 8.8m,
        CvssVector = "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        ExtendedDescription = "The sIDHistory attribute lets an account keep the access of an identity it replaced during a migration: the SIDs in it are added to the access token at logon. When one of them is the SID of Domain Admins, Enterprise Admins or the built-in Administrators, the account is an administrator without appearing in any membership list. Attackers with write access to the attribute use this to hide persistent administrator access, and migrations leave the same condition behind by accident.",
        MitigationGuidance = "1. Clear the sIDHistory of every listed account (`Set-ADUser -Clear sIDHistory`) after confirming that nothing depends on it.\n2. Add the attribute to monitoring: any change to sIDHistory outside a migration project is an alert.\n3. Review who can write sIDHistory; the right is normally reserved for the migration account."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var users = await adapter.GetUserAccountsAsync(cancellationToken);
        var computers = await adapter.GetComputerAccountsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Clear the privileged SIDs from the sIDHistory of the listed accounts and investigate who put them there.",
            TechnicalBackground = "The check recognises the built-in groups with administrative power and the well-known privileged RIDs (500, 502, 512, 516, 518-521, 526, 527) of any domain, because a SID from a foreign domain is just as effective where the trust does not filter SIDs.",
            BestPracticeReference = "https://learn.microsoft.com/windows/win32/adschema/a-sidhistory"
        };

        if (users.Count == 0 && computers.Count == 0)
        {
            return result.NoData("account data");
        }

        var findings = new List<string>();
        var accounts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, sids, kind) in users.Select(u => (u.SamAccountName, u.SidHistory, "user"))
                     .Concat(computers.Select(c => (c.Name, c.SidHistory, "computer"))))
        {
            foreach (var sid in sids)
            {
                if (PrivilegedSids.TryDescribe(sid, out var group))
                {
                    findings.Add($"{name} ({kind}): sIDHistory contains {sid} ({group})");
                    accounts.Add($"{kind}:{name}");
                }
            }
        }

        if (findings.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "No account carries a privileged SID in its sIDHistory.";
            return result.NoPassWithout("account data", users.Count, computers.Count);
        }

        result.AddDetails(findings.OrderBy(f => f, StringComparer.OrdinalIgnoreCase).ToList());
        result.AffectedCount = accounts.Count;
        result.Outcome = CheckOutcome.Fail;
        result.RiskScore = CheckHelpers.CvssRisk(Definition, 88);
        result.Summary = $"Privileged SIDs in sIDHistory: {findings.Count}; accounts affected: {accounts.Count}.";
        return result;
    }
}
