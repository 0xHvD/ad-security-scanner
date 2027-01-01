using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.DomainConfiguration;

/// <summary>
/// AD-0319 – dSHeuristics AdminSDExMask (16th character, [MS-ADTS] 7.1.1.2.4.1.2): bits that remove the Account, Server, Print and
/// Backup Operators from the protection of AdminSDHolder.
/// </summary>
public sealed class AdminSdHolderExemptionCheck : IHealthCheck
{
    private const int MaskIndex = 15;

    private static readonly (int Bit, string Group)[] Groups =
    {
        (1, "Account Operators"), (2, "Server Operators"), (4, "Print Operators"), (8, "Backup Operators")
    };

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0319",
        Title: "Operator Groups Exempt from AdminSDHolder Protection",
        Category: "Domain Configuration",
        Description: "Detects a dSHeuristics AdminSDExMask that removes Account, Server, Print or Backup Operators from AdminSDHolder protection.",
        Severity: CheckSeverity.High)
    {
        CvssScore = 7.2m,
        CvssVector = "AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
        ExtendedDescription = "AdminSDHolder and SDProp reset the permissions of members of privileged groups every hour, so that delegated rights on their accounts cannot be used to take them over. The AdminSDExMask part of dSHeuristics lets an organisation exempt the four operator groups. Members of an exempt group then keep whatever permissions were delegated on their accounts, and anybody who can modify those accounts (help desk, an old delegation) can take over an account with operator rights, which are enough to reach domain controllers.",
        MitigationGuidance = "1. Read dSHeuristics from `CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration`.\n2. Set the 16th character back to 0 (or remove the attribute if no other flag is needed).\n3. Run SDProp (`RunProtectAdminGroupsTask`) and review the permissions of the operator group members, then empty the groups where possible."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var domain = await adapter.GetDomainInfoAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Reset the AdminSDExMask character of dSHeuristics to 0 and force SDProp to reapply the protection.",
            TechnicalBackground = "The 16th character of dSHeuristics is a hexadecimal digit whose bits are 1 Account Operators, 2 Server Operators, 4 Print Operators and 8 Backup Operators. A missing or shorter attribute means no exemption.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory"
        };

        if (!domain.IsReadable(DomainInfoParts.DsHeuristics))
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = domain.HasData ? "DSHeuristics could not be read." : "Domain information could not be collected.";
            return result;
        }

        var heuristics = domain.DsHeuristics ?? string.Empty;
        var mask = heuristics.Length > MaskIndex && Uri.IsHexDigit(heuristics[MaskIndex]) ? Convert.ToInt32(heuristics[MaskIndex].ToString(), 16) : 0;
        var exempt = Groups.Where(g => (mask & g.Bit) != 0).Select(g => g.Group).ToList();

        if (exempt.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "No operator group is exempt from AdminSDHolder protection.";
            return result;
        }

        result.AddDetails(exempt.Select(g => $"{g}: members are not reset by AdminSDHolder (dSHeuristics \"{heuristics}\")").ToList());
        result.Outcome = CheckOutcome.Fail;
        result.RiskScore = CheckHelpers.CvssRisk(Definition, 72);
        result.Summary = exempt.Count == 1 ? "1 operator group is exempt from AdminSDHolder protection." : $"{exempt.Count} operator groups are exempt from AdminSDHolder protection.";
        return result;
    }
}
