using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-0314 – enabled members of the privileged groups whose password never expires. A password that is never forced to change stays
/// valid for as long as it is known to anybody who once captured it.
/// </summary>
public sealed class PrivilegedPasswordNeverExpiresCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0314",
        Title: "Privileged Accounts With Passwords That Never Expire",
        Category: "Privileged Access",
        Description: "Lists enabled effective members of the privileged groups that have the flag \"Password never expires\".",
        Severity: CheckSeverity.High)
    {
        CvssScore = 7.0m,
        MitreAttackTechniques = new[] { "T1078.002" },
        ExtendedDescription = "Administrators with a password that never expires keep the same secret for years. A hash or password captured once (phishing, memory dumps, old backups) stays usable until somebody changes it by hand. The flag is often set for service accounts that run as Domain Admin, which combines static credentials with the highest privileges.",
        MitigationGuidance = "Remove the flag from interactive administrators and enforce the password age of the policy. Replace service accounts in privileged groups by group managed service accounts, or give them long random passwords that are rotated on a schedule. Use smart card enforcement, which rotates the password hash, for accounts that cannot expire."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var groups = await adapter.GetPrivilegedGroupsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Clear the \"Password never expires\" flag on the listed accounts, rotate their passwords and move service accounts to group managed service accounts.",
            TechnicalBackground = "The flag is read from userAccountControl (DONT_EXPIRE_PASSWORD). Only the groups that are marked as privileged tier 0 groups in the assessment are evaluated; members that are disabled are ignored.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory"
        };

        var evaluated = groups.Where(g => !g.IsInformational).ToList();
        if (evaluated.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The privileged groups could not be read.";
            return result;
        }

        var members = evaluated
            .SelectMany(g => g.EffectiveUsers.Select(m => (Group: g.Name, Member: m)))
            .Where(x => x.Member.Enabled && x.Member.PasswordNeverExpires)
            .GroupBy(x => x.Member.SamAccountName, StringComparer.OrdinalIgnoreCase)
            .OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var failures = members.Where(g => g.Any(x => !x.Member.IsServiceAccount)).Select(Describe).ToList();
        var warnings = members.Where(g => g.All(x => x.Member.IsServiceAccount)).Select(Describe).ToList();
        return result.Conclude(failures, warnings,
            "No enabled member of a privileged group has a password that never expires.",
            (f, w) => (f, w) switch
            {
                (1, 0) => "1 privileged user account has a password that never expires. Privileged service accounts are not affected.",
                (_, 0) => $"{f} privileged user accounts have a password that never expires. Privileged service accounts are not affected.",
                (0, 1) => "1 privileged service account has a password that never expires. Privileged user accounts are not affected.",
                (0, _) => $"{w} privileged service accounts have a password that never expires. Privileged user accounts are not affected.",
                _ => $"Privileged accounts with a password that never expires: {f} user accounts, {w} service accounts."
            }, warningRisk: 55);

        static string Describe(IGrouping<string, (string Group, PrivilegedGroupMember Member)> g) =>
            $"{g.Key}{(g.First().Member.IsServiceAccount ? " (service account)" : string.Empty)}: password never expires, member of {string.Join(", ", g.Select(x => x.Group).Distinct())}";
    }
}
