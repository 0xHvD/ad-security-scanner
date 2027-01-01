using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0914 – restricted groups that Group Policy fills with everyone-like accounts: local Administrators and the operator
/// groups (failure), Remote Desktop and Remote Management users (warning).
/// </summary>
public sealed class RestrictedGroupMembershipCheck : IHealthCheck
{
    private static readonly (string Sid, string Label, bool Critical)[] Groups =
    {
        ("s-1-5-32-544", "Administrators", true),
        ("s-1-5-32-548", "Account Operators", true),
        ("s-1-5-32-549", "Server Operators", true),
        ("s-1-5-32-550", "Print Operators", true),
        ("s-1-5-32-551", "Backup Operators", true),
        ("s-1-5-32-555", "Remote Desktop Users", false),
        ("s-1-5-32-580", "Remote Management Users", false)
    };

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0914",
        Title: "Everyone-Like Accounts in Local Privileged Groups",
        Category: "Group Policy",
        Description: "Finds Group Policy restricted groups that add Everyone, Authenticated Users, Users, Domain Users or Domain Computers to local Administrators, operator or remote access groups.",
        Severity: CheckSeverity.Critical)
    {
        CvssScore = 8.8m,
        CvssVector = "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        ExtendedDescription = "A restricted-groups policy sets the membership of a local group on every computer it applies to. When the member is a group that contains every user or every computer, every account in the domain becomes a local administrator (or operator) of those machines. One reused password or one phished user is then enough to take over each of them, and from a server with administrators' sessions the domain follows.",
        MitigationGuidance = "1. Replace the broad account in the restricted group by the named administrative group that needs the access.\n2. Prefer the *Local users and groups* preference with *Update* over restricted groups with *Members*, so that a policy adds instead of replaces.\n3. Review which computers the GPO applies to and remove the broad access from servers and domain controllers first."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var policy = await adapter.GetPolicySettingsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Edit the listed GPOs under Computer Configuration > Windows Settings > Security Settings > Restricted Groups and remove broad groups such as Everyone or Authenticated Users from the members.",
            TechnicalBackground = "Restricted groups come from the security templates of the GPOs. The finding lists every linked GPO that adds a broad account, with the containers it is linked to, because the damage depends on where the policy applies.",
            BestPracticeReference = "https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/restricted-groups"
        };

        if (!policy.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The Group Policy settings could not be read.";
            return result;
        }

        var failures = new List<string>();
        var warnings = new List<string>();

        foreach (var (sid, label, critical) in Groups)
        {
            foreach (var value in policy.FindAnywhere(PolicyHive.Machine, PolicyValue.GroupMembershipKey, sid + "__members"))
            {
                var broad = PolicyAccounts.Accounts(value).Where(PolicyAccounts.IsBroad).ToList();
                if (broad.Count > 0)
                {
                    (critical ? failures : warnings).Add($"{label}: {PolicyAccounts.DescribeAll(broad)} added by {PolicyValues.Source(value)}");
                }
            }
        }

        // the opposite direction: "this group is a member of" on an everyone-like group makes all of them members of the target
        var domainSid = (await adapter.GetDomainInfoAsync(cancellationToken)) is { HasData: true } info ? info.DomainSid : string.Empty;
        var subjects = new List<string> { "s-1-5-11", "s-1-1-0", "s-1-5-32-545" };
        if (!string.IsNullOrEmpty(domainSid))
        {
            subjects.AddRange(new[] { 513, 514, 515 }.Select(rid => $"{domainSid}-{rid}".ToLowerInvariant()));
        }

        foreach (var subject in subjects)
        {
            foreach (var value in policy.FindAnywhere(PolicyHive.Machine, PolicyValue.GroupMembershipKey, subject + "__memberof"))
            {
                foreach (var (sid, label, critical) in Groups)
                {
                    if (PolicyAccounts.Accounts(value).Contains(sid, StringComparer.OrdinalIgnoreCase))
                    {
                        (critical ? failures : warnings).Add($"{label}: {PolicyAccounts.Describe(subject.ToUpperInvariant())} is made a member by {PolicyValues.Source(value)}");
                    }
                }
            }
        }

        return result.Conclude(failures, warnings,
            "No restricted group adds broad groups such as Everyone or Authenticated Users to local administrative or remote access groups.",
            (f, w) => $"Restricted groups that add broad groups such as Everyone or Authenticated Users: {f} with administrative rights, {w} with remote access.");
    }
}
