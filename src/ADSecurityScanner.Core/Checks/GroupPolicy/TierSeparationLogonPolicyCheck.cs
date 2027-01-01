using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-1101 – logon restrictions that keep Domain Admins and Enterprise Admins off lower-tier systems: a GPO has to deny
/// interactive and Remote Desktop logon for them. This is the policy half of tiering; it cannot prove that the restriction
/// reaches every workstation and member server.
/// </summary>
public sealed class TierSeparationLogonPolicyCheck : IHealthCheck
{
    private static readonly (string Right, string Label)[] DenyRights =
    {
        ("sedenyinteractivelogonright", "Deny log on locally"),
        ("sedenyremoteinteractivelogonright", "Deny log on through Remote Desktop Services")
    };

    public CheckDefinition Definition { get; } = new(
        Id: "AD-1101",
        Title: "No Logon Restriction Keeps Tier 0 Accounts Off Lower Tiers",
        Category: "Group Policy",
        Description: "Checks that a Group Policy denies interactive and Remote Desktop logon for Domain Admins and Enterprise Admins on systems outside Tier 0.",
        Severity: CheckSeverity.High)
    {
        CvssScore = 6.5m,
        CvssVector = "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        ExtendedDescription = "Credentials left behind on a workstation or member server can be stolen by whoever controls that machine. When a Domain Admin signs in to such a system, an attacker with local administrator rights there obtains domain administrator credentials. Denying the logon right for Tier 0 groups on every lower-tier system makes the mistake impossible instead of merely discouraged.",
        MitigationGuidance = "1. Create a GPO linked to the workstation and member server OUs (not to the Domain Controllers OU) that adds Domain Admins and Enterprise Admins to *Deny log on locally* and *Deny log on through Remote Desktop Services*.\n2. Add the same groups to *Deny access to this computer from the network* for workstations.\n3. Provide dedicated administration workstations for Tier 0 so that the restriction does not block legitimate work."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var policy = await adapter.GetPolicySettingsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Link a GPO that denies interactive and Remote Desktop logon for Domain Admins and Enterprise Admins to every OU that holds workstations and member servers.",
            TechnicalBackground = "The check reads the deny logon rights of the linked GPOs. It shows that a restriction exists, not that it applies to every lower-tier computer; security filtering, WMI filters and OUs without the link are not evaluated.",
            BestPracticeReference = "https://learn.microsoft.com/security/privileged-access-workstations/privileged-access-access-model"
        };

        if (!policy.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The Group Policy settings could not be read.";
            return result;
        }

        var covered = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        var sources = new List<string>();
        foreach (var (right, label) in DenyRights)
        {
            var groups = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var value in policy.FindAnywhere(PolicyHive.Machine, PolicyValue.UserRightsKey, right))
            {
                var accounts = PolicyAccounts.Accounts(value);
                var denied = new[] { (512, "Domain Admins"), (519, "Enterprise Admins") }.Where(g => accounts.Any(a => PolicyAccounts.IsDomainGroup(a, g.Item1))).Select(g => g.Item2).ToList();
                foreach (var group in denied)
                {
                    groups.Add(group);
                }

                if (denied.Count > 0)
                {
                    sources.Add($"{label}: {string.Join(", ", denied)} via {PolicyValues.Source(value)}");
                }
            }

            covered[label] = groups;
        }

        var missing = new List<string>();
        foreach (var (_, label) in DenyRights)
        {
            foreach (var group in new[] { "Domain Admins", "Enterprise Admins" }.Where(g => !covered[label].Contains(g)))
            {
                missing.Add($"{label}: {group} is not denied by any linked GPO");
            }
        }

        if (missing.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "Domain Admins and Enterprise Admins are denied interactive and Remote Desktop logon by Group Policy.";
            result.AddFindingDetail("Verify that the GPO is linked to every workstation and member server OU.");
            foreach (var source in sources.Distinct())
            {
                result.AddFindingDetail(source);
            }

            return result;
        }

        result.AddDetails(missing.Concat(sources.Distinct().Select(s => "Present: " + s)).ToList());
        result.Outcome = CheckOutcome.Warning;
        result.RiskScore = CheckHelpers.CvssRisk(Definition, 65) - 15;
        result.Summary = sources.Count == 0
            ? "No Group Policy denies logon for Domain Admins or Enterprise Admins on lower-tier systems."
            : missing.Count == 1
                ? "The logon restriction for Tier 0 groups is incomplete (1 gap)."
                : $"The logon restriction for Tier 0 groups is incomplete ({missing.Count} gaps).";
        return result;
    }
}
