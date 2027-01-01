using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-0309 – groups that SDProp still protects (adminCount=1) but that have no members. Such groups are leftovers of old
/// administrative roles; their ACL is locked to the AdminSDHolder template and anybody added later inherits the privilege unnoticed.
/// </summary>
public sealed class EmptyAdminCountGroupsCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0309",
        Title: "Empty Groups Still Marked as Protected (adminCount)",
        Category: "Privileged Access",
        Description: "Finds groups with adminCount=1 and no members: leftovers of former administrative roles.",
        Severity: CheckSeverity.Low)
    {
        CvssScore = 3.7m,
        MitreAttackTechniques = new[] { "T1098" },
        ExtendedDescription = "A group keeps adminCount=1 when it was once a member of a protected group, even after the membership ended. Empty groups of this kind often still hold rights that were granted for an old role. A member added later (by mistake or by an attacker) gains these rights without any review, and the inherited permissions of the group object itself stay disabled.",
        MitigationGuidance = "Review each group: delete it if it is no longer needed, otherwise remove it from the protected group it came from, clear adminCount, re-enable ACL inheritance on the object and check where the group is still used in ACLs and GPOs."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var result = new CheckResult(Definition)
        {
            Remediation = "Delete the empty groups or clear adminCount and restore ACL inheritance after removing them from the protected group.",
            TechnicalBackground = "The group inventory (member count, adminCount) comes from the extended directory collection. Groups that Windows creates itself (BUILTIN groups and domain groups with a relative id below 1000, for example Domain Admins, Key Admins or Account Operators) are excluded because they are empty by design in some domains; they are recognised by their SID, so the names may be localized.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory"
        };

        var extended = await adapter.GetExtendedDirectoryInfoAsync(cancellationToken);
        if (!extended.HasData || extended.Groups.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The group inventory could not be collected.";
            return result;
        }

        var builtIn = (await adapter.GetPrivilegedGroupsAsync(cancellationToken)).Select(g => g.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var empty = extended.Groups
            .Where(g => g.IsAdminCount && g.MemberCount == 0 && !g.IsWellKnown && !builtIn.Contains(g.Name))
            .OrderBy(g => g.Name, StringComparer.OrdinalIgnoreCase)
            .Select(g => $"{g.Name}: adminCount is set but the group has no members ({g.DistinguishedName})")
            .ToList();

        return result.Conclude(Array.Empty<string>(), empty,
            "No empty group is still marked as protected.",
            (_, w) => w == 1 ? "1 empty group still carries adminCount=1." : $"{w} empty groups still carry adminCount=1.", warningRisk: 30);
    }
}
