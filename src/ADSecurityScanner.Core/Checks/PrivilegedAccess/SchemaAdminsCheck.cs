using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-0308 – Schema Admins should be empty except while a schema extension is being installed.
/// </summary>
public sealed class SchemaAdminsCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0308",
        Title: "Schema Admins Group Not Empty",
        Category: "Privileged Access",
        Description: "Ensures that no account is a standing member of the Schema Admins group.",
        Severity: CheckSeverity.Medium)
    {
        // Scanner estimate: the risk packs contain no entry for this check yet.
        CvssScore = 6.7m,
        CvssVector = "AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
        ExtendedDescription = "Members of Schema Admins can extend and modify the Active Directory schema. Schema changes are forest-wide and cannot be undone, so the group is only needed during a planned extension (for example Exchange or LAPS) and should be empty the rest of the time. A standing member is a Tier 0 account that unnecessarily widens the attack surface.",
        MitigationGuidance = "1. Remove all members from Schema Admins.\n2. For a schema change add one named administrator temporarily, perform the change under change control and remove the account afterwards.\n3. Alert on membership changes of the group."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var domain = await adapter.GetDomainInfoAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Empty the group and add an administrator only for the duration of a schema change.",
            TechnicalBackground = "A compromised schema administrator can plant attributes and default security descriptors that persist for the lifetime of the forest.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-b--privileged-accounts-and-groups-in-active-directory"
        };

        if (!domain.IsReadable(DomainInfoParts.SchemaAdmins))
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = domain.HasData ? "The Schema Admins group could not be read." : "Domain information could not be collected.";
            return result;
        }

        var direct = domain.SchemaAdminMembers;
        var nested = domain.SchemaAdminNestedMembers.Where(n => !direct.Contains(n, StringComparer.OrdinalIgnoreCase)).ToList();
        if (direct.Count == 0 && nested.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "The Schema Admins group has no members, direct or through nested groups.";
            return result;
        }

        result.AddDetails(direct.OrderBy(m => m, StringComparer.OrdinalIgnoreCase)
            .Concat(nested.OrderBy(m => m, StringComparer.OrdinalIgnoreCase).Select(m => $"{m} (through a nested group)"))
            .ToList());
        result.Outcome = CheckOutcome.Fail;
        result.RiskScore = CheckHelpers.CvssRisk(Definition, 67);
        result.Summary = nested.Count == 0
            ? direct.Count == 1 ? "1 standing member in Schema Admins." : $"{direct.Count} standing members in Schema Admins."
            : $"Standing members in Schema Admins: {direct.Count + nested.Count}, {nested.Count} of them through nested groups.";
        return result;
    }
}
