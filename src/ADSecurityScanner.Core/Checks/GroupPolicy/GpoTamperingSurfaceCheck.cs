using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0901 — detects unsafe write permissions on Group Policy objects and SYSVOL templates.
/// </summary>
public sealed class GpoTamperingSurfaceCheck : IHealthCheck
{
    private static readonly string[] PrivilegedEditors =
    {
        "domain admins",
        "enterprise admins",
        "administrators",
        "system",
        "group policy creator owners",
        "creator owner",
        "enterprise domain controllers"
    };

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0901",
        Title: "GPO Tampering Surface",
        Category: "Group Policy",
        Description: "Flags GPOs whose AD object or SYSVOL template allows non-admin principals to write or edit settings.",
        Severity: CheckSeverity.Critical); 

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var gpos = await adapter.GetGroupPolicyObjectsAsync(cancellationToken);

        var result = new CheckResult(Definition)
        {
            Remediation = "Restrict GPO edit rights to tier-aligned admin groups only, remove broad write access from both the GPO object and SYSVOL folders, and implement change control over all Tier 0/1 policies.",
            TechnicalBackground = "Write access to a GPO or its SYSVOL contents allows attackers to push scripts, modify security settings, or add malicious local admins across the environment.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/manage/group-policy/group-policy-overview"
        };

        if (gpos.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "Group policy metadata was not available from the adapter.";
            return result;
        }

        var flagged = new List<(GroupPolicyObject gpo, string surface, GpoPermissionEntry entry)>();

        foreach (var gpo in gpos)
        {
            flagged.AddRange(FindUnsafeEntries(gpo.DirectoryPermissions, gpo, "GPC"));
            flagged.AddRange(FindUnsafeEntries(gpo.SysvolPermissions, gpo, "SYSVOL"));
        }

        if (flagged.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.RiskScore = 0;
            result.Summary = "All evaluated GPOs restrict write access to administrative principals.";
            return result.NoteUnreadableGpos(gpos);
        }

        result.AffectedCount = flagged.Count;
        foreach (var item in flagged.Take(25))
        {
            var tier = item.gpo.Tier == AdministrativeTier.Unknown ? "Unknown tier" : item.gpo.Tier.ToString();
            var target = item.gpo.LinkedTargets.FirstOrDefault() ?? "unlinked";
            var detail = $"{item.gpo.Name} ({item.surface}) → {item.entry.Principal} has {item.entry.Permission} ({tier}, target: {target})";
            result.AddFindingDetail(detail);
        }

        if (flagged.Count > 25)
        {
            result.AddFindingDetail($"... {flagged.Count - 25} additional entries truncated");
        }

        var tierZeroExposure = flagged.Any(f => f.gpo.Tier == AdministrativeTier.Tier0);
        result.Outcome = tierZeroExposure ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = tierZeroExposure ? 95 : 75;
        result.Summary = tierZeroExposure
            ? $"{flagged.Count} GPO write surfaces expose Tier 0 policies."
            : $"{flagged.Count} GPO write surfaces allow non-admin modification.";

        return result.NoteUnreadableGpos(gpos);
    }

    private static IEnumerable<(GroupPolicyObject gpo, string surface, GpoPermissionEntry entry)> FindUnsafeEntries(
        IReadOnlyCollection<GpoPermissionEntry> entries,
        GroupPolicyObject gpo,
        string surface)
    {
        foreach (var entry in entries)
        {
            if (!entry.HasWriteAccess)
            {
                continue;
            }

            var principal = entry.Principal?.Trim();
            if (string.IsNullOrWhiteSpace(principal))
            {
                continue;
            }

            // exact names without their domain: "Helpdesk Administrators" or "Systems Team" are not Administrators or SYSTEM,
            // and "Remote Desktop Users" is not "Users"
            var plainName = principal[(principal.LastIndexOf('\\') + 1)..].Trim();
            var isPrivileged = PrivilegedEditors.Contains(plainName, StringComparer.OrdinalIgnoreCase);
            var isBroad = PolicyAccounts.IsBroad(principal);

            if (gpo.Tier == AdministrativeTier.Tier0 && !isPrivileged)
            {
                yield return (gpo, surface, entry);
                continue;
            }

            if (isBroad)
            {
                yield return (gpo, surface, entry);
            }
        }
    }
}

