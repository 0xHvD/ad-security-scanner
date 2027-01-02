using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0917 – GPOs that their targets cannot read or that nobody may apply. After MS16-072 the computer fetches the policy of its user, so
/// a GPO must be readable for Authenticated Users or Domain Computers; a security filter takes the right to <em>apply</em> from the broad
/// groups but must leave the right to read. A linked GPO that no one but the administrators may apply does nothing.
/// </summary>
public sealed class GpoPermissionsCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: GpoAnalysis.PermissionCheckId,
        Title: "GPOs That Cannot Be Read or Applied by Their Targets",
        Category: "Group Policy",
        Description: "Finds GPOs that neither Authenticated Users nor Domain Computers may read (MS16-072) and linked GPOs that no principal besides the administrators may apply.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 4.3m,
        CvssVector = "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N",
        ExtendedDescription = "Since MS16-072 (June 2016) the computer account retrieves the policy of a user in its own security context. A GPO that was security-filtered by removing Authenticated Users, without giving Domain Computers read access, therefore does not apply to the user any more: the hardening it carries is silently missing. The opposite mistake is just as quiet: removing the right to apply from Authenticated Users and never adding the filter group leaves a linked GPO that applies to nobody, while the report of the Group Policy Management Console still shows it as linked and enabled. Both are security configuration that exists on paper only.",
        MitigationGuidance = "1. Give Authenticated Users (or at least Domain Computers) the Read permission on every GPO; remove only 'Apply group policy' for a security filter.\n2. Add the filter group with Read and Apply group policy to a GPO that was filtered.\n3. Delete a GPO that is linked but meant for nobody.\n4. Check the result with the Group Policy Results wizard on a target computer.",
        ValidationSteps = "Get-GPPermission -Name <GPO> -All | Select Trustee, Permission. The group policy modelling or results wizard lists a GPO that is denied for security reasons.",
        TierImpact = "Tier 0 / Tier 1 / Tier 2",
        MitreAttackTechniques = new[] { "T1484.001" },
        AdditionalReferences = new[] { "https://learn.microsoft.com/troubleshoot/windows-server/group-policy/apply-group-policy-using-security-group-filtering" }
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var gpos = await adapter.GetGroupPolicyObjectsAsync(cancellationToken);
        var snapshot = await adapter.GetPolicySettingsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Grant Authenticated Users or Domain Computers the Read permission on every GPO and the right to apply to the group the GPO is meant for.",
            TechnicalBackground = "The permissions are those of the group policy container in Active Directory. 'Read' is any permission that includes it (Edit settings and Edit settings, delete, modify security included); 'Apply group policy' is the extended right edacfd8f-ffb3-11d1-b41d-00a0c968f939. A GPO counts as linked when an enabled link in the domain, an OU or a site points to it.",
            BestPracticeReference = "https://learn.microsoft.com/troubleshoot/windows-server/group-policy/apply-group-policy-using-security-group-filtering"
        };

        if (gpos.Count == 0)
        {
            return result.NoData("Group Policy objects");
        }

        var linkedIds = snapshot.HasData
            ? snapshot.Containers.SelectMany(c => c.Links).Where(l => l.Enabled).Select(l => l.GpoId).ToHashSet()
            : new HashSet<Guid>();
        var failures = new List<string>();
        var warnings = new List<string>();
        foreach (var gpo in gpos.OrderBy(g => g.Name, StringComparer.OrdinalIgnoreCase))
        {
            foreach (var issue in GpoAnalysis.PermissionIssues(gpo, gpo.LinkedTargets.Count > 0 || linkedIds.Contains(gpo.Id)))
            {
                (issue.Level == GpoIssueLevel.Fail ? failures : warnings).Add($"GPO '{gpo.Name}': {issue.Text}");
            }
        }

        return result.Conclude(failures, warnings,
            gpos.Count == 1
                ? "The only GPO can be read by Authenticated Users or Domain Computers and applied by the intended computers or users."
                : $"All {gpos.Count} GPOs can be read by Authenticated Users or Domain Computers and applied by the intended computers or users.",
            (f, w) => $"Linked GPOs that their targets cannot read: {f}; further GPOs that cannot be applied or read: {w}.", warningRisk: 40)
            .NoteUnreadableGpos(gpos);
    }
}
