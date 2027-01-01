using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0918 – the state of the GPOs: not linked, linked only through disabled links, switched off, empty, version differing between
/// Active Directory and SYSVOL, folders without an object and replication leftovers. Each one is a policy that does not do what its name
/// suggests, or a sign that the replication of SYSVOL is behind.
/// </summary>
public sealed class GpoHygieneCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: GpoAnalysis.HygieneCheckId,
        Title: "Group Policy Objects in a Broken or Unused State",
        Category: "Group Policy",
        Description: "Finds GPOs that are not linked or linked only through disabled links, with both configurations disabled, empty, with a different version in Active Directory and SYSVOL or without a policy folder, SYSVOL folders without a GPO and replication leftovers.",
        Severity: CheckSeverity.Low)
    {
        CvssScore = 3.1m,
        CvssVector = "AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:L/A:N",
        ExtendedDescription = "A group policy lives in two places that are replicated separately: the object in Active Directory and the folder in SYSVOL. They have to agree. A higher version in Active Directory than in SYSVOL means the computers read an older policy than the one the administrator saved; a missing folder means the GPO does nothing at all. GPOs that are not linked, disabled or empty clutter the console, hide the real policy structure and are a common place to find forgotten settings and delegations. Folders without an object, and the 'NtFrs' files that the retired File Replication Service leaves after a conflict, are remains of a broken replication and can contain old scripts.",
        MitigationGuidance = "1. Resolve the replication problem first when the versions differ: check DFSR (dfsrdiag) and the health of the domain controllers, then save the GPO again so that both versions are raised.\n2. Delete the GPOs that are not linked, empty or disabled after a backup (Backup-GPO), or document why they are kept.\n3. Remove folders in SYSVOL\\Policies that have no object after checking their content.\n4. Delete the NtFrs leftovers once the migration from FRS to DFSR is complete.",
        ValidationSteps = "Get-GPO -All | Where-Object { $_.GpoStatus -eq 'AllSettingsDisabled' }; Get-GPOReport -All -ReportType Xml to find empty GPOs; compare versionNumber in Active Directory with Version= in GPT.INI of the policy folder.",
        TierImpact = "Tier 0 / Tier 1 / Tier 2",
        MitreAttackTechniques = new[] { "T1484.001" },
        AdditionalReferences = new[] { "https://learn.microsoft.com/troubleshoot/windows-server/group-policy/gpo-sysvol-replication-issues" }
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var gpos = await adapter.GetGroupPolicyObjectsAsync(cancellationToken);
        var snapshot = await adapter.GetPolicySettingsAsync(cancellationToken);
        var content = await adapter.GetGpoContentAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Fix the SYSVOL replication when versions differ, back up and delete GPOs that are unused or empty, and remove folders and leftovers that have no GPO.",
            TechnicalBackground = "A GPO is linked when an enabled or disabled link in the domain, an OU or a site points to it. The version compares the versionNumber of the group policy container with the Version line of GPT.INI; the high word counts changes of the computer configuration, the low word of the user configuration.",
            BestPracticeReference = "https://learn.microsoft.com/troubleshoot/windows-server/group-policy/gpo-sysvol-replication-issues"
        };

        if (gpos.Count == 0 && !content.HasData)
        {
            return result.NoData("Group Policy objects");
        }

        var warnings = new List<string>();
        var folders = content.HasData ? content.Gpos.ToDictionary(f => f.Id) : new Dictionary<Guid, GpoFolderInfo>();
        var settings = snapshot.HasData ? snapshot.Gpos.GroupBy(g => g.Id).ToDictionary(g => g.Key, g => g.First()) : new Dictionary<Guid, GpoPolicySettings>();
        var containers = snapshot.HasData ? snapshot.Containers : null;
        var names = gpos.ToDictionary(g => g.Id, g => g.Name);
        foreach (var folder in content.Gpos)
        {
            names.TryAdd(folder.Id, folder.Name);
        }

        foreach (var id in names.Keys.OrderBy(i => names[i], StringComparer.OrdinalIgnoreCase))
        {
            folders.TryGetValue(id, out var folder);
            settings.TryGetValue(id, out var setting);
            foreach (var issue in GpoAnalysis.HygieneIssues(folder, setting, containers, id))
            {
                warnings.Add($"GPO '{names[id]}': {issue.Text}");
            }
        }

        if (content.HasData)
        {
            warnings.AddRange(content.OrphanedFolders.Select(f => $"SYSVOL folder {f}: no group policy container in Active Directory points to it"));
            warnings.AddRange(content.MorphedItems.Select(m => $"{m} (leftover of a replication conflict of the File Replication Service)"));
        }

        var notAssessed = new List<string>();
        if (!content.HasData)
        {
            notAssessed.Add("SYSVOL could not be read, so versions, empty GPOs and leftovers are unknown");
        }

        if (!snapshot.HasData)
        {
            notAssessed.Add("the GPO links could not be read, so unlinked GPOs are unknown");
        }

        result.Conclude(Array.Empty<string>(), warnings,
            (names.Count == 1
                ? "The only GPO is linked, filled and in step between Active Directory and SYSVOL; SYSVOL holds no orphaned folder and no replication leftover."
                : $"The {names.Count} GPOs are linked, filled and in step between Active Directory and SYSVOL; SYSVOL holds no orphaned folder and no replication leftover.")
            + (notAssessed.Count > 0 ? $" Not assessed: {string.Join("; ", notAssessed)}." : string.Empty),
            (f, w) => w == 1
                ? "1 hygiene problem in the Group Policy objects and SYSVOL."
                : $"{w} hygiene problems in the Group Policy objects and SYSVOL.", warningRisk: 25);
        if (warnings.Any(w => w.Contains("AppLocker", StringComparison.OrdinalIgnoreCase) || w.Contains("App Locker", StringComparison.OrdinalIgnoreCase) || w.Contains("WDAC", StringComparison.OrdinalIgnoreCase)))
        {
            result.TextValues["appControlNote"] = "Here this affects, for example, the AppLocker and WDAC base policies (see AD-0916).";
        }
        if (result.Outcome != CheckOutcome.Pass)
        {
            foreach (var note in notAssessed)
            {
                result.AddFindingDetail($"Not assessed: {note}");
            }
        }

        return result;
    }
}
