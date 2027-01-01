using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0920 – systems that Group Policy does not reach: computers without any GPO, in the default container (no OU, so no policy of
/// their own), below an OU that blocks inheritance, filtered out of the GPOs on their path, and systems for which the GPOs that do apply
/// configure none or hardly any of the settings of the baseline for their kind. The report page "Coverage" lists every system with the GPOs
/// that reach it.
/// </summary>
public sealed class GpoCoverageCheck : IHealthCheck
{

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0920",
        Title: "Systems Not Reached by Group Policy",
        Category: "Group Policy",
        Description: "Works out for every computer which GPOs reach it and reports systems without a GPO, in the default container, below blocked inheritance, filtered out of GPOs, and systems whose GPOs configure none or few settings of the baseline for their kind.",
        Severity: CheckSeverity.High)
    {
        CvssScore = 6.5m,
        CvssVector = "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        ExtendedDescription = "A hardening baseline protects only the computers it reaches. A GPO that is linked to an OU does nothing for the computers in the default container, for computers below an OU that blocks inheritance, or for computers that security filtering leaves out; a computer in the default container 'Computers' receives only what is linked to the domain, because no GPO can be linked to a container that is not an OU. These systems run on weaker settings than the baseline says, and nobody notices because every GPO looks linked and enabled in the console. The check follows the processing order of Group Policy (domain, then OUs, enforced links last, blocked inheritance, disabled links), asks each GPO whether the computer holds the right to apply it, and measures how much of the baseline for its kind (Microsoft Security Baseline for domain controllers, CIS Server benchmark for member servers, CIS Windows 11 benchmark for Windows 11) the GPOs that really reach it configure.",
        MitigationGuidance = "1. Move the computers out of the default container into OUs that match their role (redircmp sets the default for new computers).\n2. Link the baseline GPOs to the OUs of every kind of system: domain controllers, member servers, clients.\n3. Remove 'Block inheritance' from OUs that hold managed systems, or link the baseline GPOs at the blocked OU or enforce them.\n4. Check the security filter of each GPO: add the missing group, or remove a stale filter.\n5. Re-run the assessment and compare the baseline coverage of each group.",
        ValidationSteps = "gpresult /h report.html /scope computer on one computer of each listed group shows the GPOs that apply and those that are filtered out. Get-GPInheritance -Target \"<OU DN>\" shows the links, the blocked inheritance and the GPOs that are not applied. Get-ADComputer -Filter * -SearchBase \"CN=Computers,<domain DN>\" lists the systems in the default container.",
        TierImpact = "Tier 0 / Tier 1 / Tier 2",
        MitreAttackTechniques = new[] { "T1562.001", "T1484.001" },
        AdditionalReferences = new[] { "https://learn.microsoft.com/windows-server/identity/ad-ds/manage/group-policy/group-policy-processing" }
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var computers = await adapter.GetComputerAccountsAsync(cancellationToken);
        var gpos = await adapter.GetGroupPolicyObjectsAsync(cancellationToken);
        var policy = await adapter.GetPolicySettingsAsync(cancellationToken);
        var membership = await adapter.GetGpoFilterMembershipAsync(cancellationToken);
        var domain = await adapter.GetDomainInfoAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Move computers out of the default container, link the baseline GPOs to every kind of system, remove blocked inheritance from managed OUs and correct the security filters.",
            TechnicalBackground = "The processing order is domain, then the OUs down to the computer, with enforced links last, 'block inheritance' discarding the non-enforced links above it and disabled links ignored. GPOs linked to sites are not resolved (the site of a computer is not collected), local policy and loopback processing are not seen, and the query of a WMI filter is not evaluated: such GPOs count as conditional. The coverage of a baseline counts the settings that a GPO which reaches the group configures; a setting that is only compliant because of the Windows default does not count as configured.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/manage/group-policy/group-policy-processing"
        };

        var enabled = computers.Count(c => c.Enabled && !c.IsReplicationConflict);
        if (enabled == 0)
        {
            return result.NoData("computer accounts");
        }

        var coverage = GpoCoverageBuilder.Build(computers, gpos, policy, membership, domain);
        if (!coverage.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The GPO links could not be read, so it is not known which GPOs reach which computers.";
            return result;
        }

        var failures = new List<string>();
        var warnings = new List<string>();
        foreach (var group in coverage.Groups)
        {
            if (group.Gaps.Count > 0)
            {
                result.AddObjectGroup(group.Label, group.Kind, group.Computers);
            }

            var systems = $"{group.Computers.Count} system{(group.Computers.Count == 1 ? string.Empty : "s")}";
            foreach (var gap in group.Gaps)
            {
                (gap.Level == GpoIssueLevel.Fail ? failures : warnings).Add($"{group.Label} ({group.Kind}, {systems}): {gap.Text}");
            }
        }

        var affected = coverage.ComputersWithGaps;
        result.Conclude(failures, warnings,
            (coverage.ComputersAssessed == 1
                ? "The only computer is reached by GPOs below the domain level and by the baseline for its kind."
                : $"All {coverage.ComputersAssessed} computers are reached by GPOs below the domain level and by the baseline for their kind.")
            + (coverage.FilterMembershipKnown ? string.Empty : " The members of security filter groups could not be resolved; GPOs filtered to a group count as conditional."),
            (f, w) => $"Computers with gaps in their policy coverage: {affected} of {coverage.ComputersAssessed} (enabled computer accounts including domain controllers); gaps: {f} critical, {w} to review.", warningRisk: 45);
        result.AffectedCount = affected;
        return result;
    }
}
