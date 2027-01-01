using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0935 – User Rights Assignment Deviates. Part of the CIS Windows 11 baseline (see <see cref="GpoWindows11BaselineCheck"/>).
/// </summary>
public sealed class GpoWin11UserRightsBaselineCheck : GpoWindows11BaselineCheck
{
    public override CheckDefinition Definition { get; } = new(
        Id: "AD-0935",
        Title: "CIS Windows 11 Baseline: User Rights Assignment Deviates",
        Category: "Group Policy",
        Description: "Compares the accounts that hold each user right on the Windows 11 computers with the CIS Benchmark.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 5.4m,
        MitreAttackTechniques = new[] { "T1562.001", "T1484.001" },
        ExtendedDescription = "User rights decide who may log on locally, over the network or with Remote Desktop, debug processes, back up files or load drivers. A right that is too broad on a workstation lets ordinary accounts reach other computers or read credentials from memory.",
        MitigationGuidance = "Remove the unexpected accounts from the user rights in a GPO linked to the workstation OUs; deny network and Remote Desktop logon to local accounts, keep debug, backup and driver rights with Administrators only."
    };

    protected override IReadOnlyCollection<BaselineGroup> Groups { get; } = new[] { BaselineGroup.UserRight };

    protected override string Subject => "user rights";}
