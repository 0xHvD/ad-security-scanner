using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0936 – Advanced Audit Policy Deviates. Part of the CIS Windows 11 baseline (see <see cref="GpoWindows11BaselineCheck"/>).
/// </summary>
public sealed class GpoWin11AuditPolicyBaselineCheck : GpoWindows11BaselineCheck
{
    public override CheckDefinition Definition { get; } = new(
        Id: "AD-0936",
        Title: "CIS Windows 11 Baseline: Advanced Audit Policy Deviates",
        Category: "Group Policy",
        Description: "Compares the Advanced Audit Policy subcategories on the Windows 11 computers with the CIS Benchmark.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 5.4m,
        MitreAttackTechniques = new[] { "T1562.001", "T1484.001" },
        ExtendedDescription = "Without the audit subcategories of the benchmark, logons, process creation, account changes and policy changes on workstations leave no trace, and an investigation of a compromised client has nothing to start from.",
        MitigationGuidance = "Configure the subcategories of the benchmark in a GPO linked to the workstation OUs, enable Force audit policy subcategory settings, size the Security log and forward the events to a central collector."
    };

    protected override IReadOnlyCollection<BaselineGroup> Groups { get; } = new[] { BaselineGroup.AuditPolicy };

    protected override string Subject => "audit subcategories";}
