using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0928 – Advanced Audit Policy Deviates. Part of the CIS baseline (see <see cref="GpoBaselineCheck"/>).
/// </summary>
public sealed class GpoCisAuditPolicyBaselineCheck : GpoBaselineCheck
{
    public override CheckDefinition Definition { get; } = new(
        Id: "AD-0928",
        Title: "CIS Baseline: Advanced Audit Policy Deviates",
        Category: "Group Policy",
        Description: "Compares the Advanced Audit Policy subcategories on the domain controllers with the CIS Benchmark.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 5.9m,
        MitreAttackTechniques = new[] { "T1562.001", "T1484.001" },
        ExtendedDescription = "The Advanced Audit Policy decides which security events the domain controllers write. Without the subcategories of the benchmark, logons, account and group changes, Kerberos tickets and directory changes leave no trace.",
        MitigationGuidance = "Configure the subcategories of the benchmark in the Default Domain Controllers Policy, enable Force audit policy subcategory settings, size the Security log for the volume and forward the events to a central collector."
    };

    protected override BaselineBenchmark Benchmark => BaselineCatalog.Cis;

    protected override IReadOnlyCollection<BaselineGroup> Groups { get; } = new[] { BaselineGroup.AuditPolicy };

    protected override string Subject => "audit subcategories";}
