using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0626 – advanced audit policy deviates from the baseline. Part of the GPO baseline (see <see cref="GpoBaselineCheck"/>).
/// </summary>
public sealed class GpoAuditPolicyBaselineCheck : GpoBaselineCheck
{
    public override CheckDefinition Definition { get; } = new(
        Id: "AD-0626",
        Title: "Advanced Audit Policy Deviates From the Baseline",
        Category: "Group Policy",
        Description: "Compares the Advanced Audit Policy subcategories on the domain controllers with the Microsoft Security Baseline.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 4.8m,
        MitreAttackTechniques = new[] { "T1562.001", "T1484.001" },
        ExtendedDescription = "The Advanced Audit Policy decides which security events the domain controllers write: logons, account and group changes, Kerberos tickets, directory service access and policy changes. Without the subcategories of the baseline, an intrusion or a change by an administrator leaves no trace, and an investigation has nothing to work with.",
        MitigationGuidance = "Configure the subcategories of the baseline in the Default Domain Controllers Policy with advanced audit policy, enable the policy Force audit policy subcategory settings so that legacy categories do not override them, size the Security event log for the volume and forward the events to a central collector."
    };

    protected override IReadOnlyCollection<BaselineGroup> Groups { get; } = new[] { BaselineGroup.AuditPolicy };

    protected override string Subject => "audit subcategories";
}
