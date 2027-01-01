using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0926 – Account Policy and Security Options Deviate. Part of the CIS baseline (see <see cref="GpoBaselineCheck"/>).
/// </summary>
public sealed class GpoCisAccountPolicyBaselineCheck : GpoBaselineCheck
{
    public override CheckDefinition Definition { get; } = new(
        Id: "AD-0926",
        Title: "CIS Baseline: Account Policy and Security Options Deviate",
        Category: "Group Policy",
        Description: "Compares the password, lockout and security option settings of the domain policy with the CIS Benchmark.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 5.9m,
        MitreAttackTechniques = new[] { "T1562.001", "T1484.001" },
        ExtendedDescription = "The password and lockout policy of the Default Domain Policy limits how quickly passwords can be guessed and how long a stolen password stays valid. Weak values make password spraying and offline cracking cheap.",
        MitigationGuidance = "Set the CIS values in the Default Domain Policy: 24 passwords of history, a maximum age of at most 365 days, a minimum length of 14, complexity on, a lockout threshold of 5 or fewer attempts with a duration and reset of 15 minutes, and reversible encryption off. Use fine-grained password policies for accounts that need more."
    };

    protected override BaselineBenchmark Benchmark => BaselineCatalog.Cis;

    protected override IReadOnlyCollection<BaselineGroup> Groups { get; } = new[] { BaselineGroup.AccountPolicy, BaselineGroup.SecurityOption };

    protected override string Subject => "account policy and security option settings";}
