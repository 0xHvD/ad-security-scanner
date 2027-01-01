using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0624 – account policy and security options deviate from the baseline. Part of the GPO baseline (see <see cref="GpoBaselineCheck"/>).
/// </summary>
public sealed class GpoAccountPolicyBaselineCheck : GpoBaselineCheck
{
    public override CheckDefinition Definition { get; } = new(
        Id: "AD-0624",
        Title: "Account Policy and Security Options Deviate From the Baseline",
        Category: "Group Policy",
        Description: "Compares the password, lockout and security option settings of the domain policy with the Microsoft Security Baseline.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 5.3m,
        MitreAttackTechniques = new[] { "T1562.001", "T1484.001" },
        ExtendedDescription = "The account policy of the Default Domain Policy decides how long passwords must be, whether they must be complex, how often they must change and when an account is locked out. A weak policy makes password guessing and spraying cheap. The security options add settings such as the anonymous SID/name lookup that expose account names to unauthenticated users.",
        MitigationGuidance = "Set the baseline values in the Default Domain Policy: password length of at least 14, complexity enabled, history of 24, lockout after 10 failed attempts for 15 minutes with a 15 minute reset, reversible encryption off and anonymous name lookup disabled. Use fine-grained password policies for accounts that need stronger values."
    };

    protected override IReadOnlyCollection<BaselineGroup> Groups { get; } = new[] { BaselineGroup.AccountPolicy, BaselineGroup.SecurityOption };

    protected override string Subject => "account policy and security option settings";
}
