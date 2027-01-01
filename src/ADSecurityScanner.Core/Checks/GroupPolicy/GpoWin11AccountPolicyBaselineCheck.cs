using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0934 – Account Policy and Security Options Deviate. Part of the CIS Windows 11 baseline (see <see cref="GpoWindows11BaselineCheck"/>).
/// </summary>
public sealed class GpoWin11AccountPolicyBaselineCheck : GpoWindows11BaselineCheck
{
    public override CheckDefinition Definition { get; } = new(
        Id: "AD-0934",
        Title: "CIS Windows 11 Baseline: Account Policy and Security Options Deviate",
        Category: "Group Policy",
        Description: "Compares the password, lockout and security option settings that apply to the Windows 11 computers with the CIS Benchmark.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 5.4m,
        MitreAttackTechniques = new[] { "T1562.001", "T1484.001" },
        ExtendedDescription = "The password and lockout policy limits how fast passwords can be guessed and how long a stolen password stays valid. The account policy of domain accounts is taken from the domain root; weak values make password spraying and offline cracking cheap.",
        MitigationGuidance = "Set the CIS values in the Default Domain Policy: 24 passwords of history, a maximum age of at most 365 days, a minimum length of 14, complexity on, and lockout after 5 or fewer attempts for 15 minutes with a reset of 15 minutes."
    };

    protected override IReadOnlyCollection<BaselineGroup> Groups { get; } = new[] { BaselineGroup.AccountPolicy, BaselineGroup.SecurityOption };

    protected override string Subject => "account policy and security option settings";}
