using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0927 – User Rights Assignment Deviates. Part of the CIS baseline (see <see cref="GpoBaselineCheck"/>).
/// </summary>
public sealed class GpoCisUserRightsBaselineCheck : GpoBaselineCheck
{
    public override CheckDefinition Definition { get; } = new(
        Id: "AD-0927",
        Title: "CIS Baseline: User Rights Assignment Deviates",
        Category: "Group Policy",
        Description: "Compares the accounts that hold each user right on the domain controllers with the CIS Benchmark.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 5.9m,
        MitreAttackTechniques = new[] { "T1562.001", "T1484.001" },
        ExtendedDescription = "User rights decide who may log on locally or remotely, debug processes, back up files, load drivers or impersonate users. A right held by a broad or unexpected group gives that group a direct path to control of the domain controller.",
        MitigationGuidance = "Remove the unexpected accounts from the user rights in the Default Domain Controllers Policy. Keep debug, backup, restore, driver and take-ownership rights with Administrators only, and keep operator groups off interactive and Remote Desktop logon."
    };

    protected override BaselineBenchmark Benchmark => BaselineCatalog.Cis;

    protected override IReadOnlyCollection<BaselineGroup> Groups { get; } = new[] { BaselineGroup.UserRight };

    protected override string Subject => "user rights";}
