using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0625 – user rights assignment deviates from the baseline. Part of the GPO baseline (see <see cref="GpoBaselineCheck"/>).
/// </summary>
public sealed class GpoUserRightsBaselineCheck : GpoBaselineCheck
{
    public override CheckDefinition Definition { get; } = new(
        Id: "AD-0625",
        Title: "User Rights Assignment Deviates From the Baseline",
        Category: "Group Policy",
        Description: "Compares the accounts that hold each user right on the domain controllers with the Microsoft Security Baseline.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 6.1m,
        MitreAttackTechniques = new[] { "T1562.001", "T1484.001" },
        ExtendedDescription = "User rights decide who may log on locally or remotely, debug processes, load drivers, take ownership of objects or impersonate other accounts. A right that is held by a broad or unexpected group gives that group a direct path to control of the domain controller. The baseline lists the exact accounts that should hold each right; domain controllers have legitimate additions (for example Enterprise Domain Controllers) which are ignored, everything else needs a reason.",
        MitigationGuidance = "Remove the unexpected accounts from the user rights in the Default Domain Controllers Policy, grant remote logon only to the administrative groups that need it, and keep debug, backup and driver rights restricted to Administrators."
    };

    protected override IReadOnlyCollection<BaselineGroup> Groups { get; } = new[] { BaselineGroup.UserRight };

    protected override string Subject => "user rights";
}
