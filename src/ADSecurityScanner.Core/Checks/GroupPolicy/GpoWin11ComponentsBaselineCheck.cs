using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0933 – Other Windows Component Settings Deviate. Part of the CIS Windows 11 baseline (see <see cref="GpoWindows11BaselineCheck"/>).
/// </summary>
public sealed class GpoWin11ComponentsBaselineCheck : GpoWindows11BaselineCheck
{
    public override CheckDefinition Definition { get; } = new(
        Id: "AD-0933",
        Title: "CIS Windows 11 Baseline: Other Windows Component Settings Deviate",
        Category: "Group Policy",
        Description: "Compares the remaining registry-based settings of the Windows 11 computers (Windows components, printing, update and telemetry, BitLocker, system policies) with the CIS Benchmark.",
        Severity: CheckSeverity.Low)
    {
        CvssScore = 3.4m,
        MitreAttackTechniques = new[] { "T1562.001", "T1484.001" },
        ExtendedDescription = "The remaining recommendations reduce the attack surface of the client: Autoplay, consumer features, cloud content, telemetry, drive encryption and the update policy. They matter less than the authentication settings, but each unneeded feature on a workstation is something an attacker or a careless user can use.",
        MitigationGuidance = "Apply the listed values in a hardening GPO. Many of these settings are Level 2 recommendations that trade functionality for safety; decide them per user group and document accepted deviations."
    };

    protected override IReadOnlyCollection<BaselineGroup> Groups { get; } = new[] { BaselineGroup.Registry };

    protected override string Subject => "Windows component settings";
    protected override bool InScope(BaselineSetting setting) => CisBaselineAreas.Other.Contains(setting.Area);
}
