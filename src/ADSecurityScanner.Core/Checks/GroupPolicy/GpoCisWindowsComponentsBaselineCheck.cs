using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0925 – Other Windows Component Settings Deviate. Part of the CIS baseline (see <see cref="GpoBaselineCheck"/>).
/// </summary>
public sealed class GpoCisWindowsComponentsBaselineCheck : GpoBaselineCheck
{
    public override CheckDefinition Definition { get; } = new(
        Id: "AD-0925",
        Title: "CIS Baseline: Other Windows Component Settings Deviate",
        Category: "Group Policy",
        Description: "Compares the remaining registry-based settings (Windows components, printing, update and telemetry, system policies) with the CIS Benchmark.",
        Severity: CheckSeverity.Low)
    {
        CvssScore = 3.7m,
        MitreAttackTechniques = new[] { "T1562.001", "T1484.001" },
        ExtendedDescription = "The remaining recommendations reduce attack surface: unnecessary components (print spooler, Autoplay, cloud content, consumer features), telemetry and the update policy. They are lower in impact than authentication settings, but every enabled feature that a domain controller does not need can be abused.",
        MitigationGuidance = "Apply the listed values in a hardening GPO. Many of these settings are Level 2 recommendations that trade functionality for safety; decide them per role and document accepted deviations."
    };

    protected override BaselineBenchmark Benchmark => BaselineCatalog.Cis;

    protected override IReadOnlyCollection<BaselineGroup> Groups { get; } = new[] { BaselineGroup.Registry };

    protected override string Subject => "Windows component settings";
    protected override bool InScope(BaselineSetting setting) => CisBaselineAreas.Other.Contains(setting.Area);
}
