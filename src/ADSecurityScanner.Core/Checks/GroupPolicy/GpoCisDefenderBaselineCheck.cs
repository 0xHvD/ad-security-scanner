using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0924 – Defender and Attack Surface Reduction Settings Deviate. Compares with the CIS Defender Antivirus Benchmark (see <see cref="GpoBaselineCheck"/>).
/// </summary>
public sealed class GpoCisDefenderBaselineCheck : GpoBaselineCheck
{
    public override CheckDefinition Definition { get; } = new(
        Id: "AD-0924",
        Title: "CIS Baseline: Defender and Attack Surface Reduction Settings Deviate",
        Category: "Group Policy",
        Description: "Compares the Microsoft Defender Antivirus and attack surface reduction rule settings with the CIS Benchmark.",
        Severity: CheckSeverity.Low)
    {
        CvssScore = 3.7m,
        MitreAttackTechniques = new[] { "T1562.001", "T1484.001" },
        ExtendedDescription = "Real-time protection, cloud protection and the attack surface reduction rules stop common malware behaviour such as credential theft from LSASS, script-based downloads and abuse of vulnerable drivers. A domain controller without them depends on other tools to stop commodity attacks.",
        MitigationGuidance = "Enable real-time protection and behaviour monitoring, turn on the attack surface reduction rules in block mode (test in audit mode first) and configure Defender through a GPO linked to the Domain Controllers OU."
    };

    protected override BaselineBenchmark Benchmark => BaselineCatalog.CisDefender;

    protected override IReadOnlyCollection<BaselineGroup> Groups { get; } = new[] { BaselineGroup.Registry };

    protected override string Subject => "Defender and attack surface reduction settings";
}
