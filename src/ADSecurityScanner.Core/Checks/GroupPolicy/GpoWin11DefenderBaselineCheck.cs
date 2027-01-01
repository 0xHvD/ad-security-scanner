using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0932 – Defender and Attack Surface Reduction Settings Deviate. Compares with the CIS Defender Antivirus Benchmark (see <see cref="GpoWindows11BaselineCheck"/>).
/// </summary>
public sealed class GpoWin11DefenderBaselineCheck : GpoWindows11BaselineCheck
{
    public override CheckDefinition Definition { get; } = new(
        Id: "AD-0932",
        Title: "CIS Windows 11 Baseline: Defender and Attack Surface Reduction Settings Deviate",
        Category: "Group Policy",
        Description: "Compares the Microsoft Defender Antivirus and attack surface reduction settings of the Windows 11 computers with the CIS Benchmark.",
        Severity: CheckSeverity.Low)
    {
        CvssScore = 3.4m,
        MitreAttackTechniques = new[] { "T1562.001", "T1484.001" },
        ExtendedDescription = "Real-time protection, cloud protection and the attack surface reduction rules stop the typical workstation attacks: malicious Office macros, script-based downloaders, credential theft from LSASS and abuse of vulnerable drivers.",
        MitigationGuidance = "Enable real-time protection and behaviour monitoring, turn on the attack surface reduction rules in block mode (audit mode first) and configure Defender with a GPO linked to the OUs of the Windows 11 computers."
    };

    protected override BaselineBenchmark Benchmark => BaselineCatalog.CisDefender;

    protected override IReadOnlyCollection<BaselineGroup> Groups { get; } = new[] { BaselineGroup.Registry };

    protected override string Subject => "Defender and attack surface reduction settings";
}
