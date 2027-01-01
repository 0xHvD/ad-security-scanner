using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0923 – Remote Access, PowerShell and Event Log Settings Deviate. Part of the CIS baseline (see <see cref="GpoBaselineCheck"/>).
/// </summary>
public sealed class GpoCisRemoteAccessBaselineCheck : GpoBaselineCheck
{
    public override CheckDefinition Definition { get; } = new(
        Id: "AD-0923",
        Title: "CIS Baseline: Remote Access, PowerShell and Event Log Settings Deviate",
        Category: "Group Policy",
        Description: "Compares the settings for Remote Desktop, WinRM, PowerShell logging and the event log sizes with the CIS Benchmark.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 5.9m,
        MitreAttackTechniques = new[] { "T1562.001", "T1484.001" },
        ExtendedDescription = "Remote Desktop and WinRM are the usual ways to administer a domain controller and also the usual ways attackers move laterally. Weak authentication, missing encryption and long idle sessions widen the exposure; too small event logs and missing PowerShell logging make investigations impossible.",
        MitigationGuidance = "Require network level authentication and high encryption for Remote Desktop, disable WinRM basic authentication and unencrypted traffic, enable PowerShell script block and transcription logging, and size the event logs to at least 32 MB (Security 196 MB)."
    };

    protected override BaselineBenchmark Benchmark => BaselineCatalog.Cis;

    protected override IReadOnlyCollection<BaselineGroup> Groups { get; } = new[] { BaselineGroup.Registry };

    protected override string Subject => "remote access and logging settings";
    protected override bool InScope(BaselineSetting setting) => CisBaselineAreas.RemoteAccess.Contains(setting.Area);
}
