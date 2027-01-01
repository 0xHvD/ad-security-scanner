using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0931 – Remote Access, PowerShell and Event Log Settings Deviate. Part of the CIS Windows 11 baseline (see <see cref="GpoWindows11BaselineCheck"/>).
/// </summary>
public sealed class GpoWin11RemoteAccessBaselineCheck : GpoWindows11BaselineCheck
{
    public override CheckDefinition Definition { get; } = new(
        Id: "AD-0931",
        Title: "CIS Windows 11 Baseline: Remote Access, PowerShell and Event Log Settings Deviate",
        Category: "Group Policy",
        Description: "Compares the settings for Remote Desktop, WinRM, PowerShell logging and event log sizes of the Windows 11 computers with the CIS Benchmark.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 5.4m,
        MitreAttackTechniques = new[] { "T1562.001", "T1484.001" },
        ExtendedDescription = "Remote Desktop and WinRM on workstations are lateral movement paths; too small event logs and missing PowerShell logging make investigations impossible, because the evidence is overwritten within hours.",
        MitigationGuidance = "Require network level authentication and high encryption for Remote Desktop, disable WinRM basic authentication and unencrypted traffic, enable PowerShell script block logging and size the event logs to at least 32 MB (Security 196 MB)."
    };

    protected override IReadOnlyCollection<BaselineGroup> Groups { get; } = new[] { BaselineGroup.Registry };

    protected override string Subject => "remote access and logging settings";
    protected override bool InScope(BaselineSetting setting) => CisBaselineAreas.RemoteAccess.Contains(setting.Area);
}
