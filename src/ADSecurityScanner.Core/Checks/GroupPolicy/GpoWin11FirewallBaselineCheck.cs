using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0930 – Windows Firewall Settings Deviate. Part of the CIS Windows 11 baseline (see <see cref="GpoWindows11BaselineCheck"/>).
/// </summary>
public sealed class GpoWin11FirewallBaselineCheck : GpoWindows11BaselineCheck
{
    public override CheckDefinition Definition { get; } = new(
        Id: "AD-0930",
        Title: "CIS Windows 11 Baseline: Windows Firewall Settings Deviate",
        Category: "Group Policy",
        Description: "Compares the Windows Firewall profile settings (state, default actions, logging) of the Windows 11 computers with the CIS Benchmark.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 5.4m,
        MitreAttackTechniques = new[] { "T1562.001", "T1484.001" },
        ExtendedDescription = "The host firewall of a workstation blocks inbound connections that attackers use to move between clients (SMB, RPC, remote management). Disabled profiles or missing logging remove the one barrier between workstations on the same network.",
        MitigationGuidance = "Turn the firewall on for the domain, private and public profile, block inbound connections by default, and enable logging of dropped packets and successful connections with a log size of at least 16 MB."
    };

    protected override IReadOnlyCollection<BaselineGroup> Groups { get; } = new[] { BaselineGroup.Registry };

    protected override string Subject => "Windows Firewall settings";
    protected override bool InScope(BaselineSetting setting) => CisBaselineAreas.Firewall.Contains(setting.Area);
}
