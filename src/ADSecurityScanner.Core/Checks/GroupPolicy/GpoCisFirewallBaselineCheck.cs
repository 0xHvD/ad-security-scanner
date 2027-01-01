using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0922 – Windows Firewall Settings Deviate. Part of the CIS baseline (see <see cref="GpoBaselineCheck"/>).
/// </summary>
public sealed class GpoCisFirewallBaselineCheck : GpoBaselineCheck
{
    public override CheckDefinition Definition { get; } = new(
        Id: "AD-0922",
        Title: "CIS Baseline: Windows Firewall Settings Deviate",
        Category: "Group Policy",
        Description: "Compares the Windows Firewall profile settings (state, default actions, logging) with the CIS Benchmark.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 5.9m,
        MitreAttackTechniques = new[] { "T1562.001", "T1484.001" },
        ExtendedDescription = "The host firewall limits which services a domain controller exposes and keeps an attacker who gained a foothold from moving freely. Disabled profiles, allow-by-default inbound rules and missing logs remove that barrier and make intrusions harder to trace.",
        MitigationGuidance = "Turn the firewall on for the domain, private and public profile, block inbound connections by default, and enable logging with a log size of at least 16 MB for dropped packets and successful connections. Create explicit rules for the services the controller provides."
    };

    protected override BaselineBenchmark Benchmark => BaselineCatalog.Cis;

    protected override IReadOnlyCollection<BaselineGroup> Groups { get; } = new[] { BaselineGroup.Registry };

    protected override string Subject => "Windows Firewall settings";
    protected override bool InScope(BaselineSetting setting) => CisBaselineAreas.Firewall.Contains(setting.Area);
}
