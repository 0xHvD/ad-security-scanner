using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0929 – Authentication, Credential and Protocol Settings Deviate. Part of the CIS Windows 11 baseline (see <see cref="GpoWindows11BaselineCheck"/>).
/// </summary>
public sealed class GpoWin11AuthenticationBaselineCheck : GpoWindows11BaselineCheck
{
    public override CheckDefinition Definition { get; } = new(
        Id: "AD-0929",
        Title: "CIS Windows 11 Baseline: Authentication, Credential and Protocol Settings Deviate",
        Category: "Group Policy",
        Description: "Compares the registry-based settings for NTLM, SMB signing, credential protection, delegation, UAC, LAPS and legacy network protocols of the Windows 11 computers with the CIS Benchmark.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 5.4m,
        MitreAttackTechniques = new[] { "T1562.001", "T1484.001" },
        ExtendedDescription = "Workstations are where credentials are typed in and cached, and the usual starting point of lateral movement. Weak NTLM and SMB settings, clear-text credentials in memory, unfiltered administrator tokens and legacy protocols turn one compromised workstation into a path to the servers and the domain controllers.",
        MitigationGuidance = "Apply the listed values in a hardening GPO linked to the OUs of the Windows 11 computers, starting with the items of High impact (NTLM level, SMB signing, WDigest, LSA protection, UAC). Pilot on a small group, watch for legacy applications that depend on NTLM or SMB without signing, then roll out."
    };

    protected override IReadOnlyCollection<BaselineGroup> Groups { get; } = new[] { BaselineGroup.Registry };

    protected override string Subject => "authentication and protocol settings";
    protected override bool InScope(BaselineSetting setting) => CisBaselineAreas.Authentication.Contains(setting.Area);
}
