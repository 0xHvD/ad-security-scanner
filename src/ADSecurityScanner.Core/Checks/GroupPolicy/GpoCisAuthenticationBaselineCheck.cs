using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0921 – Authentication, Credential and Protocol Settings Deviate. Part of the CIS baseline (see <see cref="GpoBaselineCheck"/>).
/// </summary>
public sealed class GpoCisAuthenticationBaselineCheck : GpoBaselineCheck
{
    public override CheckDefinition Definition { get; } = new(
        Id: "AD-0921",
        Title: "CIS Baseline: Authentication, Credential and Protocol Settings Deviate",
        Category: "Group Policy",
        Description: "Compares the registry-based settings for NTLM, SMB and LDAP signing, Kerberos, credential protection, delegation, UAC, LAPS and legacy network protocols with the CIS Benchmark.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 5.9m,
        MitreAttackTechniques = new[] { "T1562.001", "T1484.001" },
        ExtendedDescription = "These settings decide how accounts authenticate and how credentials are protected on the domain controllers: which NTLM versions are accepted, whether SMB, LDAP and Netlogon traffic is signed or sealed, whether clear-text passwords sit in memory, how UAC filters administrator tokens and which legacy network protocols are still on. Each deviation reopens a well-known attack path (relay, pass-the-hash, credential dumping, downgrade).",
        MitigationGuidance = "Apply the listed values in a hardening GPO linked to the Domain Controllers OU, starting with the items of High impact (NTLM level, SMB and LDAP signing, WDigest, LSA protection). Audit first (NTLM audit, LDAP event 2889, SMB signing), pilot on one controller, then enforce."
    };

    protected override BaselineBenchmark Benchmark => BaselineCatalog.Cis;

    protected override IReadOnlyCollection<BaselineGroup> Groups { get; } = new[] { BaselineGroup.Registry };

    protected override string Subject => "authentication and protocol settings";
    protected override bool InScope(BaselineSetting setting) => CisBaselineAreas.Authentication.Contains(setting.Area);
}
