using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0623 – registry-based policy baseline deviations (domain controllers). Part of the GPO baseline (see <see cref="GpoBaselineCheck"/>).
/// </summary>
public sealed class GpoRegistryBaselineCheck : GpoBaselineCheck
{
    public override CheckDefinition Definition { get; } = new(
        Id: "AD-0623",
        Title: "Registry-Based Policy Baseline Deviations (Domain Controllers)",
        Category: "Group Policy",
        Description: "Compares the registry-based policy settings (credentials, NTLM, SMB, LDAP, Remote Desktop, WinRM, Defender, logging) with the Microsoft Security Baseline.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 5.9m,
        MitreAttackTechniques = new[] { "T1562.001", "T1484.001" },
        ExtendedDescription = "Most hardening of a domain controller is done with registry-based policy settings: which authentication protocols are allowed, whether SMB and LDAP traffic is signed, how credentials are delegated and protected, which remote access paths exist and which events are logged. Where the baseline value is not set, the Windows default applies, and defaults of older systems favour compatibility over security. Each deviation weakens one layer of the defence of the Tier 0 systems.",
        MitigationGuidance = "Set the listed values in a hardening GPO linked to the Domain Controllers OU (or the domain for settings that apply everywhere), starting with the high-impact items for authentication, SMB, LDAP and credential protection. Deploy through a pilot, watch the Netlogon, NTLM and SMB audit events for breakage and then enforce."
    };

    protected override IReadOnlyCollection<BaselineGroup> Groups { get; } = new[] { BaselineGroup.Registry };

    protected override string Subject => "registry-based settings";
}
