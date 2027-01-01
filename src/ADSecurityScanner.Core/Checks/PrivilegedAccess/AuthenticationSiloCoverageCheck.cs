using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-1102 – authentication policies and silos for Tier 0 accounts. A silo restricts where a privileged account can sign in and
/// shortens its TGT lifetime. Without silos, or with silos in audit mode, nothing technical keeps administrators off lower tiers.
/// </summary>
public sealed class AuthenticationSiloCoverageCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-1102",
        Title: "Tier 0 Accounts Not Covered by an Enforced Authentication Silo",
        Category: "Privileged Access",
        Description: "Checks whether authentication silos exist, whether they are enforced and whether the members of the privileged groups belong to one.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 5.5m,
        MitreAttackTechniques = new[] { "T1078.002", "T1550" },
        ExtendedDescription = "Authentication policy silos (Windows Server 2012 R2 and later) bind accounts to a set of computers and set a short lifetime for their TGT. Privileged accounts in an enforced silo cannot be used from workstations or servers outside the silo, which limits credential theft by lateral movement. Silos in audit mode only log violations, and accounts outside any silo have no such protection.",
        MitigationGuidance = "Create an authentication policy and silo for Tier 0 (domain controllers and PAWs), add the privileged accounts and the Tier 0 computers, run it in audit mode and review event IDs 305 and 306, then switch to enforcement. Combine it with the Protected Users group and a shortened TGT lifetime."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var result = new CheckResult(Definition)
        {
            Remediation = "Define an enforced authentication silo for Tier 0 and add all privileged accounts and their jump hosts to it.",
            TechnicalBackground = "Silos and policies are read from CN=AuthN Policy Configuration in the configuration partition. Accounts are matched by distinguished name with the effective members of the privileged groups. Domain functional level Windows Server 2012 R2 or later is required to define silos.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/authentication-policies-and-authentication-policy-silos"
        };

        var extended = await adapter.GetExtendedDirectoryInfoAsync(cancellationToken);
        if (!extended.HasData || extended.Unreadable.Contains("Authentication silos", StringComparer.OrdinalIgnoreCase))
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The authentication silos could not be collected.";
            return result;
        }

        var warnings = new List<string>();
        if (extended.AuthenticationSilos.Count == 0)
        {
            // authentication policy silos need domain functional level Windows Server 2012 R2: below it nothing can be done about this finding
            var domain = await adapter.GetDomainInfoAsync(cancellationToken);
            if (domain.HasData && domain.DomainFunctionalLevel < DomainInfo.FunctionalLevels.Windows2012R2)
            {
                result.Outcome = CheckOutcome.NotApplicable;
                result.Summary = $"Authentication policy silos need the domain functional level Windows Server 2012 R2; this domain runs at {DomainInfo.FunctionalLevels.Describe(domain.DomainFunctionalLevel)}. Raise the functional level first (see the functional level check).";
                return result;
            }

            warnings.Add("No authentication policy silo is defined; nothing technically restricts where Tier 0 accounts can sign in");
            return result.Conclude(Array.Empty<string>(), warnings, string.Empty, (_, w) => "No authentication silo protects the Tier 0 accounts.", warningRisk: 45);
        }

        foreach (var silo in extended.AuthenticationSilos.Where(s => !s.Enforced))
        {
            warnings.Add($"Silo {silo.Name}: runs in audit mode, violations are logged but not blocked");
        }

        var siloMembers = extended.AuthenticationSilos.SelectMany(s => s.Members).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var enforcedMembers = extended.AuthenticationSilos.Where(s => s.Enforced).SelectMany(s => s.Members).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var privileged = (await adapter.GetPrivilegedGroupsAsync(cancellationToken))
            .Where(g => !g.IsInformational)
            .SelectMany(g => g.EffectiveUsers)
            .Where(m => m.Enabled && !string.IsNullOrWhiteSpace(m.DistinguishedName))
            .GroupBy(m => m.DistinguishedName!, StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .ToList();

        foreach (var member in privileged.Where(m => !enforcedMembers.Contains(m.DistinguishedName!)).OrderBy(m => m.SamAccountName, StringComparer.OrdinalIgnoreCase))
        {
            warnings.Add(siloMembers.Contains(member.DistinguishedName!)
                ? $"{member.SamAccountName}: member of a silo that is not enforced"
                : $"{member.SamAccountName}: privileged account that is not a member of any authentication silo");
        }

        return result.Conclude(Array.Empty<string>(), warnings,
            privileged.Count == 1
                ? "The only privileged account with a known distinguished name belongs to an enforced authentication silo."
                : $"All {privileged.Count} privileged accounts with a known distinguished name belong to an enforced authentication silo.",
            (_, w) => $"Silos in audit mode or privileged accounts outside an enforced silo: {w}.", warningRisk: 45);
    }
}
