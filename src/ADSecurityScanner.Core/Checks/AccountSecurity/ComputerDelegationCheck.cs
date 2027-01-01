using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.AccountSecurity;

/// <summary>
/// AD-0703 – Kerberos delegation configured on computer accounts: unconstrained delegation on member computers (domain
/// controllers have it by default), and any constrained or resource-based delegation on or to a domain controller.
/// </summary>
public sealed class ComputerDelegationCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0703",
        Title: "Risky Kerberos Delegation on Computer Accounts",
        Category: "Account Security",
        Description: "Finds member computers trusted for unconstrained delegation and domain controllers with constrained or resource-based delegation, or targeted by delegation of other computers.",
        Severity: CheckSeverity.Critical)
    {
        CvssScore = 8.8m,
        CvssVector = "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        ExtendedDescription = "A computer that is trusted for unconstrained delegation receives and caches the ticket-granting ticket of every account that authenticates to it. Anybody who controls such a computer can collect the tickets of administrators who connect, and can force a domain controller to connect to it (printer bug and similar coercion methods) to obtain the domain controller's own ticket. Constrained or resource-based delegation that involves a domain controller lets the delegating computer act as any user towards the domain controller. Domain controllers are trusted for unconstrained delegation by default; every other computer should not be.",
        MitigationGuidance = "1. Remove *Trust this computer for delegation to any service* from every member computer; use constrained or resource-based delegation limited to specific services where delegation is needed.\n2. Clear msDS-AllowedToDelegateTo and msDS-AllowedToActOnBehalfOfOtherIdentity on domain controllers and remove domain controller services from the delegation targets of other computers.\n3. Add privileged accounts to the Protected Users group or mark them *Account is sensitive and cannot be delegated*."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var computers = (await adapter.GetComputerAccountsAsync(cancellationToken)).Where(c => c.Enabled && !c.IsReplicationConflict).ToList();
        var result = new CheckResult(Definition)
        {
            Remediation = "Remove unconstrained delegation from member computers and all delegation settings from domain controllers.",
            TechnicalBackground = "User accounts with delegation are covered by AD-0701 and AD-0702. This check reads the delegation attributes of computer accounts: userAccountControl (unconstrained, protocol transition), msDS-AllowedToDelegateTo and msDS-AllowedToActOnBehalfOfOtherIdentity.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/security/kerberos/kerberos-constrained-delegation-overview"
        };

        if (computers.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No computer accounts were returned.";
            return result;
        }

        var controllerNames = computers.Where(c => c.IsDomainController)
            .SelectMany(c => new[] { c.Name, c.DnsHostName ?? string.Empty })
            .Where(n => n.Length > 0)
            .Select(n => n.Split('.')[0])
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var failures = new List<string>();
        var warnings = new List<string>();

        var settings = new List<(string Computer, bool IsDc, string Setting, bool ProtocolTransition)>();
        foreach (var computer in computers.OrderBy(c => c.Name, StringComparer.OrdinalIgnoreCase))
        {
            if (!computer.IsDomainController && computer.TrustedForDelegation)
            {
                failures.Add($"{computer.Name}: trusted for unconstrained delegation (it caches the tickets of everyone who connects)");
                settings.Add((computer.Name, false, "unconstrained delegation", false));
            }

            if (computer.IsDomainController)
            {
                if (computer.DelegationTargets.Count > 0)
                {
                    failures.Add($"{computer.Name} (domain controller): constrained delegation to {CheckHelpers.Preview(computer.DelegationTargets)}");
                    settings.Add((computer.Name, true, "constrained delegation", false));
                }

                if (computer.HasResourceBasedDelegation)
                {
                    failures.Add($"{computer.Name} (domain controller): resource-based delegation is configured (other accounts may act on its behalf)");
                    settings.Add((computer.Name, true, "resource-based delegation", false));
                }

                if (computer.TrustedToAuthForDelegation)
                {
                    // the read-only domain controller object of Microsoft Entra Kerberos carries this setting by design (Cloud Kerberos Trust)
                    failures.Add(EntraObjects.IsEntraKerberos(computer.Name)
                        ? $"{computer.Name} (domain controller): constrained delegation with protocol transition (Microsoft Entra Kerberos object, expected)"
                        : $"{computer.Name} (domain controller): constrained delegation with protocol transition");
                    settings.Add((computer.Name, true, "constrained delegation with protocol transition", true));
                }
            }
            else
            {
                var towardsController = computer.DelegationTargets.Where(t => controllerNames.Contains(HostOf(t))).ToList();
                if (towardsController.Count > 0)
                {
                    failures.Add($"{computer.Name}: may delegate to services of domain controllers ({CheckHelpers.Preview(towardsController)})");
                    settings.Add((computer.Name, false, "delegation to services of domain controllers", computer.TrustedToAuthForDelegation));
                }
                else if (computer.DelegationTargets.Count > 0 && computer.TrustedToAuthForDelegation)
                {
                    warnings.Add($"{computer.Name}: constrained delegation with protocol transition to {CheckHelpers.Preview(computer.DelegationTargets)}");
                    settings.Add((computer.Name, false, "constrained delegation with protocol transition", true));
                }
            }
        }

        var entra = settings.Where(s => EntraObjects.IsEntraKerberos(s.Computer)).Select(s => s.Computer).Distinct().ToList();
        if (entra.Count > 0)
        {
            if (settings.All(s => EntraObjects.IsEntraKerberos(s.Computer)))
            {
                // removing the delegation of the Entra Kerberos object would break Cloud Kerberos Trust
                result.Remediation = "The delegation setting belongs to the Microsoft Entra Kerberos object and is expected: do not remove it, otherwise Cloud Kerberos Trust stops working. Rotate the Entra Kerberos key regularly instead (Set-AzureADKerberosServer with the parameter -RotateServerKey from the module AzureADHybridAuthenticationManagement, following the current Microsoft documentation).";
            }
            else
            {
                result.TextValues["entraKerberos"] = string.Join(", ", entra);
            }
        }

        var transitions = settings.Count(s => s.ProtocolTransition);
        return result.Conclude(failures, warnings,
            "No member computer is trusted for unconstrained delegation and no delegation involves a domain controller.",
            (_, _) => settings.Count == 1
                ? settings[0].IsDc
                    ? $"1 computer account ({settings[0].Computer}, domain controller) has a risky delegation setting: {settings[0].Setting}."
                    : $"1 computer account ({settings[0].Computer}) has a risky delegation setting: {settings[0].Setting}."
                : transitions == 1
                    ? $"{settings.Count} computer delegation settings are risky; 1 of them uses protocol transition."
                    : $"{settings.Count} computer delegation settings are risky; {transitions} of them use protocol transition.");
    }

    /// <summary>Host part of a service principal name: "cifs/dc01.corp.example.com:445" gives "dc01".</summary>
    private static string HostOf(string spn)
    {
        var host = spn.Contains('/') ? spn[(spn.IndexOf('/') + 1)..] : spn;
        host = host.Split(':', '/')[0];
        return host.Split('.')[0];
    }
}
