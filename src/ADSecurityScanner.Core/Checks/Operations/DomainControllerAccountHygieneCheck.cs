using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Operations;

/// <summary>
/// AD-0403 – domain controller computer accounts that look dormant: no logon for 45 days (failure) or a machine password older
/// than 90 days (warning).
/// </summary>
public sealed class DomainControllerAccountHygieneCheck : IHealthCheck
{
    private static readonly TimeSpan InactiveAfter = TimeSpan.FromDays(45);
    private static readonly TimeSpan PasswordTooOld = TimeSpan.FromDays(90);

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0403",
        Title: "Dormant Domain Controller Accounts",
        Category: "Operations",
        Description: "Finds enabled domain controller accounts that have not logged on for 45 days or whose machine password is older than 90 days.",
        Severity: CheckSeverity.High)
    {
        CvssScore = 7.2m,
        CvssVector = "AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
        ExtendedDescription = "A domain controller authenticates constantly, so a gap of weeks means the machine is off, isolated or gone. A forgotten domain controller account keeps its replication rights and its trust in the domain: if the machine is reactivated from an old image, or its account is taken over, it can replicate directory secrets. An old machine password on a running controller points to a broken secure channel or a restored backup.",
        MitigationGuidance = "1. Confirm with the owner whether the controller is still needed. If not, demote it or run a metadata cleanup and delete the account.\n2. For a controller that is running, check replication (`repadmin /replsummary`) and reset the machine password with `netdom resetpwd`.\n3. Keep a list of expected domain controllers and compare it with the directory regularly."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var controllers = (await adapter.GetComputerAccountsAsync(cancellationToken)).Where(c => c.IsDomainController && c.Enabled).ToList();
        var result = new CheckResult(Definition)
        {
            Remediation = "Remove domain controllers that no longer exist (metadata cleanup) and repair the secure channel of those that are still running.",
            TechnicalBackground = "The last logon is read from lastLogonTimestamp, which is accurate to about 14 days; 45 days leave room for that. Read-only domain controllers are included.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/deploy/ad-ds-metadata-cleanup"
        };

        if (controllers.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No domain controller accounts were returned.";
            return result;
        }

        var now = DateTimeOffset.UtcNow;
        var failures = new List<string>();
        var warnings = new List<string>();
        var entraKerberos = new List<string>();
        var others = 0;
        foreach (var controller in controllers.OrderBy(c => c.Name, StringComparer.OrdinalIgnoreCase))
        {
            // the read-only domain controller object of Microsoft Entra Kerberos (Cloud Kerberos Trust) never signs in; its key is rotated with the Entra cmdlets
            if (EntraObjects.IsEntraKerberos(controller.Name))
            {
                if (controller.PasswordLastSet is { } entraSet && now - entraSet > PasswordTooOld)
                {
                    warnings.Add($"{controller.Name}: Microsoft Entra Kerberos object, key set {(int)(now - entraSet).TotalDays} days ago; rotate the Entra Kerberos key, do not remove the object");
                    entraKerberos.Add(controller.Name);
                }

                continue;
            }

            if (controller.LastLogon is { } last && now - last > InactiveAfter)
            {
                failures.Add($"{controller.Name}: no logon for {(int)(now - last).TotalDays} days");
                others++;
            }

            if (controller.PasswordLastSet is { } set && now - set > PasswordTooOld)
            {
                warnings.Add($"{controller.Name}: machine password set {(int)(now - set).TotalDays} days ago");
                others++;
            }
        }

        if (entraKerberos.Count > 0)
        {
            if (others > 0)
            {
                result.TextValues["entraKerberos"] = string.Join(", ", entraKerberos);   // the note next to the ordinary recommendation
            }
            else
            {
                // only the Entra Kerberos object: removing it or repairing a secure channel would break Cloud Kerberos Trust
                result.Remediation = "Do not remove the Microsoft Entra Kerberos object; rotate the Entra Kerberos key regularly instead (Set-AzureADKerberosServer with the parameter -RotateServerKey from the module AzureADHybridAuthenticationManagement, following the current Microsoft documentation) and treat the object as expected.";
            }
        }

        var dormant = failures.Count;
        var oldPassword = warnings.Count - entraKerberos.Count;
        return result.Conclude(failures, warnings,
            controllers.Count == 1
                ? "The only domain controller account logged on within 45 days and changed its password within 90 days."
                : $"All {controllers.Count} domain controller accounts logged on within 45 days and changed their password within 90 days.",
            (_, _) =>
            {
                var parts = new List<string>();
                if (dormant > 0)
                {
                    parts.Add(dormant == 1 ? "1 domain controller account looks dormant" : $"{dormant} domain controller accounts look dormant");
                }

                if (oldPassword > 0)
                {
                    parts.Add(oldPassword == 1 ? "1 domain controller account has an old machine password" : $"{oldPassword} domain controller accounts have an old machine password");
                }

                if (entraKerberos.Count > 0)
                {
                    parts.Add($"the Microsoft Entra Kerberos object {string.Join(", ", entraKerberos)} has an old key");
                }

                var text = string.Join("; ", parts) + ".";
                return char.ToUpperInvariant(text[0]) + text[1..];
            });
    }
}
