using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.GroupPolicy;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.DomainConfiguration;

/// <summary>
/// AD-0110 – the domain Kerberos policy (ticket lifetimes, clock skew, KDC validation). Longer ticket lifetimes extend the time a
/// stolen ticket stays usable; a large clock skew widens the replay window; disabled client validation lets tickets of deleted or
/// disabled accounts keep working.
/// </summary>
public sealed class KerberosTicketPolicyCheck : IHealthCheck
{
    // Windows defaults and the limits of the CIS benchmark: user ticket 10 hours, renewal 7 days, service ticket 600 minutes, skew 5 minutes.
    private const long MaxTicketHours = 10;
    private const long MaxRenewDays = 7;
    private const long MaxServiceMinutes = 600;
    private const long MaxSkewMinutes = 5;

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0110",
        Title: "Kerberos Ticket Policy Weakened",
        Category: "Domain Configuration",
        Description: "Evaluates the Kerberos policy of the domain GPOs: ticket and renewal lifetimes, service ticket lifetime, clock skew and validation of client accounts.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 5.4m,
        MitreAttackTechniques = new[] { "T1558" },
        ExtendedDescription = "Kerberos tickets are valid until their lifetime ends, whatever happens to the account in the meantime. A longer user ticket or renewal lifetime gives an attacker who stole a ticket (pass-the-ticket, golden and silver tickets) more time to use it. A clock skew above five minutes widens the window for replay, and without client validation the KDC does not check the account behind a service ticket on every use, so disabling an account does not end an existing session.",
        MitigationGuidance = "Set the Kerberos policy in the Default Domain Policy to the Windows defaults or stricter: maximum ticket lifetime 10 hours, maximum renewal 7 days, maximum service ticket 600 minutes, maximum clock skew 5 minutes, and enable \"Enforce user logon restrictions\". Shorten the TGT lifetime for Tier 0 accounts with authentication policies."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var policy = await adapter.GetPolicySettingsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Reset the Kerberos policy settings in the Default Domain Policy (Computer Configuration > Policies > Windows Settings > Security Settings > Account Policies > Kerberos Policy) to the defaults and enable the logon restriction enforcement.",
            TechnicalBackground = "The values come from the [Kerberos Policy] section of the security templates (GptTmpl.inf). They only apply when set in a GPO linked to the domain root; settings in GPOs linked elsewhere have no effect on the domain Kerberos policy and are ignored.",
            BestPracticeReference = "https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/kerberos-policy"
        };

        if (!policy.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "Group Policy settings could not be collected.";
            return result;
        }

        var warnings = new List<string>();
        void Limit(string name, string label, long max, string unit)
        {
            // the Kerberos policy of the domain comes from the GPOs linked to the domain root; a value in a GPO linked elsewhere has no effect
            if (policy.ForDomain(PolicyHive.Machine, PolicyValue.KerberosKey, name) is not { } value || value.Value.Number is not { } n)
            {
                return;
            }

            // a negative value, and 0 for service tickets, means "does not expire"
            if (n < 0 || (n == 0 && name is "maxserviceage" or "maxticketage"))
            {
                warnings.Add($"{label} is unlimited (limit {max} {unit}) via {PolicyValues.Source(value)}");
            }
            else if (n > max)
            {
                warnings.Add($"{label} is {n} {unit} (limit {max}) via {PolicyValues.Source(value)}");
            }
        }

        Limit("maxticketage", "Maximum lifetime for user ticket", MaxTicketHours, "hours");
        Limit("maxrenewage", "Maximum lifetime for user ticket renewal", MaxRenewDays, "days");
        Limit("maxserviceage", "Maximum lifetime for service ticket", MaxServiceMinutes, "minutes");
        Limit("maxclockskew", "Maximum tolerance for computer clock synchronization", MaxSkewMinutes, "minutes");
        if (policy.ForDomain(PolicyHive.Machine, PolicyValue.KerberosKey, "ticketvalidateclient") is { } validate && validate.Value.Number == 0)
        {
            warnings.Add($"\"Enforce user logon restrictions\" is disabled via {PolicyValues.Source(validate)}");
        }

        return result.Conclude(Array.Empty<string>(), warnings,
            "The Kerberos policy is not weakened (no setting exceeds the Windows defaults).",
            (_, w) => w == 1 ? "1 Kerberos policy setting is weaker than the Windows defaults." : $"{w} Kerberos policy settings are weaker than the Windows defaults.", warningRisk: 50);
    }
}
