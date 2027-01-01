using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0911 – Netlogon secure channel and machine account password settings: policies that stop machine accounts from changing
/// their password, weaken the signing and sealing of the secure channel, or stretch the password age.
/// </summary>
public sealed class SecureChannelPolicyCheck : IHealthCheck
{
    private const long MaximumReasonableAgeDays = 90;

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0911",
        Title: "Secure Channel and Machine Password Policy Weakened",
        Category: "Group Policy",
        Description: "Detects policies that disable machine account password changes, refuse them on domain controllers or weaken secure channel signing and sealing.",
        Severity: CheckSeverity.High)
    {
        CvssScore = 6.5m,
        CvssVector = "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        ExtendedDescription = "Computers prove their identity to the domain with a machine account password that Windows rotates every 30 days by default. When a policy disables the change, a password stolen once stays valid indefinitely and can be used to forge service tickets for the machine. Weak secure channel settings let an attacker on the network tamper with or read the traffic between a computer and its domain controller.",
        MitigationGuidance = "1. Remove *Domain member: Disable machine account password changes* and *Domain controller: Refuse machine account password changes* from every GPO.\n2. Keep *Digitally sign secure channel data* and *Digitally encrypt secure channel data* enabled and require strong session keys.\n3. Leave the maximum machine account password age at the default of 30 days or set it to at most 90 days."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var policy = await adapter.GetPolicySettingsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Remove the policies that stop machine account password changes, restore signing and sealing of the secure channel and reset the passwords of machines that have not rotated them.",
            TechnicalBackground = "Machine account passwords are long random secrets, so their rotation is an additional layer of protection against stolen credentials rather than against guessing. Disabling it turns a one-time theft into permanent access to the machine identity.",
            BestPracticeReference = "https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/domain-member-disable-machine-account-password-changes"
        };

        if (!policy.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The Group Policy settings could not be read.";
            return result;
        }

        var failures = new List<string>();
        var warnings = new List<string>();
        var key = PolicyKeys.NetlogonParameters;

        foreach (var value in policy.FindAnywhere(PolicyHive.Machine, key, "DisablePasswordChange").Where(v => v.Value.Number == 1))
        {
            failures.Add($"Machine account password changes are disabled by {PolicyValues.Source(value)}");
        }

        var refuse = policy.ForDomainControllers(PolicyHive.Machine, key, "RefusePasswordChange");
        if (refuse?.Value.Number == 1)
        {
            failures.Add($"Domain controllers refuse machine account password changes ({PolicyValues.Source(refuse)})");
        }

        foreach (var name in new[] { "SealSecureChannel", "SignSecureChannel" })
        {
            foreach (var value in policy.FindAnywhere(PolicyHive.Machine, key, name).Where(v => v.Value.Number == 0))
            {
                failures.Add($"{name} is disabled by {PolicyValues.Source(value)}");
            }
        }

        foreach (var name in new[] { "RequireSignOrSeal", "RequireStrongKey" })
        {
            foreach (var value in policy.FindAnywhere(PolicyHive.Machine, key, name).Where(v => v.Value.Number == 0))
            {
                warnings.Add($"{name} is switched off by {PolicyValues.Source(value)}");
            }
        }

        foreach (var value in policy.FindAnywhere(PolicyHive.Machine, key, "MaximumPasswordAge").Where(v => v.Value.Number > MaximumReasonableAgeDays))
        {
            warnings.Add($"Machine account passwords may be {value.Value.Number} days old before they change ({PolicyValues.Source(value)})");
        }

        return result.Conclude(failures, warnings,
            "No policy disables machine account password changes or weakens the secure channel.",
            (f, w) => $"Settings that weaken the secure channel or stop machine password changes: {f}; settings to review: {w}.");
    }
}
