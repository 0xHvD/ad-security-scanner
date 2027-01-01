using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0912 – Security Options that make credentials easier to abuse: network logon with blank passwords, storage of LAN Manager
/// hashes and the recovery console logon without a password.
/// </summary>
public sealed class WeakCredentialOptionsCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0912",
        Title: "Weak Credential Security Options Enabled",
        Category: "Group Policy",
        Description: "Detects policies that allow blank passwords on the network, allow LAN Manager hash storage or enable automatic administrative logon to the recovery console.",
        Severity: CheckSeverity.High)
    {
        CvssScore = 7.5m,
        CvssVector = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        ExtendedDescription = "Three legacy Security Options still turn up in domains that have been upgraded for many years. Allowing network logon for accounts without a password turns every empty password into remote access. Storing LAN Manager hashes keeps a trivially crackable copy of each password. The automatic administrative logon of the recovery console lets anybody with console access to a domain controller start a session as administrator without a password.",
        MitigationGuidance = "1. Set *Accounts: Limit local account use of blank passwords to console logon only* to Enabled.\n2. Set *Network security: Do not store LAN Manager hash value on next password change* to Enabled and change the passwords that were stored before.\n3. Set *Recovery console: Allow automatic administrative logon* to Disabled.\n4. Remove the GPOs or GPO settings that configure the weak values."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var policy = await adapter.GetPolicySettingsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Set the three Security Options to their secure values in the Default Domain Policy and the Default Domain Controllers Policy and delete conflicting settings from other GPOs.",
            TechnicalBackground = "On current Windows versions the secure values are the defaults, so a finding means that a Group Policy has deliberately weakened them.",
            BestPracticeReference = "https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/security-options"
        };

        if (!policy.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The Group Policy settings could not be read.";
            return result;
        }

        var failures = new List<string>();
        var warnings = new List<string>();

        foreach (var value in policy.FindAnywhere(PolicyHive.Machine, PolicyKeys.Lsa, "LimitBlankPasswordUse").Where(v => v.Value.Number == 0))
        {
            failures.Add($"Accounts without a password may log on over the network ({PolicyValues.Source(value)})");
        }

        foreach (var value in policy.FindAnywhere(PolicyHive.Machine, PolicyKeys.Lsa, "NoLMHash").Where(v => v.Value.Number == 0))
        {
            failures.Add($"LAN Manager hashes are stored on password change ({PolicyValues.Source(value)})");
        }

        var onControllers = policy.ForDomainControllers(PolicyHive.Machine, PolicyKeys.RecoveryConsole, "SecurityLevel");
        foreach (var value in policy.FindAnywhere(PolicyHive.Machine, PolicyKeys.RecoveryConsole, "SecurityLevel").Where(v => v.Value.Number == 1))
        {
            var line = $"The recovery console logs on administrators automatically ({PolicyValues.Source(value)})";
            (onControllers is not null && onControllers.GpoName == value.GpoName ? failures : warnings).Add(line);
        }

        return result.Conclude(failures, warnings,
            "No policy allows blank passwords on the network, LAN Manager hash storage or automatic recovery console logon.",
            (f, w) => $"Weak credential settings set by policy: {f} on the domain controllers, {w} outside the domain controllers.");
    }
}
