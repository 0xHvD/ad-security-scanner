using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.AccountSecurity;

/// <summary>
/// AD-0204 – reviews the fine-grained password policies (password settings objects) themselves: a policy that is weaker than the
/// domain policy lowers the bar for exactly the accounts it targets, a policy without targets gives a false sense of security and two
/// policies with the same precedence make the effective policy depend on their GUIDs.
/// </summary>
public sealed class FineGrainedPasswordPolicyCheck : IHealthCheck
{
    /// <summary>Below this length a password policy is weak whatever the domain policy says.</summary>
    private const int AbsoluteMinimumLength = 8;

    private static readonly string[] PrivilegedGroups =
    {
        "Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators",
        "Account Operators", "Backup Operators", "Server Operators", "Print Operators"
    };

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0204",
        Title: "Fine-Grained Password Policies Weaker Than the Domain Policy or Without Effect",
        Category: "Account Security",
        Description: "Compares every fine-grained password policy with the domain password policy and reports policies that are weaker, apply to no account or group, or share their precedence with another policy.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 6.5m,
        CvssVector = "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        MitreAttackTechniques = new[] { "T1110", "T1110.002", "T1110.003" },
        ExtendedDescription = "Fine-grained password policies (password settings objects, PSO) override the password and lockout settings of the domain for the users and global groups they are applied to. They are meant to set stricter rules for special groups of accounts, above all administrators and service accounts. In practice they are also used to make exceptions: a shorter password for a legacy application, no complexity for a group of kiosk accounts. Such a policy lowers the bar for exactly the accounts it targets, and when one of them is privileged, an offline-crackable or sprayable password leads straight to the domain. A policy that applies to nobody does no harm by itself, but it is usually the remnant of a protection that someone believes to be in place. Two policies with the same precedence that reach the same account make the effective policy depend on the GUID of the policy objects, which nobody controls.",
        DetectionGuidance = "Read all msDS-PasswordSettings objects below CN=Password Settings Container,CN=System,<domain> with msDS-PasswordSettingsPrecedence, msDS-MinimumPasswordLength, msDS-PasswordHistoryLength, msDS-PasswordComplexityEnabled, msDS-MaximumPasswordAge and msDS-PSOAppliesTo, and compare them with minPwdLength, pwdHistoryLength and pwdProperties of the domain object.\n\nPowerShell:\nGet-ADFineGrainedPasswordPolicy -Filter * | Select-Object Name, Precedence, MinPasswordLength, PasswordHistoryCount, ComplexityEnabled, AppliesTo\nGet-ADDefaultDomainPasswordPolicy",
        RiskAndImpact = "A weaker policy on privileged or service accounts makes their passwords crackable from a Kerberos ticket or guessable by password spraying. The impact is the impact of the accounts the policy covers: for Tier 0 accounts the whole domain.",
        ValidationSteps = "1. Get-ADFineGrainedPasswordPolicy -Filter * and Get-ADDefaultDomainPasswordPolicy.\n2. For a reported account: Get-ADUserResultantPasswordPolicy <account>.\n3. Confirm that the policy is not weaker than the domain policy, has targets and a unique precedence.",
        MitigationGuidance = "1. Raise every fine-grained policy to at least the values of the domain policy; for administrators and service accounts use 14 characters or more (service accounts: 25 or more, better a gMSA).\n2. Remove policies that apply to nobody, or apply them to the group they were meant for.\n3. Give every policy a unique precedence and document which group each policy is for.\n4. Apply policies to global security groups, not to individual users, so that the policy follows the role.",
        TierImpact = "Tier 0 when a weaker policy reaches privileged accounts, otherwise the tier of the covered accounts",
        AdditionalReferences = new[]
        {
            "https://learn.microsoft.com/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100-#fine_grained_pswd_policy_mgmt",
            "https://learn.microsoft.com/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc770394(v=ws.10)"
        }
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var domain = await adapter.GetPasswordPolicyAsync(cancellationToken);
        var policies = await adapter.GetFineGrainedPasswordPoliciesAsync(cancellationToken);
        var users = await adapter.GetUserAccountsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Raise every fine-grained password policy to at least the values of the domain policy (14+ characters for administrators, 25+ for service accounts), remove or re-target policies that apply to nobody and give every policy a unique precedence.",
            TechnicalBackground = "A fine-grained password policy replaces the domain password policy for the accounts it applies to. A weaker policy therefore lowers the bar for exactly the accounts it targets.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100-#fine_grained_pswd_policy_mgmt"
        };

        if (policies.Count == 0)
        {
            // a standard user cannot read the Password Settings Container: an empty list is "none or not readable", never a pass
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No fine-grained password policy was returned: either none is defined or the assessing account may not read the Password Settings Container (Domain Admins or a delegated read is needed).";
            return result;
        }

        var privilegedUsers = users.Where(PrivilegedAccounts.IsPrivileged).Select(u => u.SamAccountName).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var failures = new List<string>();
        var warnings = new List<string>();

        foreach (var policy in policies.OrderBy(p => p.Precedence).ThenBy(p => p.Name, StringComparer.OrdinalIgnoreCase))
        {
            if (policy.AppliesTo.Count == 0)
            {
                warnings.Add($"{policy.Name}: applies to no user or group and has no effect");
                continue;
            }

            var weaker = new List<string>();
            if (policy.MinimumPasswordLength < domain.MinimumPasswordLength)
            {
                weaker.Add($"minimum length {policy.MinimumPasswordLength} instead of {domain.MinimumPasswordLength}");
            }

            if (!policy.ComplexityEnabled && domain.ComplexityEnabled)
            {
                weaker.Add("complexity disabled");
            }

            if (policy.PasswordHistory < domain.PasswordHistory)
            {
                weaker.Add($"password history {policy.PasswordHistory} instead of {domain.PasswordHistory}");
            }

            var tooShort = policy.MinimumPasswordLength < AbsoluteMinimumLength;
            if (weaker.Count == 0 && !tooShort)
            {
                continue;
            }

            if (tooShort && weaker.Count == 0)
            {
                weaker.Add($"minimum length {policy.MinimumPasswordLength}");
            }

            var privileged = policy.AppliesTo
                .Where(t => PrivilegedGroups.Contains(t, StringComparer.OrdinalIgnoreCase) || privilegedUsers.Contains(t))
                .ToList();
            var line = $"{policy.Name} (precedence {policy.Precedence}): weaker than the domain policy ({string.Join(", ", weaker)}), applies to {CheckHelpers.Preview(policy.AppliesTo)}";
            if (privileged.Count > 0 || tooShort)
            {
                failures.Add(privileged.Count > 0 ? $"{line} including the privileged {string.Join(", ", privileged)}" : line);
            }
            else
            {
                warnings.Add(line);
            }
        }

        foreach (var group in policies.GroupBy(p => p.Precedence).Where(g => g.Count() > 1))
        {
            warnings.Add($"Precedence {group.Key} is shared by {string.Join(", ", group.Select(p => p.Name).OrderBy(n => n, StringComparer.OrdinalIgnoreCase))}: the effective policy depends on the policy GUID");
        }

        return result.Conclude(
            failures,
            warnings,
            policies.Count == 1
                ? "The only fine-grained password policy is at least as strict as the domain policy and has targets."
                : $"All {policies.Count} fine-grained password policies are at least as strict as the domain policy, have targets and a unique precedence.",
            (failed, warned) => failed > 0
                ? $"Fine-grained password policy findings that weaken privileged accounts or allow passwords shorter than {AbsoluteMinimumLength} characters: {failed}; further findings: {warned}."
                : $"Fine-grained password policy findings (weaker than the domain policy, without targets or with a shared precedence): {warned}.",
            warningRisk: 40);
    }
}
