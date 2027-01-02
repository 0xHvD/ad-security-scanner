using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.AccountSecurity;

/// <summary>
/// AD-0208 – detects enabled accounts with Kerberos pre-authentication disabled (AS-REP roastable).
/// </summary>
public sealed class AsRepRoastableAccountsCheck : IHealthCheck
{
    private static readonly string[] TierZeroGroupNames =
    {
        "Enterprise Admins",
        "Domain Admins",
        "Schema Admins",
        "Administrators",
        "Server Operators",
        "Backup Operators",
        "Account Operators"
    };

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0208",
        Title: "AS-REP Roastable Accounts (Kerberos Pre-authentication Disabled)",
        Category: "Account Security",
        Description: "Flags accounts that disable Kerberos pre-authentication (DONT_REQ_PREAUTH) and are susceptible to AS-REP roasting.",
        Severity: CheckSeverity.Critical)
    {


        CvssScore = 9.0m,
        CvssVector = "AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H",
        MitreAttackTechniques = new[] { "T1558.004", "T1558" },
        ExtendedDescription = @"Accounts with Kerberos pre-authentication disabled can be abused to obtain an AS-REP response containing encrypted key material without proving knowledge of the account secret. An attacker can request AS-REPs for such users and perform offline password guessing. This is commonly called AS-REP roasting.

Typical root causes:
- Misconfiguration on legacy or special-purpose accounts (often service/automation accounts).
- Incorrect attempts to 'fix' Kerberos compatibility issues.
- Poor privilege hygiene: pre-auth disabled on privileged accounts or accounts with Tier 0 adjacency.",
        DetectionGuidance = @"Required directory attributes/data:
- userAccountControl (flag DONT_REQ_PREAUTH)
- DoesNotRequirePreAuth (PowerShell-friendly view for user objects)
- Tier classification and privileged group membership

LDAP filter:
(&(objectCategory=person)(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))

Note: 4194304 = DONT_REQ_PREAUTH flag",
        RiskAndImpact = @"Security impact: Offline password cracking, leading to account compromise.

Tier implications:
- Tier 0: If enabled on privileged accounts, this can be a direct escalator to forest compromise.
- Tier 1/2: Enables lateral movement and can become Tier 0 compromise via credential reuse, delegation abuse, or ACL control paths.

Business impact: Compromise of service accounts, data access, privilege escalation, and persistence.",
        ValidationSteps = @"1. Enumerate all accounts with pre-auth disabled
2. Classify by function, Tier impact, and privileges
3. Re-run directory query to confirm no accounts remain with DONT_REQ_PREAUTH except documented exceptions
4. Validate authentication success for affected services
5. Monitor DC Security logs for abnormal Kerberos activity and repeated pre-auth failures (Event ID 4771)",
        AdditionalReferences = new[]
        {
            "https://attack.mitre.org/techniques/T1558/004/",
            "https://learn.microsoft.com/openspecs/windows_protocols/ms-kile/4ce3ddc0-aaaa-4a1b-b48b-62a07e906926",
            "https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4771",
            "https://learn.microsoft.com/windows-server/security/windows-authentication/how-to-configure-protected-accounts"
        }
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var users = await adapter.GetUsersWithNestedGroupsAsync(cancellationToken);

        var result = new CheckResult(Definition)
        {
            Remediation = "Enable Kerberos pre-authentication on all accounts, rotate credentials for impacted principals, and migrate service automation to gMSA. Restrict privileged accounts to Protected Users / smart-card enforced policies.",
            TechnicalBackground = "Accounts where Kerberos pre-authentication is disabled respond to AS-REQs with encrypted material without first validating the requester. Attackers can request AS-REPs for such accounts and perform offline password cracking (AS-REP roasting).",
            BestPracticeReference = "https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/accounts-kerberos-preauthentication"
        };

        if (users.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No user metadata returned by the directory adapter.";
            return result;
        }

        var vulnerable = users
            .Where(u => u.Enabled && u.DoNotRequirePreAuthentication)
            .OrderByDescending(IsTierZero)
            .ThenBy(u => u.SamAccountName, StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (vulnerable.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "All enabled accounts require Kerberos pre-authentication.";
            return result;
        }

        result.ListAllObjects(vulnerable.Select(a => a.SamAccountName));
        foreach (var account in vulnerable.Take(20))
        {
            var flags = new List<string>();
            if (account.PasswordNeverExpires)
            {
                flags.Add("password never expires");
            }

            if (IsTierZero(account))
            {
                flags.Add("Tier 0 membership");
            }

            var detail = $"{account.SamAccountName} (groups: {FormatGroups(account)})";
            if (flags.Count > 0)
            {
                detail += $" [{string.Join(", ", flags)}]";
            }

            result.AddFindingDetail(detail);
        }

        if (vulnerable.Count > 20)
        {
            result.AddFindingDetail($"... {vulnerable.Count - 20} additional accounts truncated");
        }

        var tierZeroExposure = vulnerable.Any(IsTierZero);
        result.AffectedCount = vulnerable.Count;
        result.Outcome = tierZeroExposure ? CheckOutcome.Fail : CheckOutcome.Warning;
        // CVSS 9.0 * 10 = 90 for Tier 0, reduced to 70 for Tier 1/2
        result.RiskScore = tierZeroExposure ? (int)(Definition.CvssScore * 10) : 70;
        result.Summary = tierZeroExposure
            ? $"{vulnerable.Count} AS-REP roastable accounts include Tier 0 exposure."
            : $"{vulnerable.Count} AS-REP roastable accounts found.";

        return result;
    }

    private static bool IsTierZero(UserAccountInfo account)
    {
        return account.GroupMembership.Any(group =>
            TierZeroGroupNames.Contains(CheckHelpers.GroupName(group), StringComparer.OrdinalIgnoreCase));
    }

    private static string FormatGroups(UserAccountInfo account)
    {
        if (account.GroupMembership.Count == 0)
        {
            return "none";
        }

        return CheckHelpers.Preview(account.GroupMembership.Select(CheckHelpers.GroupName));
    }
}
