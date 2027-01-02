using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.AccountSecurity;

/// <summary>
/// AD-0501 – detects Kerberos service accounts that still allow weak encryption (RC4/DES) and are prime kerberoasting targets.
/// </summary>
public sealed class KerberoastingExposureCheck : IHealthCheck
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

    private const int DesBits = 0x03;
    private const int Rc4Bit = 0x04;
    private const int Aes128Bit = 0x08;
    private const int Aes256Bit = 0x10;

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0501",
        Title: "Kerberoasting Exposure (SPN Accounts with Weak Kerberos Encryption Posture)",
        Category: "Account Security",
        Description: "Identifies SPN-bearing accounts that do not enforce AES-only Kerberos encryption and are susceptible to kerberoasting.",
        Severity: CheckSeverity.High)
    {

        CvssScore = 8.5m,
        CvssVector = "AV:N/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:H",
        MitreAttackTechniques = new[] { "T1558.003", "T1558" },
        ExtendedDescription = @"Kerberoasting targets Kerberos service tickets (TGS) issued for accounts that have one or more Service Principal Names (SPNs). Any authenticated domain principal can request a TGS for an SPN. If the service account's long-term keys allow RC4 (or, in worst cases, DES), an attacker can crack the ticket offline to recover the service account password (or its equivalent material), then use it for lateral movement, privilege escalation, and persistence.

The primary drivers for exposure are:
- Static, high-value service accounts (often over-privileged) with long-lived passwords.
- Kerberos encryption downgrade posture, where accounts effectively support RC4, enabling feasible offline cracking.
- Tier boundary violations, where service accounts with SPNs are Tier 0 or have control paths into Tier 0 assets.",
        DetectionGuidance = @"Required directory attributes/data:
- servicePrincipalName (presence indicates Kerberos service account exposure surface)
- msDS-SupportedEncryptionTypes (effective encryption types; absence often implies legacy defaults)
- pwdLastSet (age of credentials; used for prioritization)
- userAccountControl (account flags)
- Group memberships and tier classification (Tier 0/1/2) for impact scoping

LDAP filter (enabled user accounts with SPNs):
(&(objectCategory=person)(objectClass=user)(servicePrincipalName=*)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))",
        RiskAndImpact = @"Security impact: Offline cracking of service ticket material can yield service account credentials, enabling impersonation of services, lateral movement, and potential privilege escalation.

Tier implications:
- Tier 0: Kerberoastable accounts that are Tier 0, run on Tier 0 systems, or have admin rights over Tier 0 assets can be a direct path to forest compromise.
- Tier 1/2: Compromise enables lateral movement and can become a control path into Tier 0 via ACL abuse, delegation misconfigurations, or operator credential exposure.

Business impact: Unauthorized access to business-critical applications, data theft, service disruption, and potential full domain/forest takeover.",
        ValidationSteps = @"1. Query domain for all enabled user accounts with SPNs
2. For each account, examine msDS-SupportedEncryptionTypes attribute
3. Flag accounts where AES (0x08 or 0x10) is not supported
4. Review group memberships to identify Tier 0 exposure
5. Validate password age and rotation policies
6. Attempt kerberoasting in controlled test environment (optional)
7. Confirm gMSA migration feasibility for flagged accounts",
        AdditionalReferences = new[]
        {
            "https://attack.mitre.org/techniques/T1558/003/",
            "https://www.microsoft.com/security/blog/kerberoasting",
            "https://learn.microsoft.com/windows-server/security/group-managed-service-accounts/group-managed-service-accounts-overview"
        }
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var users = await adapter.GetUsersWithNestedGroupsAsync(cancellationToken);

        var result = new CheckResult(Definition)
        {
            Remediation = "Migrate services to gMSA where possible, rotate legacy service account passwords with long random values, and configure msDS-SupportedEncryptionTypes to restrict accounts to AES-only. Remove unnecessary administrative group membership from service accounts.",
            TechnicalBackground = "Kerberoasting abuses Kerberos service tickets issued for SPN-bearing accounts. If the account still allows RC4/DES, an attacker can crack the ticket offline to recover the service account password and escalate privileges.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/security/kerberos/kerberos-constrained-delegation-overview"
        };

        if (users.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No user metadata returned by the directory adapter.";
            return result;
        }

        var candidates = users
            .Where(u => u.Enabled && u.ServicePrincipalNames.Count > 0)
            .ToList();

        if (candidates.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "No enabled account with an SPN was found.";
            return result;
        }

        var vulnerable = candidates
            .Where(IsKerberoastVulnerable)
            .OrderByDescending(IsTierZero)
            .ThenBy(u => u.SamAccountName, StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (vulnerable.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "All SPN-bearing accounts are restricted to AES (no RC4 or DES bit).";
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

            var spnPreview = string.Join(", ", account.ServicePrincipalNames.Take(2));
            var detail = $"{account.SamAccountName} encTypes=0x{account.SupportedEncryptionTypes:X} spnCount={account.ServicePrincipalNames.Count}";
            if (!string.IsNullOrWhiteSpace(spnPreview))
            {
                detail += $" (SPNs: {spnPreview}{(account.ServicePrincipalNames.Count > 2 ? ", ..." : string.Empty)})";
            }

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
        // CVSS 8.5 * 10 = 85 for Tier 0, reduced to 65 for Tier 1/2
        result.RiskScore = tierZeroExposure ? (int)(Definition.CvssScore * 10) : 65;
        result.Summary = tierZeroExposure
            ? vulnerable.Count == 1 ? "1 Kerberos service account allows weak encryption and exposes Tier 0 assets." : $"{vulnerable.Count} Kerberos service accounts allow weak encryption and expose Tier 0 assets."
            : vulnerable.Count == 1 ? "1 Kerberos service account allows weak encryption." : $"{vulnerable.Count} Kerberos service accounts allow weak encryption.";

        return result;
    }

    private static bool IsKerberoastVulnerable(UserAccountInfo account)
    {
        if (!account.Enabled || account.ServicePrincipalNames.Count == 0)
        {
            return false;
        }

        var enc = account.SupportedEncryptionTypes;
        if (enc == 0)
        {
            // Attribute missing or defaulted – treat as RC4/compat-only.
            return true;
        }

        // a ticket for the account can still be requested with RC4 or DES while one of those bits is set, whatever else is enabled
        var allowsLegacy = (enc & (DesBits | Rc4Bit)) != 0;
        var supportsAes = (enc & Aes128Bit) == Aes128Bit || (enc & Aes256Bit) == Aes256Bit;
        return allowsLegacy || !supportsAes;
    }

    private static bool IsTierZero(UserAccountInfo account)
    {
        return account.GroupMembership.Any(group =>
            TierZeroGroupNames.Contains(CheckHelpers.GroupName(group), StringComparer.OrdinalIgnoreCase));
    }
}
