using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.AccountSecurity;

/// <summary>
/// AD-0504 – accounts that allow DES for Kerberos, and service accounts without AES. The bit values of
/// msDS-SupportedEncryptionTypes are defined in [MS-KILE] 2.2.7.
/// </summary>
public sealed class WeakKerberosEncryptionCheck : IHealthCheck
{
    private const int DesCbcCrc = 0x01;
    private const int DesCbcMd5 = 0x02;
    private const int Aes128 = 0x08;
    private const int Aes256 = 0x10;

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0504",
        Title: "Legacy Kerberos Encryption (DES enabled / AES missing)",
        Category: "Account Security",
        Description: "Detects accounts that allow DES for Kerberos and service accounts that do not advertise AES support.",
        Severity: CheckSeverity.High)
    {
        // Scanner estimate: the risk pack entry for AD-0504 does not carry a CVSS score yet.
        CvssScore = 7.5m,
        CvssVector = "AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H"
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var users = await adapter.GetUserAccountsAsync(cancellationToken);
        var computers = await adapter.GetComputerAccountsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Clear the DES bits in msDS-SupportedEncryptionTypes, set service accounts to AES128+AES256 (value 24), reset their passwords so AES keys exist, and restrict the domain to AES via the 'Configure encryption types allowed for Kerberos' policy once audits show no dependency.",
            TechnicalBackground = "DES keys can be broken with commodity hardware and RC4 tickets are the standard target of Kerberoasting. A service account that does not declare AES support falls back to RC4.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/security/kerberos/preventing-kerberos-change-password-that-uses-rc4-secret-keys"
        };

        if (users.Count == 0 && computers.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No account data returned by the adapter.";
            return result;
        }

        const int desMask = DesCbcCrc | DesCbcMd5;
        const int aesMask = Aes128 | Aes256;

        var des = users.Where(u => u.Enabled && ((u.SupportedEncryptionTypes & desMask) != 0 || u.UseDesKeyOnly)).Select(u => u.SamAccountName)
            .Concat(computers.Where(c => c.Enabled && (c.SupportedEncryptionTypes & desMask) != 0).Select(c => c.Name + "$"))
            .OrderBy(n => n, StringComparer.OrdinalIgnoreCase)
            .ToList();
        var noAes = users
            .Where(u => u.Enabled && u.ServicePrincipalNames.Count > 0 && (u.SupportedEncryptionTypes & aesMask) == 0)
            .Select(u => u.SamAccountName)
            .OrderBy(n => n, StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (des.Count == 0 && noAes.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "DES is disabled and all service accounts support AES.";
            return result.NoPassWithout("account data", users.Count, computers.Count);
        }

        var details = des.Select(n => $"{n}: DES encryption types enabled")
            .Concat(noAes.Select(n => $"{n}: service account without AES encryption types"))
            .ToList();
        result.AddDetails(details);
        result.AffectedCount = des.Union(noAes, StringComparer.OrdinalIgnoreCase).Count();   // an account in both lists is one account
        result.Outcome = des.Count > 0 ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = des.Count > 0 ? CheckHelpers.CvssRisk(Definition, 75) : 60;
        result.Summary = $"{(des.Count == 1 ? "1 account allows DES encryption" : $"{des.Count} accounts allow DES encryption")}; {(noAes.Count == 1 ? "1 service account has no AES encryption type" : $"{noAes.Count} service accounts have no AES encryption type")}.";
        return result;
    }
}
