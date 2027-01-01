using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.AccountSecurity;

/// <summary>
/// AD-0210 – password material that an attacker can retrieve without cracking: legacy password attributes in the
/// directory (userPassword, unixUserPassword, msSFU30Password) and Group Policy Preferences passwords in SYSVOL.
/// </summary>
public sealed class PasswordRetrievalExposureCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0210",
        Title: "Password Retrieval Exposure (Directory Attributes and GPP)",
        Category: "Account Security",
        Description: "Detects accounts with populated legacy password attributes and Group Policy Preferences items with stored passwords.",
        Severity: CheckSeverity.Critical);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var users = await adapter.GetUserAccountsAsync(cancellationToken);
        var gpp = await adapter.GetGppCredentialsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Clear the userPassword/unixUserPassword/msSFU30Password attributes (and migrate the Unix integration to Kerberos or LDAP bind over TLS), restrict read access to them, remove GPP passwords and rotate every credential that was exposed.",
            TechnicalBackground = "Legacy attributes were meant for Unix/Linux integration and hold password material in a retrievable form; they are readable for every principal that the ACL allows. GPP passwords can be decrypted by every domain user. An attacker retrieves such credentials instantly, without cracking and without generating failed logons.",
            BestPracticeReference = "https://learn.microsoft.com/windows/win32/adschema/a-userpassword"
        };

        // two independent sources; a source that delivered nothing was not assessed and must not read as "clean"
        var accountsAssessed = users.Count > 0;
        var gppAssessed = gpp.HasData;
        var notAssessed = new List<string>();
        if (!accountsAssessed)
        {
            notAssessed.Add("no user accounts were collected, so the legacy password attributes were not assessed");
        }

        if (!gppAssessed)
        {
            notAssessed.Add("SYSVOL could not be scanned for Group Policy Preferences passwords");
        }

        var details = new List<string>();
        details.AddRange(users
            .Where(u => u.PasswordAttributes.Count > 0)
            .OrderBy(u => u.SamAccountName, StringComparer.OrdinalIgnoreCase)
            .Select(u => $"{u.SamAccountName}: attribute {string.Join(", ", u.PasswordAttributes)} is populated"));

        if (gppAssessed)
        {
            details.AddRange(gpp.Findings.Select(f => $"GPO '{f.GpoName}': {f.File} stores a password for '{(string.IsNullOrEmpty(f.UserName) ? f.ItemName : f.UserName)}'"));
        }

        if (details.Count == 0)
        {
            if (notAssessed.Count > 0)
            {
                // nothing found in the part that could be read does not say anything about the part that could not
                result.Outcome = CheckOutcome.NotApplicable;
                result.Summary = $"Retrievable password material was not fully assessed: {string.Join("; ", notAssessed)}.";
                return result;
            }

            result.Outcome = CheckOutcome.Pass;
            result.Summary = "No retrievable password material was found in account attributes or Group Policy Preferences.";
            return result;
        }

        result.AddDetails(details);
        result.Outcome = CheckOutcome.Fail;
        result.RiskScore = CheckHelpers.CvssRisk(Definition, 96);
        result.Summary = (details.Count == 1 ? "1 retrievable password source found." : $"{details.Count} retrievable password sources found.")
            + (notAssessed.Count > 0 ? $" Not assessed: {string.Join("; ", notAssessed)}." : string.Empty);
        return result;
    }
}
