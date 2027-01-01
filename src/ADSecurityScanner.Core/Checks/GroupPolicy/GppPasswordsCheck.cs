using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0905 – Group Policy Preferences items that still carry a stored password (cpassword) in SYSVOL.
/// </summary>
public sealed class GppPasswordsCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0905",
        Title: "Group Policy Preferences with Embedded Passwords (cpassword)",
        Category: "Group Policy",
        Description: "Scans the SYSVOL Preferences folders for local-user, service, scheduled-task, drive, printer and data-source items that contain a cpassword.",
        Severity: CheckSeverity.Critical);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var scan = await adapter.GetGppCredentialsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Treat every listed password as compromised: change it on all systems that use it, then delete the preference item (or the GPO) from SYSVOL. Replace local administrator passwords by (Windows) LAPS and service credentials by group managed service accounts.",
            TechnicalBackground = "GPP encrypts the password with AES, but Microsoft published the key. Every authenticated user can read SYSVOL and decrypt the value with a one-line script, so the password is effectively stored in clear text for the whole domain. Deleting the item later does not help if the password was not changed.",
            BestPracticeReference = "https://learn.microsoft.com/security-updates/securitybulletins/2014/ms14-025"
        };

        if (!scan.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "SYSVOL could not be scanned for Group Policy Preferences.";
            return result;
        }

        if (scan.Findings.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = $"No stored passwords found in {scan.FilesScanned} Group Policy Preferences files.";
            return result;
        }

        result.AddDetails(scan.Findings
            .OrderBy(f => f.GpoName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(f => f.File, StringComparer.OrdinalIgnoreCase)
            .Select(f => $"GPO '{f.GpoName}' {f.GpoId:B}: {f.File} - {f.ItemType} '{f.ItemName}'"
                         + (string.IsNullOrEmpty(f.UserName) ? string.Empty : $" (account {f.UserName})"))
            .ToList());
        result.Outcome = CheckOutcome.Fail;
        result.RiskScore = CheckHelpers.CvssRisk(Definition, 99);
        result.Summary = $"Stored passwords that any domain user can decrypt: {scan.Findings.Count}; GPOs affected: {scan.Findings.Select(f => f.GpoId).Distinct().Count()}.";
        return result;
    }
}
