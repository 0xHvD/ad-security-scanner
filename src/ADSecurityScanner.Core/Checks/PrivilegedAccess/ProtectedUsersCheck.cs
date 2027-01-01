using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-0315 – privileged identities should belong to the Protected Users group where compatible.
/// </summary>
public sealed class ProtectedUsersCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0315",
        Title: "Privileged Users Not in the Protected Users Group",
        Category: "Privileged Access",
        Description: "Detects enabled privileged accounts that are not members of the Protected Users security group.",
        Severity: CheckSeverity.High);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var users = await adapter.GetUserAccountsAsync(cancellationToken);
        var domain = await adapter.GetDomainInfoAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Pilot Protected Users with one or two Tier 0 administrators, fix the workflows that break (legacy NTLM, delegation, cached logons) and then add all compatible privileged accounts. Keep at most a documented break-glass account outside.",
            TechnicalBackground = "Members of Protected Users cannot authenticate with NTLM, DES or RC4, are not delegable, do not leave reusable credentials in caches and receive 4-hour TGTs, which removes several credential-theft and impersonation techniques.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/protected-users-security-group"
        };

        if (domain.HasData && domain.SchemaVersion > 0 && domain.SchemaVersion < DomainInfo.SchemaVersionProtectedUsers)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The schema predates Windows Server 2012 R2; the Protected Users group does not exist.";
            return result;
        }

        var privileged = users.Where(u => u.Enabled && PrivilegedAccounts.IsPrivileged(u)).ToList();
        if (privileged.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No enabled privileged accounts were returned by the adapter.";
            return result;
        }

        var unprotected = privileged.Where(u => !u.IsProtectedUser).OrderBy(u => u.SamAccountName, StringComparer.OrdinalIgnoreCase).ToList();
        if (unprotected.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = privileged.Count == 1
                ? "The only enabled privileged account is a member of Protected Users."
                : $"All {privileged.Count} enabled privileged accounts are members of Protected Users.";
            return result;
        }

        result.AddDetails(unprotected.Select(u => u.SamAccountName).ToList());
        result.Table = PrivilegedAccounts.ProtectionTable(unprotected);
        var share = 100 * unprotected.Count / privileged.Count;
        result.Outcome = share >= 50 ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = result.Outcome == CheckOutcome.Fail ? CheckHelpers.CvssRisk(Definition, 74) : 50;
        result.Summary = $"{unprotected.Count} of {privileged.Count} privileged accounts ({share}%) are not members of Protected Users.";
        return result;
    }
}
