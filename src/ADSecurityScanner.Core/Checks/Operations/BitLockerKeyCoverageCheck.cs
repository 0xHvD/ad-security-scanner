using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Operations;

/// <summary>
/// AD-1207 – BitLocker recovery keys in Active Directory. When some computers store their recovery password in AD, BitLocker is in
/// use in the domain and the computers without a stored key cannot be recovered (or are not encrypted at all).
/// </summary>
public sealed class BitLockerKeyCoverageCheck : IHealthCheck
{
    /// <summary>Computers without a last logon within this many days count as inactive (six months).</summary>
    private const int InactiveAfterDays = 180;

    public CheckDefinition Definition { get; } = new(
        Id: "AD-1207",
        Title: "Computers Without BitLocker Recovery Key in Active Directory",
        Category: "Operations",
        Description: "Compares the enabled member computers with the BitLocker recovery objects stored in the directory.",
        Severity: CheckSeverity.Low)
    {
        CvssScore = 3.3m,
        MitreAttackTechniques = new[] { "T1005" },
        ExtendedDescription = "Disk encryption protects data on lost or stolen devices only if the recovery key is available when it is needed. Computers that are encrypted but did not back up their key to AD cannot be recovered after a hardware change, and computers without a key are often not encrypted at all. The assessment cannot see the encryption state itself, only whether a key is stored.",
        MitigationGuidance = "Enable the policy \"Store BitLocker recovery information in Active Directory Domain Services\" with the requirement to back up before encryption starts, back up keys of existing encrypted computers with manage-bde -protectors -adbackup, and review the computers without a key."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var result = new CheckResult(Definition)
        {
            Remediation = "Back up the recovery keys of encrypted computers to Active Directory through Group Policy and encrypt the computers that are not protected.",
            TechnicalBackground = "The msFVE-RecoveryInformation child objects of the computer objects are counted. Reading them needs the right to read these objects (Domain Admins or delegated BitLocker recovery readers); without it the list is empty and the check reports not applicable.",
            BestPracticeReference = "https://learn.microsoft.com/windows/security/operating-system-security/data-protection/bitlocker/configure"
        };

        var extended = await adapter.GetExtendedDirectoryInfoAsync(cancellationToken);
        if (!extended.HasData || extended.Unreadable.Contains("BitLocker recovery keys", StringComparer.OrdinalIgnoreCase) || extended.BitLockerKeys.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = extended.BitLockerKeys.Count == 0 && extended.HasData
                ? "No BitLocker recovery information is stored in the directory (BitLocker is not used, or the keys are not readable)."
                : "The BitLocker recovery objects could not be collected.";
            return result;
        }

        var withKey = extended.BitLockerKeys.Select(k => k.ComputerName).ToHashSet(StringComparer.OrdinalIgnoreCase);
        // computers that have not been seen for months are no BitLocker gap, they are stale accounts (another check lists them)
        var cutoff = DateTimeOffset.UtcNow.AddDays(-InactiveAfterDays);
        var inactive = 0;
        bool IsActive(ComputerAccountInfo c)
        {
            var seen = c.LastLogon ?? c.PasswordLastSet ?? c.WhenCreated;
            if (seen is { } last && last < cutoff)
            {
                inactive++;
                return false;
            }

            return true;
        }

        var computers = await adapter.GetComputerAccountsAsync(cancellationToken);
        var without = computers
            .Where(c => c.Enabled && !c.IsDomainController && !c.IsReplicationConflict && !withKey.Contains(c.Name))
            .Where(c => !string.IsNullOrWhiteSpace(c.OperatingSystem) && c.OperatingSystem!.StartsWith("Windows", StringComparison.OrdinalIgnoreCase) && !c.OperatingSystem.Contains("Server", StringComparison.OrdinalIgnoreCase))
            .Where(IsActive)
            .OrderBy(c => c.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (without.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = $"All active Windows client computers have a BitLocker recovery key in Active Directory (computers with keys: {withKey.Count}).{InactiveNote(inactive)}";
            return result.NoPassWithout("computer accounts", computers.Count);
        }

        result.ListAllObjects(without.Select(c => c.Name));
        result.AddDetails(without.Select(c => $"{c.Name} ({c.OperatingSystem}): no BitLocker recovery key stored").ToList());
        result.AffectedCount = without.Count;
        result.Outcome = CheckOutcome.Warning;
        result.RiskScore = 30;
        result.Summary = $"Active Windows client computers without a BitLocker recovery key in AD: {without.Count}; with a key: {withKey.Count}.{InactiveNote(inactive)}";
        return result;
    }

    private static string InactiveNote(int inactive) =>
        inactive switch
        {
            0 => string.Empty,
            1 => $" 1 computer not seen for {InactiveAfterDays} days was left out.",
            _ => $" {inactive} computers not seen for {InactiveAfterDays} days were left out."
        };
}
