using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-1103 – detects non-hardened user accounts with standing privileged membership instead of JIT elevation.
/// </summary>
public sealed class TemporaryAdministratorUsageCheck : IHealthCheck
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
        Id: "AD-1103",
        Title: "Standing Privileged Accounts (No JIT / PAW Enforcement)",
        Category: "Privileged Access",
        Description: "Identifies enabled user accounts with Tier 0 membership that are not service accounts or Protected Users, indicating a lack of just-in-time elevation and admin workstation isolation.",
        Severity: CheckSeverity.Medium);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var users = await adapter.GetUsersWithNestedGroupsAsync(cancellationToken);

        var result = new CheckResult(Definition)
        {
            Remediation = "Adopt a just-in-time privileged access model (e.g., Microsoft Entra Privileged Identity Management (PIM) or custom workflows), move Tier 0 accounts to Protected Users, enforce smart-card sign-in, and require Privileged Access Workstations (PAWs) for all admin sessions.",
            TechnicalBackground = "Standing membership in Tier 0 groups creates a persistent pool of high-value credentials. Attackers target these accounts for credential theft. Microsoft best practice is to enforce JIT elevation (temporary membership) and hardened admin workstations.",
            BestPracticeReference = "https://learn.microsoft.com/azure/active-directory/privileged-identity-management/pim-configure"
        };

        if (users.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No user metadata returned by the directory adapter.";
            return result;
        }

        var privileged = users
            .Where(u => u.Enabled && IsTierZero(u))
            .ToList();

        if (privileged.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "No standing Tier 0 members detected.";
            return result;
        }

        var candidates = privileged
            .Where(u => !u.IsServiceAccount && !u.IsProtectedUser)
            .OrderByDescending(IsHighRisk)
            .ThenBy(u => u.SamAccountName, StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (candidates.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "All Tier 0 accounts appear to be Protected Users or service principals.";
            return result;
        }

        foreach (var admin in candidates.Take(20))
        {
            var lastLogon = admin.LastLogon?.ToString("u") ?? "never";
            var detail = $"{admin.SamAccountName} (groups: {FormatTierGroups(admin)}; last logon {lastLogon})";
            if (admin.PasswordNeverExpires)
            {
                detail += " [password never expires]";
            }

            result.AddFindingDetail(detail);
        }

        if (candidates.Count > 20)
        {
            result.AddFindingDetail($"... {candidates.Count - 20} additional privileged accounts truncated");
        }

        result.Outcome = CheckOutcome.Warning;
        result.RiskScore = 65;
        result.Summary = candidates.Count == 1
            ? "1 enabled Tier 0 account is permanently privileged and not protected by just-in-time elevation, Protected Users or PAW enforcement (service accounts excluded)."
            : $"{candidates.Count} enabled Tier 0 accounts are permanently privileged and not protected by just-in-time elevation, Protected Users or PAW enforcement (service accounts excluded).";
        return result;
    }

    private static bool IsTierZero(UserAccountInfo account)
    {
        return account.GroupMembership.Any(IsTierZeroGroup);
    }

    /// <summary>Exact group name: a "Hyper-V Administrators" membership is not a membership of Administrators.</summary>
    private static bool IsTierZeroGroup(string group) =>
        TierZeroGroupNames.Contains(CheckHelpers.GroupName(group), StringComparer.OrdinalIgnoreCase);

    private static bool IsHighRisk(UserAccountInfo account)
    {
        return account.PasswordNeverExpires || (account.LastLogon?.AddDays(90) < DateTimeOffset.UtcNow);
    }

    private static string FormatTierGroups(UserAccountInfo account)
    {
        var matches = account.GroupMembership
            .Where(IsTierZeroGroup)
            .Select(CheckHelpers.GroupName)
            .Take(3)
            .ToArray();

        return matches.Length == 0 ? "none" : string.Join(", ", matches);
    }
}
