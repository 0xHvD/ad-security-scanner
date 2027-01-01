using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-0311 – membership through the primary group. An account whose primaryGroupID points to a group is a member of it without
/// appearing in the group's member attribute, so group listings and most reviews miss it.
/// </summary>
public sealed class PrimaryGroupMembershipCheck : IHealthCheck
{
    private static readonly Dictionary<int, string> PrivilegedGroups = new()
    {
        [512] = "Domain Admins",
        [518] = "Schema Admins",
        [519] = "Enterprise Admins",
        [520] = "Group Policy Creator Owners",
        [526] = "Key Admins",
        [527] = "Enterprise Key Admins"
    };

    /// <summary>Groups that are expected on computers (domain controllers) but make a user a domain controller identity.</summary>
    private static readonly Dictionary<int, string> ControllerGroups = new()
    {
        [498] = "Enterprise Read-only Domain Controllers",
        [516] = "Domain Controllers",
        [521] = "Read-only Domain Controllers"
    };

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0311",
        Title: "Hidden Group Membership Through the Primary Group",
        Category: "Privileged Access",
        Description: "Finds user and computer accounts whose primary group is a privileged group (failure) or an unusual group (warning), which hides the membership from group listings.",
        Severity: CheckSeverity.High)
    {
        CvssScore = 7.2m,
        CvssVector = "AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
        ExtendedDescription = "Every account has a primary group, normally Domain Users for people and Domain Computers for machines. The primary group is stored in the account (primaryGroupID) and not in the group, so a Domain Admins member whose primary group is Domain Admins does not appear in the group's member list. Tools and reviews that enumerate the member attribute miss the account, and an attacker with write access to the attribute can make an account an administrator in a way that group-change monitoring does not see.",
        MitigationGuidance = "1. Set the primary group of every listed account back to Domain Users (513) for people or Domain Computers (515) for machines, after adding the account to the group explicitly where the access is needed.\n2. Include primaryGroupID in privileged-account reviews and add its change to monitoring (event 5136 for primaryGroupID).\n3. Resolve effective membership with a tool that reads the token groups instead of the member attribute."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var users = await adapter.GetUserAccountsAsync(cancellationToken);
        var computers = await adapter.GetComputerAccountsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Reset the primary group of the listed accounts to the default and grant any needed access through an explicit group membership.",
            TechnicalBackground = "Accounts whose primary group was not collected are ignored. For people 513 (Domain Users) and for guests 514 are expected; computers use 515, domain controllers 516 and read-only domain controllers 521.",
            BestPracticeReference = "https://learn.microsoft.com/windows/win32/adschema/a-primarygroupid"
        };

        if (users.Count == 0 && computers.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No user or computer accounts were returned, so the primary groups could not be inspected.";
            return result;
        }

        var failures = new List<string>();
        var warnings = new List<string>();

        foreach (var user in users.Where(u => u.PrimaryGroupId != 0 && u.PrimaryGroupId is not (513 or 514)).OrderBy(u => u.SamAccountName, StringComparer.OrdinalIgnoreCase))
        {
            if (PrivilegedGroups.TryGetValue(user.PrimaryGroupId, out var group) || ControllerGroups.TryGetValue(user.PrimaryGroupId, out group))
            {
                failures.Add($"{user.SamAccountName} (user): primary group is {group}, so the membership is not listed in the group");
            }
            else
            {
                warnings.Add($"{user.SamAccountName} (user): primary group ID {user.PrimaryGroupId} instead of Domain Users");
            }
        }

        foreach (var computer in computers.Where(c => c.PrimaryGroupId != 0 && c.PrimaryGroupId is not (515 or 516 or 521) && !c.IsReplicationConflict).OrderBy(c => c.Name, StringComparer.OrdinalIgnoreCase))
        {
            if (PrivilegedGroups.TryGetValue(computer.PrimaryGroupId, out var group))
            {
                failures.Add($"{computer.Name} (computer): primary group is {group}, so the membership is not listed in the group");
            }
            else
            {
                warnings.Add($"{computer.Name} (computer): primary group ID {computer.PrimaryGroupId} instead of the computer default");
            }
        }

        return result.Conclude(failures, warnings,
            "Every account uses its default primary group.",
            (f, w) => $"Accounts with a privileged primary group: {f}; accounts with an unusual primary group: {w}.");
    }
}
