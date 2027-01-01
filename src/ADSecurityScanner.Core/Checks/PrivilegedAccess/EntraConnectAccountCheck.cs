using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-0320 – the directory synchronisation accounts of Microsoft Entra Connect (MSOL_*, AAD_*, Sync_*). The account replicates the
/// whole directory and often holds password rights, so it is a Tier 0 identity: it must not be in privileged groups, must not hold
/// more than the replication and password rights, and accounts of retired Connect servers must be removed.
/// </summary>
public sealed class EntraConnectAccountCheck : IHealthCheck
{
    private static readonly TimeSpan MaxPasswordAge = TimeSpan.FromDays(365);

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0320",
        Title: "Entra Connect Synchronisation Accounts Over-Privileged or Unmanaged",
        Category: "Privileged Access",
        Description: "Finds the directory synchronisation accounts of Entra Connect and checks group membership, directory rights, password age and leftovers of retired servers.",
        Severity: CheckSeverity.High);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var users = await adapter.GetUserAccountsAsync(cancellationToken);
        var acls = await adapter.GetDirectoryAclsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Remove the synchronisation accounts from privileged groups, limit their rights on the domain to directory replication and the password and attribute writes that the enabled features need, delete the accounts of retired Connect servers, rotate the connector password with the Entra Connect cmdlets and treat the Connect server as Tier 0.",
            TechnicalBackground = "Synchronisation accounts are recognised by their names (MSOL_<id>, AAD_<id>, Sync_<server>_<id>). The domain root ACL is searched for entries of these accounts that go beyond replication and property writes: full control, WriteDACL, WriteOwner or write access to all properties. Which Connect server uses which account is not visible from the directory.",
            BestPracticeReference = "https://learn.microsoft.com/entra/identity/hybrid/connect/reference-connect-accounts-permissions"
        };

        var accounts = users.Where(u => IsSyncAccount(u.SamAccountName)).OrderBy(u => u.SamAccountName, StringComparer.OrdinalIgnoreCase).ToList();
        if (accounts.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No Entra Connect synchronisation account was found.";
            return result;
        }

        var failures = new List<string>();
        var warnings = new List<string>();
        var rootExcess = new List<string>();
        var oldPassword = new List<int>();
        var now = DateTimeOffset.UtcNow;

        foreach (var account in accounts)
        {
            var groups = account.GroupMembership.Select(CheckHelpers.GroupName).Where(IsPrivilegedGroup).ToList();
            if (groups.Count > 0)
            {
                failures.Add($"{account.SamAccountName}: member of {string.Join(", ", groups)}; a synchronisation account needs no privileged group membership");
            }

            foreach (var acl in acls.Where(a => a.Kind == DirectoryAclKind.DomainRoot))
            {
                foreach (var entry in acl.Entries.Where(e => e.IsAllow && NameOf(e.Principal).Equals(account.SamAccountName, StringComparison.OrdinalIgnoreCase)))
                {
                    var excess = DescribeExcess(entry);
                    if (excess is not null)
                    {
                        failures.Add($"{account.SamAccountName}: {excess} on the domain root{(entry.IsInherited ? " [inherited]" : string.Empty)}");
                        rootExcess.Add(excess);
                    }
                }
            }

            if (account.Enabled && account.PasswordLastSet is { } set && now - set > MaxPasswordAge)
            {
                warnings.Add($"{account.SamAccountName}: password not changed for {(int)(now - set).TotalDays} days");
                oldPassword.Add((int)(now - set).TotalDays);
            }
        }

        if (!acls.Any(a => a.Kind == DirectoryAclKind.DomainRoot))
        {
            warnings.Add("The ACL of the domain root was not collected, so the directory rights of the synchronisation accounts were not assessed");
        }

        var enabled = accounts.Where(a => a.Enabled).ToList();
        if (enabled.Count > 1)
        {
            var oldest = enabled.Where(a => a.LastLogon is null || now - a.LastLogon > TimeSpan.FromDays(90)).Select(a => a.SamAccountName).ToList();
            warnings.Add($"{enabled.Count} enabled synchronisation accounts exist (one per Connect server and forest connector is expected){(oldest.Count > 0 ? "; no recent logon for " + string.Join(", ", oldest) + ", possibly a retired server" : string.Empty)}");
        }

        // the reviewed wording of the report for one account with one excess right and an old password
        var distinctFailures = failures.Distinct().ToList();
        if (accounts.Count == 1 && rootExcess.Count == 1 && distinctFailures.Count == 1 && oldPassword.Count == 1 && warnings.Count == 1)
        {
            result.TextValues["account"] = accounts[0].SamAccountName;
            result.TextValues["right"] = rootExcess[0];
            result.TextValues["passwordAge"] = oldPassword[0].ToString(System.Globalization.CultureInfo.InvariantCulture);
        }
        else if (oldPassword.Count == 1)
        {
            result.TextValues["passwordAge"] = oldPassword[0].ToString(System.Globalization.CultureInfo.InvariantCulture);
        }

        return result.Conclude(distinctFailures, warnings,
            accounts.Count == 1
                ? "The synchronisation account holds no privileged group membership and no rights beyond directory synchronisation."
                : $"{accounts.Count} synchronisation accounts hold no privileged group membership and no rights beyond directory synchronisation.",
            (f, w) => $"Entra Connect accounts: {accounts.Count}; privilege findings: {f}; hygiene warnings: {w}.");
    }

    internal static bool IsSyncAccount(string samAccountName) =>
        samAccountName.StartsWith("MSOL_", StringComparison.OrdinalIgnoreCase)
        || samAccountName.StartsWith("AAD_", StringComparison.OrdinalIgnoreCase)
        || (samAccountName.StartsWith("Sync_", StringComparison.OrdinalIgnoreCase) && samAccountName.Count(c => c == '_') >= 2);

    private static readonly string[] PrivilegedGroupNames =
    {
        "Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators", "Account Operators", "Backup Operators",
        "Server Operators", "Print Operators", "DnsAdmins", "Key Admins", "Enterprise Key Admins"
    };

    private static bool IsPrivilegedGroup(string name) => PrivilegedGroupNames.Contains(name, StringComparer.OrdinalIgnoreCase);

    private static string NameOf(string principal)
    {
        var index = principal.LastIndexOf('\\');
        return index >= 0 ? principal[(index + 1)..] : principal;
    }

    private static string? DescribeExcess(DirectoryAclEntry entry)
    {
        if (AclAnalysis.HasFullControl(entry.Rights))
        {
            return "full control";
        }

        if ((entry.Rights & DirectoryAccessRights.WriteDacl) != 0)
        {
            return "WriteDACL";
        }

        if ((entry.Rights & DirectoryAccessRights.WriteOwner) != 0)
        {
            return "WriteOwner";
        }

        if ((entry.Rights & DirectoryAccessRights.WriteProperty) != 0 && entry.ObjectType is null)
        {
            return "write access to all properties";
        }

        return null;
    }
}
