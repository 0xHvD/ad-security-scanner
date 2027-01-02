using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Models;
using ADSecurityScanner.Core.Narratives;

namespace ADSecurityScanner.Core.Checks.Support;

/// <summary>
/// Small helpers shared by checks (truncated detail lists, CVSS based risk scores, group-name parsing).
/// </summary>
internal static class CheckHelpers
{
    /// <summary>
    /// Direct members of a group that are not among its effective user accounts: computers, foreign principals and
    /// nested groups, which the user list alone would hide.
    /// </summary>
    public static IReadOnlyList<string> OtherMembers(PrivilegedGroupInfo group) =>
        group.DirectMembers
            .Where(m => !group.EffectiveUsers.Any(u => u.SamAccountName.Equals(m, StringComparison.OrdinalIgnoreCase))
                        && !group.NestedGroups.Contains(m, StringComparer.OrdinalIgnoreCase))
            .ToList();

    /// <summary>A short list for a finding line: at most <paramref name="max"/> items, followed by ", ..." when there are more.</summary>
    public static string Preview(IEnumerable<string> items, int max = 3)
    {
        var all = items.ToList();
        return string.Join(", ", all.Take(max)) + (all.Count > max ? ", ..." : string.Empty);
    }

    /// <summary>
    /// Finishes a result as not applicable because the collection returned nothing: an empty list from a failed or
    /// partial read must not look like a clean pass.
    /// </summary>
    public static CheckResult NoData(this CheckResult result, string what)
    {
        result.Outcome = CheckOutcome.NotApplicable;
        result.Summary = $"The collection returned no data ({what}), so nothing could be assessed.";
        return result;
    }

    /// <summary>
    /// Takes back a pass that rests on an empty list which is never empty in a real domain. Findings from the other lists stay.
    /// </summary>
    public static CheckResult NoPassWithout(this CheckResult result, string what, params int[] counts) =>
        result.Outcome == CheckOutcome.Pass && counts.Contains(0) ? result.NoData(what) : result;

    /// <summary>
    /// GPOs without a single directory permission: their security descriptor was not readable. A pass then covers only the other GPOs, or
    /// nothing at all when no descriptor was readable.
    /// </summary>
    public static CheckResult NoteUnreadableGpos(this CheckResult result, IReadOnlyCollection<GroupPolicyObject> gpos)
    {
        var unreadable = gpos.Where(g => g.DirectoryPermissions.Count == 0).Select(g => g.Name).OrderBy(n => n, StringComparer.OrdinalIgnoreCase).ToList();
        if (unreadable.Count == 0)
        {
            return result;
        }

        if (unreadable.Count == gpos.Count && result.Outcome == CheckOutcome.Pass)
        {
            return result.NoData("permissions of the Group Policy objects");
        }

        result.AddFindingDetail($"GPOs with permissions that could not be read: {unreadable.Count} of {gpos.Count} ({Preview(unreadable, 10)})");
        result.Assessment = CheckAssessment.Partial;
        if (result.Outcome == CheckOutcome.Pass)
        {
            result.Summary = $"No problem found in the GPOs with readable permissions ({gpos.Count - unreadable.Count} of {gpos.Count}).";
        }

        return result;
    }

    /// <summary>Names every affected object when there are more than the <paramref name="listed"/> ones in the details.</summary>
    public static void ListAllObjects(this CheckResult result, IEnumerable<string> names, int listed = 20)
    {
        var all = names.ToList();
        if (all.Count > listed)
        {
            result.AddObjectGroup(string.Empty, string.Empty, all);
        }
    }

    /// <summary>
    /// Adds up to <paramref name="max"/> finding details, appends a "truncated" line when more items exist
    /// and records the total as <see cref="CheckResult.AffectedCount"/>.
    /// </summary>
    public static void AddDetails(this CheckResult result, IReadOnlyCollection<string> items, int max = 20)
    {
        foreach (var item in items.Take(max))
        {
            result.AddFindingDetail(item);
        }

        if (items.Count > max)
        {
            result.AddFindingDetail($"... {items.Count - max} additional entries truncated");
        }

        result.AffectedCount = items.Count;
    }

    /// <summary>
    /// Finishes a result from the collected failures and warnings: pass when both are empty, otherwise fail (any failure) or
    /// warning, with the findings as details and a CVSS based risk score.
    /// </summary>
    public static CheckResult Conclude(
        this CheckResult result,
        IReadOnlyCollection<string> failures,
        IReadOnlyCollection<string> warnings,
        string passSummary,
        Func<int, int, string> findingSummary,
        int warningRisk = 45)
    {
        if (failures.Count == 0 && warnings.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.RiskScore = 0;
            result.Summary = passSummary;
            return result;
        }

        result.AddDetails(failures.Concat(warnings).ToList());
        result.Outcome = failures.Count > 0 ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = failures.Count > 0 ? CvssRisk(result.Definition, 80) : warningRisk;
        result.Summary = findingSummary(failures.Count, warnings.Count);
        return result;
    }

    /// <summary>
    /// Risk score (0-100) derived from the CVSS base score (hand written or from the risk-pack narrative);
    /// <paramref name="fallback"/> is used when no CVSS score is available.
    /// </summary>
    public static int CvssRisk(CheckDefinition definition, int fallback)
    {
        var enriched = NarrativeCatalog.Enrich(definition);
        return enriched.CvssScore > 0 ? (int)(enriched.CvssScore * 10) : fallback;
    }

    /// <summary>
    /// Returns the group name of a memberOf value: the first RDN for a distinguished name ("CN=Domain Admins,CN=Users,...")
    /// or the value itself when it is already a plain name.
    /// </summary>
    public static string GroupName(string memberOf)
    {
        if (!memberOf.StartsWith("CN=", StringComparison.OrdinalIgnoreCase))
        {
            return memberOf;
        }

        var end = 3;
        while (end < memberOf.Length)
        {
            if (memberOf[end] == '\\')
            {
                end += 2;
                continue;
            }

            if (memberOf[end] == ',')
            {
                break;
            }

            end++;
        }

        return memberOf[3..Math.Min(end, memberOf.Length)].Replace("\\,", ",");
    }

    /// <summary>
    /// A short name for a distinguished name in finding texts: "Domain root" for the naming context itself, otherwise the
    /// first RDN (for example "CN=AdminSDHolder" or "DC=corp.local" of a DNS zone).
    /// </summary>
    public static string ShortDn(string distinguishedName)
    {
        var rdns = SplitDn(distinguishedName);
        return rdns.Count > 0 && rdns.All(p => p.StartsWith("DC=", StringComparison.OrdinalIgnoreCase)) ? "Domain root" : rdns.FirstOrDefault() ?? distinguishedName;
    }

    /// <summary>Splits a distinguished name into its RDNs; an escaped comma ("OU=Sales\, EMEA") does not separate.</summary>
    public static IReadOnlyList<string> SplitDn(string distinguishedName)
    {
        var parts = new List<string>();
        var start = 0;
        for (var i = 0; i < distinguishedName.Length; i++)
        {
            if (distinguishedName[i] == '\\')
            {
                i++;
            }
            else if (distinguishedName[i] == ',')
            {
                parts.Add(distinguishedName[start..i]);
                start = i + 1;
            }
        }

        if (start < distinguishedName.Length)
        {
            parts.Add(distinguishedName[start..]);
        }

        return parts;
    }

    /// <summary>
    /// Returns the SID with its last (RID) component removed, i.e. the SID of the issuing domain.
    /// </summary>
    public static string DomainPartOfSid(string sid)
    {
        var index = sid.LastIndexOf('-');
        return index > 0 ? sid[..index] : sid;
    }
}

/// <summary>
/// Identifies privileged (Tier 0 / operator) accounts from the data available in <see cref="UserAccountInfo"/>.
/// </summary>
internal static class PrivilegedAccounts
{
    private static readonly string[] PrivilegedGroups =
    {
        "Domain Admins",
        "Enterprise Admins",
        "Schema Admins",
        "Administrators",
        "Account Operators",
        "Backup Operators",
        "Server Operators",
        "Print Operators",
        "Key Admins",
        "Enterprise Key Admins"
    };

    /// <summary>
    /// An account is treated as privileged when SDProp protects it (adminCount) or it is a direct member of a
    /// privileged group. Nested memberships are only covered through adminCount.
    /// </summary>
    public static bool IsPrivileged(UserAccountInfo account) =>
        account.IsAdminCount
        || account.GroupMembership.Any(group =>
            PrivilegedGroups.Contains(CheckHelpers.GroupName(group), StringComparer.OrdinalIgnoreCase));

    /// <summary>The accounts with both protections against stolen or delegated logons, the same table for AD-0315 and AD-0704.</summary>
    public static DetailTable ProtectionTable(IEnumerable<UserAccountInfo> accounts) => new(
        new[] { "Account", "Account type", "Privileged through", "In Protected Users", "Marked as sensitive" },
        accounts.Select(a => (IReadOnlyList<string>)new[]
        {
            a.SamAccountName,
            a.IsServiceAccount ? "Service account" : "User account",
            string.Join(", ", a.GroupMembership.Select(CheckHelpers.GroupName).Where(g => PrivilegedGroups.Contains(g, StringComparer.OrdinalIgnoreCase)).DefaultIfEmpty("adminCount")),
            a.IsProtectedUser ? "Yes" : "No",
            a.SensitiveAndNotDelegated ? "Yes" : "No"
        }).ToList())
    {
        TranslatedColumns = new HashSet<int> { 1, 3, 4 }
    };
}

/// <summary>
/// Lookup helpers for the privileged group collection.
/// </summary>
internal static class PrivilegedGroupExtensions
{
    /// <summary>The user accounts with the privileged groups they are in through other groups as well: memberOf has only the direct ones.</summary>
    public static async Task<IReadOnlyCollection<UserAccountInfo>> GetUsersWithNestedGroupsAsync(this IActiveDirectoryAdapter adapter, CancellationToken cancellationToken)
    {
        var users = await adapter.GetUserAccountsAsync(cancellationToken);
        var groups = (await adapter.GetPrivilegedGroupsAsync(cancellationToken))
            .SelectMany(g => g.EffectiveUsers.Select(u => (Group: g.Name, User: u.SamAccountName)))
            .ToLookup(m => m.User, m => m.Group, StringComparer.OrdinalIgnoreCase);
        return users
            .Select(u => (User: u, Nested: groups[u.SamAccountName].Except(u.GroupMembership.Select(CheckHelpers.GroupName), StringComparer.OrdinalIgnoreCase).ToList()))
            .Select(x => x.Nested.Count == 0 ? x.User : x.User with { GroupMembership = x.User.GroupMembership.Concat(x.Nested).ToList() })
            .ToList();
    }

    public static PrivilegedGroupInfo? Find(this IEnumerable<PrivilegedGroupInfo> groups, string name) =>
        groups.FirstOrDefault(g => string.Equals(g.Name, name, StringComparison.OrdinalIgnoreCase));

    public static IEnumerable<PrivilegedGroupInfo> Find(this IEnumerable<PrivilegedGroupInfo> groups, params string[] names) =>
        groups.Where(g => names.Contains(g.Name, StringComparer.OrdinalIgnoreCase));
}
