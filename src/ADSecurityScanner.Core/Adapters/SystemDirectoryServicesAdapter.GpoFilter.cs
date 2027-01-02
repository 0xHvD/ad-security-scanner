using System.DirectoryServices;
using System.Security.Principal;
using ADSecurityScanner.Core.Models;
using static ADSecurityScanner.Core.Models.DistinguishedName;

namespace ADSecurityScanner.Core.Adapters;

// The computers that belong to the groups the GPOs are filtered to. A GPO applies to a computer only when the computer holds the right
// "Apply group policy"; where that right is given to a group, the effective members (nested groups included) are asked from the server
// with LDAP_MATCHING_RULE_IN_CHAIN, once per group.
public sealed partial class SystemDirectoryServicesAdapter
{
    private const int MaxFilterGroupMembers = 20000;

    public Task<GpoFilterMembership> GetGpoFilterMembershipAsync(CancellationToken cancellationToken = default) =>
        Cached("GetGpoFilterMembershipAsync", CollectGpoFilterMembershipAsync, cancellationToken);

    private async Task<GpoFilterMembership> CollectGpoFilterMembershipAsync(CancellationToken cancellationToken)
    {
        var gpos = await GetGroupPolicyObjectsAsync(cancellationToken);
        return await Task.Run(() =>
        {
            try
            {
                // the principals that hold the right to apply a GPO and are neither a built-in broad group nor the administrators
                var sids = gpos.SelectMany(g => g.DirectoryPermissions)
                    .Where(p => p.Permission == GpoPermissionType.Apply && p.PrincipalSid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase))
                    .Select(p => p.PrincipalSid)
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();

                var members = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase);
                foreach (var sid in sids)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    try
                    {
                        using var principal = Bind($"<SID={sid}>");
                        principal.RefreshCache(new[] { "distinguishedName", "objectClass" });
                        var dn = principal.Properties["distinguishedName"]?.Value?.ToString();
                        var classes = ReadDirectoryEntryStrings(principal, "objectClass");
                        if (string.IsNullOrEmpty(dn))
                        {
                            continue;
                        }

                        if (classes.Contains("computer", StringComparer.OrdinalIgnoreCase))
                        {
                            members[sid] = new[] { dn };
                            continue;
                        }

                        if (!classes.Contains("group", StringComparer.OrdinalIgnoreCase))
                        {
                            continue;   // a user in the filter does not matter for computers
                        }

                        using var root = Bind(_defaultNamingContext.Value);
                        using var searcher = new DirectorySearcher(root)
                        {
                            Filter = $"(&(objectCategory=computer)(memberOf:1.2.840.113556.1.4.1941:={EscapeLdapFilterValue(dn)}))",
                            PageSize = 1000,
                            SizeLimit = 0
                        };
                        searcher.PropertiesToLoad.Add("distinguishedName");
                        var computers = new List<string>();
                        using var results = searcher.FindAll();
                        foreach (SearchResult result in results)
                        {
                            if (ReadString(result, "distinguishedName") is { Length: > 0 } computerDn)
                            {
                                computers.Add(computerDn);
                            }

                            if (computers.Count >= MaxFilterGroupMembers)
                            {
                                Warn($"The members of the security filter group {CommonName(dn)} were limited to {MaxFilterGroupMembers} computers.");
                                break;
                            }
                        }

                        members[sid] = computers;
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        // one unreadable group: GPOs that are filtered to it stay conditional (no entry for its SID)
                        Warn($"The members of the security filter group {sid} could not be read: {ex.Message}");
                    }
                }

                return new GpoFilterMembership { HasData = true, Detail = $"{members.Count} of {sids.Count} filter groups resolved.", ComputersByGroup = members };
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                Warn($"The security filter groups of the GPOs could not be resolved: {ex.Message}");
                return new GpoFilterMembership { HasData = false, Detail = ex.Message };
            }
        }, cancellationToken);
    }
}
