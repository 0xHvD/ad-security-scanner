using System.DirectoryServices;
using System.Security.AccessControl;
using System.Security.Principal;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Adapters;

// Group managed service accounts and delegated managed service accounts (Windows Server 2025). A gMSA that sits in a privileged group makes
// every host that may retrieve its password a Tier 0 system; a delegated account that took over a privileged account (the BadSuccessor
// technique) inherits that account's rights.
public sealed partial class SystemDirectoryServicesAdapter
{
    private const int MaxManagedAccounts = 2000;

    /// <summary>Groups whose members are administrators of the directory or of every domain controller.</summary>
    private static readonly HashSet<string> PrivilegedGroupNameSet = new(StringComparer.OrdinalIgnoreCase)
    {
        "Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators", "Account Operators", "Backup Operators", "Server Operators",
        "Print Operators", "DnsAdmins", "Group Policy Creator Owners", "Key Admins", "Enterprise Key Admins", "Replicator", "Cryptographic Operators"
    };

    public Task<ManagedServiceAccountScan> GetManagedServiceAccountsAsync(CancellationToken cancellationToken = default) =>
        Cached("GetManagedServiceAccountsAsync", CollectManagedServiceAccountsAsync, cancellationToken);

    private Task<ManagedServiceAccountScan> CollectManagedServiceAccountsAsync(CancellationToken cancellationToken)
    {
        return Task.Run(() =>
        {
            try
            {
                var groupNames = WellKnownGroupNames;
                var accounts = new List<ManagedServiceAccountInfo>();
                var privilegedByDn = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase);

                IReadOnlyList<string> PrivilegedGroupsOf(IEnumerable<string> memberOf) =>
                    memberOf.Select(dn => groupNames.TryGetValue(dn, out var known) ? known : CommonName(dn))
                        .Where(PrivilegedGroupNameSet.Contains).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

                using var domainEntry = Bind(_defaultNamingContext.Value);
                using var searcher = new DirectorySearcher(domainEntry)
                {
                    Filter = "(|(objectClass=msDS-GroupManagedServiceAccount)(objectClass=msDS-DelegatedManagedServiceAccount))",
                    PageSize = 500,
                    SearchScope = System.DirectoryServices.SearchScope.Subtree
                };
                foreach (var attribute in new[]
                         {
                             "sAMAccountName", "distinguishedName", "objectClass", "userAccountControl", "memberOf", "msDS-GroupMSAMembership",
                             "msDS-ManagedAccountPrecededByLink", "msDS-DelegatedMSAState"
                         })
                {
                    searcher.PropertiesToLoad.Add(attribute);
                }

                var results = new List<SearchResult>();
                using (var found = searcher.FindAll())
                {
                    foreach (SearchResult result in found)
                    {
                        results.Add(result);
                        if (results.Count >= MaxManagedAccounts)
                        {
                            Warn($"The managed service account collection stopped at {MaxManagedAccounts} accounts.");
                            break;
                        }
                    }

                    foreach (var result in results)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        var dn = ReadString(result, "distinguishedName") ?? string.Empty;
                        var delegated = ReadStringCollection(result, "objectClass").Contains("msDS-DelegatedManagedServiceAccount", StringComparer.OrdinalIgnoreCase);
                        var readers = new List<ManagedPasswordReader>();
                        var readersCollected = false;
                        if (ReadProperty(result, "msDS-GroupMSAMembership") is byte[] descriptor)
                        {
                            try
                            {
                                var security = new RawSecurityDescriptor(descriptor, 0);
                                foreach (var ace in security.DiscretionaryAcl?.OfType<CommonAce>() ?? Enumerable.Empty<CommonAce>())
                                {
                                    if (ace.AceType == AceType.AccessAllowed)
                                    {
                                        readers.Add(new ManagedPasswordReader(ResolveName(ace.SecurityIdentifier), ace.SecurityIdentifier.Value));
                                    }
                                }

                                readersCollected = true;
                            }
                            catch (ArgumentException ex)
                            {
                                Console.Error.WriteLine($"[SystemDirectoryServicesAdapter] msDS-GroupMSAMembership of '{dn}' skipped: {ex.Message}");
                            }
                        }

                        var preceded = ReadString(result, "msDS-ManagedAccountPrecededByLink");
                        string? precededDn = null;
                        if (!string.IsNullOrWhiteSpace(preceded))
                        {
                            // DN-Binary value ("B:8:00000000:CN=...") or a plain DN
                            var start = preceded.IndexOf("CN=", StringComparison.OrdinalIgnoreCase);
                            precededDn = start >= 0 ? preceded[start..] : preceded;
                        }

                        accounts.Add(new ManagedServiceAccountInfo
                        {
                            Name = ReadString(result, "sAMAccountName") ?? CommonName(dn),
                            Kind = delegated ? ManagedServiceAccountKind.Delegated : ManagedServiceAccountKind.Group,
                            DistinguishedName = dn,
                            Enabled = (ReadInt(result, "userAccountControl") & AccountDisableFlag) == 0,
                            PrivilegedGroups = PrivilegedGroupsOf(ReadStringCollection(result, "memberOf")),
                            PasswordReaders = readers,
                            PasswordReadersCollected = readersCollected,
                            PrecededByDn = precededDn,
                            PredecessorPrivilegedGroups = precededDn is null ? Array.Empty<string>() : PredecessorGroups(precededDn, PrivilegedGroupsOf, privilegedByDn),
                            MigrationState = result.Properties.Contains("msDS-DelegatedMSAState") && result.Properties["msDS-DelegatedMSAState"].Count > 0
                                ? Convert.ToInt32(result.Properties["msDS-DelegatedMSAState"][0])
                                : null
                        });
                    }
                }

                return new ManagedServiceAccountScan { HasData = true, Detail = $"{accounts.Count} managed service accounts.", Accounts = accounts };
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                Warn($"The managed service accounts could not be collected: {ex.Message}");
                return new ManagedServiceAccountScan { HasData = false, Detail = ex.Message };
            }
        }, cancellationToken);
    }

    /// <summary>Direct privileged group memberships of the account a delegated managed service account took over.</summary>
    private IReadOnlyList<string> PredecessorGroups(string predecessorDn, Func<IEnumerable<string>, IReadOnlyList<string>> privilegedGroupsOf,
        Dictionary<string, IReadOnlyList<string>> cache)
    {
        if (cache.TryGetValue(predecessorDn, out var known))
        {
            return known;
        }

        IReadOnlyList<string> groups = Array.Empty<string>();
        try
        {
            using var entry = Bind(predecessorDn);
            entry.RefreshCache(new[] { "memberOf", "adminCount" });
            groups = privilegedGroupsOf(ReadDirectoryEntryStrings(entry, "memberOf"));
            if (groups.Count == 0 && ReadInt(entry, "adminCount") > 0)
            {
                groups = new[] { "protected by AdminSDHolder (adminCount)" };
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Console.Error.WriteLine($"[SystemDirectoryServicesAdapter] Predecessor '{predecessorDn}' not readable: {ex.Message}");
        }

        cache[predecessorDn] = groups;
        return groups;
    }
}
