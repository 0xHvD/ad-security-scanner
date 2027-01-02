using System.DirectoryServices;
using System.DirectoryServices.ActiveDirectory;
using System.DirectoryServices.Protocols;
using System.Globalization;
using System.Linq;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Adapters.Helpers;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;
using static ADSecurityScanner.Core.Models.DistinguishedName;

namespace ADSecurityScanner.Core.Adapters;

/// <summary>
/// Production-grade adapter backed by System.DirectoryServices and LDAP calls.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed partial class SystemDirectoryServicesAdapter : IActiveDirectoryAdapter
{
    private const int AccountDisableFlag = 0x0002;
    private const int SmartCardRequiredFlag = 0x40000;
    private const int UseDesKeyOnlyFlag = 0x200000;
    private const int PasswordNeverExpiresFlag = 0x10000;
    private const int PasswordNotRequiredFlag = 0x0020;
    private const int DontRequirePreauthFlag = 0x00400000;
    private const int EncryptedTextPasswordAllowedFlag = 0x00000080;
    private const int TrustedForDelegationFlag = 0x00080000;
    private const int TrustedToAuthForDelegationFlag = 0x01000000;
    private const int SensitiveAndNotDelegatedFlag = 0x00100000; // UF_NOT_DELEGATED (0x1000 is UF_WORKSTATION_TRUST_ACCOUNT)
    private const int ServerTrustAccountFlag = 0x00002000;
    private const int PartialSecretsAccountFlag = 0x04000000;

    private readonly string? _domain;
    private readonly Lazy<string> _defaultNamingContext;
    private readonly Lazy<string> _configurationNamingContext;

    private readonly Dictionary<string, Task> _collected = new();
    private readonly System.Collections.Concurrent.ConcurrentQueue<string> _warnings = new();

    /// <summary>
    /// Problems of the collection that do not fail a collector as a whole (unreadable items, lists that were cut off); the report
    /// shows them so that a reader knows which "no finding" results rest on incomplete data.
    /// </summary>
    public IReadOnlyCollection<string> CollectionWarnings => _warnings.Distinct(StringComparer.Ordinal).ToList();

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, bool> _brokenOff = new();
    private int _incompleteReads;

    public int IncompleteReads => Volatile.Read(ref _incompleteReads);

    /// <summary>Warns and marks a cached collection (by its key) as broken off: what was read so far is still returned.</summary>
    private void WarnBrokenOff(string key, string message)
    {
        _brokenOff[key] = true;
        Warn(message);
    }

    private void Warn(string message)
    {
        _warnings.Enqueue(message);
        Console.Error.WriteLine($"[SystemDirectoryServicesAdapter] {message}");
    }

    /// <summary>A problem that the report must name, unless the object does not exist: then nothing was lost (for example Key Admins before Windows Server 2016).</summary>
    private void WarnUnlessMissing(Exception ex, string message)
    {
        if (ex is System.Runtime.InteropServices.COMException { ErrorCode: unchecked((int)0x80072030) })   // ERROR_DS_NO_SUCH_OBJECT
        {
            Console.Error.WriteLine($"[SystemDirectoryServicesAdapter] {message}");
            return;
        }

        Warn(message);
    }

    /// <summary>
    /// Collections that several checks need (users, ACLs, groups, domain controllers) run once per assessment; later callers share
    /// the result of the first. The collection itself does not take the token of the first caller (a cancelled caller must not
    /// leave a cancelled or half-filled result for the others); a caller stops waiting when its own token is cancelled. A failed
    /// collection is not kept, the next caller tries again.
    /// </summary>
    private async Task<T> Cached<T>(string key, Func<CancellationToken, Task<T>> collect, CancellationToken cancellationToken)
    {
        Task<T> task;
        lock (_collected)
        {
            if (_collected.TryGetValue(key, out var existing) && !existing.IsFaulted && !existing.IsCanceled)
            {
                task = (Task<T>)existing;
            }
            else
            {
                _collected[key] = task = collect(CancellationToken.None);
            }
        }

        var collected = await task.WaitAsync(cancellationToken);
        if (_brokenOff.ContainsKey(key))
        {
            Interlocked.Increment(ref _incompleteReads);
        }

        return collected;
    }

    private readonly bool _passive;

    public SystemDirectoryServicesAdapter(string? domain, bool passive = false)
    {
        _domain = domain;
        _passive = passive;
        // a failed RootDSE read must not be remembered for the rest of the run
        _defaultNamingContext = new Lazy<string>(() => ReadNamingContext("defaultNamingContext"), LazyThreadSafetyMode.PublicationOnly);
        _configurationNamingContext = new Lazy<string>(() => ReadNamingContext("configurationNamingContext"), LazyThreadSafetyMode.PublicationOnly);
        _policySettings = new Lazy<Task<PolicySettingsSnapshot>>(LoadPolicySettingsAsync);
        _gpoEntries = new Lazy<IReadOnlyList<GpoEntry>>(() => GpoEntry.ReadAll(Bind, _defaultNamingContext.Value), LazyThreadSafetyMode.PublicationOnly);
    }

    /// <summary>The GPO objects of the directory, read once for the four collectors that work on the GPOs.</summary>
    private readonly Lazy<IReadOnlyList<GpoEntry>> _gpoEntries;

    public Task<IReadOnlyCollection<DomainControllerReplicationStatus>> GetDomainControllerReplicationStatusAsync(CancellationToken cancellationToken = default) =>
        Cached("GetDomainControllerReplicationStatusAsync", CollectDomainControllerReplicationStatusAsync, cancellationToken);

    private async Task<IReadOnlyCollection<DomainControllerReplicationStatus>> CollectDomainControllerReplicationStatusAsync(CancellationToken cancellationToken)
    {
        var statuses = new List<DomainControllerReplicationStatus>();
        try
        {
            using var domain = await Task.Run(GetDomainContext, cancellationToken);
            var controllers = await Task.Run(() => domain.DomainControllers.Cast<DomainController>().ToList(), cancellationToken);

            // every query is an RPC call to another server: one that does not answer must not hold up the rest
            statuses = await LimitedParallel.SelectAsync(controllers, dc => Task.Run(() => ReadReplicationStatus(dc), cancellationToken), MaxParallelProbes, cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // a failed enumeration is not a replication problem: no domain controllers means "not assessed"
            Warn($"Domain controllers could not be enumerated, replication was not assessed: {ex.Message}");
        }

        if (statuses.Count == 0)
        {
            Warn("No domain controller was returned by System.DirectoryServices; replication was not assessed.");
        }

        return statuses;
    }

    private static DomainControllerReplicationStatus ReadReplicationStatus(DomainController controller)
    {
        using var dc = controller;
        try
        {
            // the inbound replication partners report the result of their last synchronisation
            var failures = new List<string>();
            foreach (ReplicationNeighbor neighbor in dc.GetAllReplicationNeighbors())
            {
                if (neighbor.LastSyncResult != 0 || neighbor.ConsecutiveFailureCount > 0)
                {
                    failures.Add($"{neighbor.PartitionName} from {neighbor.SourceServer}: result {neighbor.LastSyncResult} ({neighbor.LastSyncMessage?.Trim()}), consecutive failures: {neighbor.ConsecutiveFailureCount}");
                }
            }

            return new DomainControllerReplicationStatus(dc.Name, failures.Count > 0,
                failures.Count == 0 ? null : string.Join("; ", failures.Take(3)) + (failures.Count > 3 ? $"; {failures.Count - 3} more" : string.Empty));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // missing rights or a controller that does not answer say nothing about the replication itself
            return new DomainControllerReplicationStatus(dc.Name, false, $"The replication state of the controller could not be read: {ex.Message}") { IsKnown = false };
        }
    }

    /// <summary>The DNS names of the domain controllers (the short name when there is none), read over LDAP without a connection to each server.</summary>
    private async Task<IReadOnlyList<string>> GetDomainControllerNamesAsync(CancellationToken cancellationToken) =>
        (await GetDomainControllersAsync(cancellationToken)).Select(HostName).Where(name => name.Length > 0).ToList();

    private static string HostName(DomainControllerInfo controller) =>
        string.IsNullOrWhiteSpace(controller.DnsHostName) ? controller.Name : controller.DnsHostName;

    public Task<IReadOnlyCollection<GroupPolicyObject>> GetGroupPolicyObjectsAsync(CancellationToken cancellationToken = default) =>
        Cached("GetGroupPolicyObjectsAsync", CollectGroupPolicyObjectsAsync, cancellationToken);

    private Task<IReadOnlyCollection<GroupPolicyObject>> CollectGroupPolicyObjectsAsync(CancellationToken cancellationToken)
    {
        return Task.Run(() =>
        {
            try
            {
                return new GpoEnumerator(_domain, Warn).EnumerateGroupPolicies(_defaultNamingContext.Value, _gpoEntries.Value);
            }
            catch (Exception ex)
            {
                Warn($"Group Policy objects could not be enumerated: {ex.Message}");
                return (IReadOnlyCollection<GroupPolicyObject>)Array.Empty<GroupPolicyObject>();
            }
        }, cancellationToken);
    }

    public Task<IReadOnlyCollection<DomainControllerBackupStatus>> GetDomainControllerBackupsAsync(CancellationToken cancellationToken = default) =>
        Cached("GetDomainControllerBackupsAsync", CollectDomainControllerBackupsAsync, cancellationToken);

    /// <summary>
    /// The directory holds the time of the last backup of the domain and the controller that made it, not one time per controller. An old backup
    /// therefore is known for every controller, a current one only for the controller that made it. Read over LDAP, also in passive mode.
    /// </summary>
    private async Task<IReadOnlyCollection<DomainControllerBackupStatus>> CollectDomainControllerBackupsAsync(CancellationToken cancellationToken)
    {
        (DateTimeOffset Time, string Controller)? last = null;
        try
        {
            last = await Task.Run(() =>
            {
                using var root = Bind(_defaultNamingContext.Value);
                root.RefreshCache(new[] { "msDS-ReplAttributeMetaData" });
                return BackupMetadata.LastBackup(ReadDirectoryEntryStrings(root, "msDS-ReplAttributeMetaData").ToList());
            }, cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Warn($"The time of the last backup could not be read: {ex.Message}");
        }

        return DomainControllerBackupStatus.FromLastBackup(await GetDomainControllersAsync(cancellationToken), last, DateTimeOffset.UtcNow);
    }

    public Task<IReadOnlyCollection<ActiveDirectorySiteInfo>> GetActiveDirectorySitesAsync(CancellationToken cancellationToken = default) =>
        Cached("GetActiveDirectorySitesAsync", CollectActiveDirectorySitesAsync, cancellationToken);

    private Task<IReadOnlyCollection<ActiveDirectorySiteInfo>> CollectActiveDirectorySitesAsync(CancellationToken cancellationToken)
    {
        return Task.Run(() =>
        {
            try
            {
                var enumerator = new SiteTopologyEnumerator(
                    _configurationNamingContext.Value, Bind, Warn);

                return enumerator.EnumerateSites();
            }
            catch (Exception ex)
            {
                Warn($"Sites could not be enumerated: {ex.Message}");
                return (IReadOnlyCollection<ActiveDirectorySiteInfo>)Array.Empty<ActiveDirectorySiteInfo>();
            }
        }, cancellationToken);
    }

    public Task<IReadOnlyCollection<DomainTrustInfo>> GetDomainTrustsAsync(CancellationToken cancellationToken = default) =>
        Cached("GetDomainTrustsAsync", CollectDomainTrustsAsync, cancellationToken);

    private Task<IReadOnlyCollection<DomainTrustInfo>> CollectDomainTrustsAsync(CancellationToken cancellationToken)
    {
        return Task.Run(() =>
        {
            try
            {
                // trustedDomain objects carry the raw trustAttributes (SID filtering, selective authentication, TGT delegation)
                // that the .NET trust API does not expose; without them the trust checks would have to guess
                return EnumerateTrustsViaLdap(cancellationToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // "no trusts" and "trusts could not be read" must not look alike: the trust checks would report a clean domain
                throw new InvalidOperationException($"The trusts of the domain could not be read: {ex.Message}", ex);
            }
        }, cancellationToken);
    }

    private IReadOnlyCollection<DomainTrustInfo> EnumerateTrustsViaLdap(CancellationToken cancellationToken)
    {
        var trusts = new List<DomainTrustInfo>();

        using var entry = Bind($"CN=System,{_defaultNamingContext.Value}");
        using var searcher = new DirectorySearcher(entry)
        {
            Filter = "(objectClass=trustedDomain)",
            SearchScope = System.DirectoryServices.SearchScope.OneLevel,
            PageSize = 1000
        };

        foreach (var attribute in new[]
                 {
                     "trustPartner", "trustAttributes", "trustDirection", "trustType",
                     "whenCreated", "whenChanged", "msDS-SupportedEncryptionTypes"
                 })
        {
            searcher.PropertiesToLoad.Add(attribute);
        }

        using var results = searcher.FindAll();
        foreach (SearchResult result in results)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var partner = ReadString(result, "trustPartner");
            if (string.IsNullOrWhiteSpace(partner))
            {
                continue;
            }

            trusts.Add(new DomainTrustInfo(
                TargetName: partner.ToLowerInvariant(),
                Direction: (Models.TrustDirection)ReadInt(result, "trustDirection"),
                Type: (Models.TrustType)ReadInt(result, "trustType"),
                Attributes: (Models.TrustAttributes)ReadInt(result, "trustAttributes"),
                WhenCreated: ReadDirectoryDate(result, "whenCreated"),
                WhenChanged: ReadDirectoryDate(result, "whenChanged"))
            {
                SupportedEncryptionTypes = ReadInt(result, "msDS-SupportedEncryptionTypes")
            });
        }

        return trusts;
    }

    public Task<DomainInfo> GetDomainInfoAsync(CancellationToken cancellationToken = default) =>
        Cached("GetDomainInfoAsync", CollectDomainInfoAsync, cancellationToken);

    private Task<DomainInfo> CollectDomainInfoAsync(CancellationToken cancellationToken)
    {
        return Task.Run(() =>
        {
            try
            {
                return CollectDomainInfo(cancellationToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                Warn($"Domain information could not be collected: {ex.Message}");
                return new DomainInfo { HasData = false, DomainName = _domain ?? string.Empty };
            }
        }, cancellationToken);
    }

    private DomainInfo CollectDomainInfo(CancellationToken cancellationToken)
    {
        var domainNc = _defaultNamingContext.Value;
        var configNc = _configurationNamingContext.Value;

        int domainLevel;
        int forestLevel;
        using (var root = Bind("RootDSE"))
        {
            root.RefreshCache(new[] { "domainFunctionality", "forestFunctionality" });
            domainLevel = ReadInt(root, "domainFunctionality");
            forestLevel = ReadInt(root, "forestFunctionality");
        }

        string domainSid = string.Empty;
        DateTimeOffset? domainCreated = null;
        var machineAccountQuota = 10;
        using (var domainEntry = Bind(domainNc))
        {
            domainEntry.RefreshCache(new[] { "objectSid", "ms-DS-MachineAccountQuota", "whenCreated" });
            if (domainEntry.Properties["whenCreated"]?.Value is DateTime created)
            {
                domainCreated = new DateTimeOffset(DateTime.SpecifyKind(created, DateTimeKind.Utc));
            }

            if (domainEntry.Properties["objectSid"]?.Value is byte[] sidBytes)
            {
                domainSid = new SecurityIdentifier(sidBytes, 0).Value;
            }

            if (domainEntry.Properties["ms-DS-MachineAccountQuota"]?.Value is not null)
            {
                machineAccountQuota = ReadInt(domainEntry, "ms-DS-MachineAccountQuota");
            }
        }

        cancellationToken.ThrowIfCancellationRequested();

        var unreadable = new List<string>();
        var domainName = domainNc.Replace("DC=", string.Empty, StringComparison.OrdinalIgnoreCase).Replace(",", ".");
        var forestName = domainName;
        var forestDomains = new List<string>();
        try
        {
            using var domain = GetDomainContext();
            domainName = domain.Name;
            using var forest = domain.Forest;
            forestName = forest.Name;
            foreach (Domain forestDomain in forest.Domains)
            {
                using (forestDomain)
                {
                    forestDomains.Add(forestDomain.Name);
                }
            }
        }
        catch (Exception ex)
        {
            Warn($"Unable to resolve domain/forest names: {ex.Message}");
        }

        var netBiosName = string.Empty;
        try
        {
            using var partitions = Bind($"CN=Partitions,{configNc}");
            using var crossRefSearcher = new DirectorySearcher(partitions)
            {
                Filter = $"(&(objectClass=crossRef)(nCName={EscapeLdapFilterValue(domainNc)})(nETBIOSName=*))",
                SearchScope = System.DirectoryServices.SearchScope.OneLevel
            };
            crossRefSearcher.PropertiesToLoad.Add("nETBIOSName");
            var crossRef = crossRefSearcher.FindOne();
            netBiosName = crossRef is null ? string.Empty : ReadString(crossRef, "nETBIOSName") ?? string.Empty;
        }
        catch (Exception ex)
        {
            Warn($"Unable to read the NetBIOS domain name: {ex.Message}");
        }

        // krbtgt password age
        DateTimeOffset? krbtgtLastSet = null;
        try
        {
            using var domainEntry = Bind(domainNc);
            using var searcher = new DirectorySearcher(domainEntry)
            {
                Filter = "(&(objectCategory=person)(objectClass=user)(sAMAccountName=krbtgt))",
                SearchScope = System.DirectoryServices.SearchScope.Subtree
            };
            searcher.PropertiesToLoad.Add("pwdLastSet");
            var krbtgt = searcher.FindOne();
            if (krbtgt is not null)
            {
                krbtgtLastSet = ConvertToDateTime(ReadProperty(krbtgt, "pwdLastSet"));
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            unreadable.Add(DomainInfoParts.Krbtgt);
            Warn($"The krbtgt account could not be read: {ex.Message}");
        }

        // built-in Guest account (RID 501), also found when renamed
        var guestEnabled = false;
        if (!string.IsNullOrEmpty(domainSid))
        {
            try
            {
                using var guest = Bind($"<SID={domainSid}-501>");
                guest.RefreshCache(new[] { "userAccountControl" });
                var uac = ReadInt(guest, "userAccountControl");
                // uac == 0 happens on DC-local objects and must not be treated as enabled
                guestEnabled = uac != 0 && (uac & AccountDisableFlag) == 0;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                unreadable.Add(DomainInfoParts.Guest);
                Warn($"The Guest account could not be read: {ex.Message}");
            }
        }

        // built-in Administrator (RID 500), also found when renamed
        var administratorName = string.Empty;
        var administratorEnabled = true;
        DateTimeOffset? administratorLastLogon = null;
        DateTimeOffset? administratorPasswordLastSet = null;
        if (!string.IsNullOrEmpty(domainSid))
        {
            try
            {
                using var administrator = Bind($"<SID={domainSid}-500>");
                administrator.RefreshCache(new[] { "sAMAccountName", "userAccountControl", "lastLogonTimestamp", "pwdLastSet" });
                administratorName = administrator.Properties["sAMAccountName"]?.Value?.ToString() ?? string.Empty;
                administratorEnabled = (ReadInt(administrator, "userAccountControl") & AccountDisableFlag) == 0;
                administratorLastLogon = ConvertToDateTime(administrator.Properties["lastLogonTimestamp"]?.Value);
                administratorPasswordLastSet = ConvertToDateTime(administrator.Properties["pwdLastSet"]?.Value);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                unreadable.Add(DomainInfoParts.Administrator);
                Warn($"The built-in Administrator could not be read: {ex.Message}");
            }
        }

        // default containers for new computers and users (wellKnownObjects: "B:32:<guid>:<dn>")
        string? defaultComputers = null;
        string? defaultUsers = null;
        try
        {
            using var domainEntry = Bind(domainNc);
            using var searcher = new DirectorySearcher(domainEntry) { Filter = "(objectClass=*)", SearchScope = System.DirectoryServices.SearchScope.Base };
            searcher.PropertiesToLoad.Add("wellKnownObjects");
            var found = searcher.FindOne();
            foreach (var value in found is null ? Array.Empty<string>() : ReadStringCollection(found, "wellKnownObjects"))
            {
                var parts = value.Split(':', 4);
                if (parts.Length != 4)
                {
                    continue;
                }

                if (parts[2].Equals("AA312825768811D1ADED00C04FD8D5CD", StringComparison.OrdinalIgnoreCase))
                {
                    defaultComputers = parts[3];
                }
                else if (parts[2].Equals("A9D1CA15768811D1ADED00C04FD8D5CD", StringComparison.OrdinalIgnoreCase))
                {
                    defaultUsers = parts[3];
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            unreadable.Add(DomainInfoParts.DefaultContainers);
            Warn($"The default containers could not be read: {ex.Message}");
        }

        // Recycle Bin feature
        var recycleBin = false;
        try
        {
            using var partitions = Bind($"CN=Partitions,{configNc}");
            partitions.RefreshCache(new[] { "msDS-EnabledFeature" });
            var features = partitions.Properties["msDS-EnabledFeature"];
            if (features is not null)
            {
                foreach (var feature in features)
                {
                    if (feature?.ToString()?.StartsWith("CN=Recycle Bin Feature,", StringComparison.OrdinalIgnoreCase) == true)
                    {
                        recycleBin = true;
                        break;
                    }
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            unreadable.Add(DomainInfoParts.RecycleBin);
            Warn($"The enabled optional features could not be read: {ex.Message}");
        }

        // Schema Admins (RID 518 of the forest root domain); the root SID also serves the ACL checks
        var schemaAdmins = new List<string>();
        var schemaAdminsNested = new List<string>();
        var forestRootSid = string.Empty;
        try
        {
            using var rootDse = Bind("RootDSE");
            rootDse.RefreshCache(new[] { "rootDomainNamingContext" });
            var rootNc = rootDse.Properties["rootDomainNamingContext"]?.Value?.ToString();
            if (!string.IsNullOrWhiteSpace(rootNc))
            {
                forestRootSid = ReadObjectSid(rootNc);
                using var group = Bind($"<SID={forestRootSid}-518>");
                group.RefreshCache(new[] { "member" });
                var directDns = ReadMembers(group).ToList();
                schemaAdmins.AddRange(directDns.Select(CommonName));

                // members that belong to the group only through nested groups: the server resolves the chain
                // (LDAP_MATCHING_RULE_IN_CHAIN); an unreadable chain leaves the direct members standing and is reported
                try
                {
                    var groupDn = group.Properties["distinguishedName"]?.Value?.ToString();
                    if (!string.IsNullOrEmpty(groupDn))
                    {
                        using var rootEntry = Bind(rootNc);
                        using var chain = new DirectorySearcher(rootEntry)
                        {
                            Filter = $"(memberOf:1.2.840.113556.1.4.1941:={EscapeLdapFilterValue(groupDn)})",
                            PageSize = 1000
                        };
                        chain.PropertiesToLoad.Add("distinguishedName");
                        var direct = new HashSet<string>(directDns, StringComparer.OrdinalIgnoreCase);
                        using var chainResults = chain.FindAll();
                        foreach (SearchResult result in chainResults)
                        {
                            var memberDn = ReadString(result, "distinguishedName");
                            if (!string.IsNullOrWhiteSpace(memberDn) && !direct.Contains(memberDn))
                            {
                                schemaAdminsNested.Add(CommonName(memberDn));
                            }
                        }
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    Warn($"The nested members of Schema Admins could not be resolved: {ex.Message}");
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            unreadable.Add(DomainInfoParts.SchemaAdmins);
            Warn($"Schema Admins could not be read: {ex.Message}");
        }

        // Pre-Windows 2000 Compatible Access (S-1-5-32-554)
        var preWinMembers = new List<string>();
        var preWinAnonymous = false;
        var preWinAuthenticatedUsers = false;
        try
        {
            using var preWin = Bind("<SID=S-1-5-32-554>");
            preWin.RefreshCache(new[] { "member" });
            foreach (var member in ReadMembers(preWin))
            {
                // foreign security principals are named after their SID: S-1-5-7 anonymous, S-1-1-0 everyone, S-1-5-11 authenticated users
                var rdn = CommonName(member);
                if (rdn is "S-1-5-7" or "S-1-1-0")
                {
                    preWinAnonymous = true;
                    continue;
                }

                if (rdn == "S-1-5-11")
                {
                    preWinAuthenticatedUsers = true;
                    continue;
                }

                preWinMembers.Add(rdn);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            unreadable.Add(DomainInfoParts.PreWindows2000);
            Warn($"Pre-Windows 2000 Compatible Access could not be read: {ex.Message}");
        }

        string? dsHeuristics = null;
        var tombstoneLifetime = 0;
        try
        {
            using var directoryService = Bind($"CN=Directory Service,CN=Windows NT,CN=Services,{configNc}");
            directoryService.RefreshCache(new[] { "dSHeuristics" });
            dsHeuristics = directoryService.Properties["dSHeuristics"]?.Value?.ToString();
            directoryService.RefreshCache(new[] { "tombstoneLifetime" });
            // the attribute is not set in forests that still run with the legacy default of 60 days
            tombstoneLifetime = directoryService.Properties["tombstoneLifetime"]?.Value is int days && days > 0 ? days : 60;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            unreadable.Add(DomainInfoParts.DsHeuristics);
            Warn($"dSHeuristics could not be read: {ex.Message}");
        }

        var schemaVersion = 0;
        var lapsInstalled = false;
        var schemaGuids = new Dictionary<string, Guid>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var schema = Bind($"CN=Schema,{configNc}");
            schema.RefreshCache(new[] { "objectVersion" });
            schemaVersion = ReadInt(schema, "objectVersion");

            // the schema GUID is what an access control entry carries as its object type
            var wanted = string.Concat(SchemaObjects.Tracked.Select(n => $"(lDAPDisplayName={EscapeLdapFilterValue(n)})"));
            using var schemaSearcher = new DirectorySearcher(schema)
            {
                Filter = $"(&(|(objectClass=attributeSchema)(objectClass=classSchema))(|{wanted}))",
                SearchScope = System.DirectoryServices.SearchScope.OneLevel
            };
            schemaSearcher.PropertiesToLoad.Add("lDAPDisplayName");
            schemaSearcher.PropertiesToLoad.Add("schemaIDGUID");
            using var schemaResults = schemaSearcher.FindAll();
            foreach (SearchResult result in schemaResults)
            {
                if (ReadString(result, "lDAPDisplayName") is { Length: > 0 } schemaName && ReadProperty(result, "schemaIDGUID") is byte[] { Length: 16 } guid)
                {
                    schemaGuids[schemaName] = new Guid(guid);
                }
            }

            lapsInstalled = SchemaObjects.LapsAttributes.Any(schemaGuids.ContainsKey);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            unreadable.Add(DomainInfoParts.Schema);
            Warn($"The schema could not be inspected: {ex.Message}");
        }

        return new DomainInfo
        {
            HasData = true,
            DomainName = domainName,
            NetBiosName = netBiosName,
            CreatedAt = domainCreated,
            ForestName = forestName,
            ForestDomains = forestDomains,
            DomainSid = domainSid,
            ForestRootSid = forestRootSid,
            DomainFunctionalLevel = domainLevel,
            ForestFunctionalLevel = forestLevel,
            SchemaVersion = schemaVersion,
            KrbtgtPasswordLastSet = krbtgtLastSet,
            GuestAccountEnabled = guestEnabled,
            AdministratorName = administratorName,
            AdministratorEnabled = administratorEnabled,
            AdministratorLastLogon = administratorLastLogon,
            AdministratorPasswordLastSet = administratorPasswordLastSet,
            DefaultComputersContainer = defaultComputers,
            DefaultUsersContainer = defaultUsers,
            MachineAccountQuota = machineAccountQuota,
            RecycleBinEnabled = recycleBin,
            SchemaAdminMembers = schemaAdmins,
            SchemaAdminNestedMembers = schemaAdminsNested,
            PreWindows2000NonDefaultMembers = preWinMembers,
            PreWindows2000AnonymousAccess = preWinAnonymous,
            PreWindows2000AuthenticatedUsers = preWinAuthenticatedUsers,
            DsHeuristics = dsHeuristics,
            TombstoneLifetimeDays = tombstoneLifetime,
            LapsSchemaInstalled = lapsInstalled,
            SchemaGuids = schemaGuids,
            UnreadableParts = unreadable
        };
    }

    public Task<IReadOnlyCollection<ComputerAccountInfo>> GetComputerAccountsAsync(CancellationToken cancellationToken = default) =>
        Cached("GetComputerAccountsAsync", CollectComputerAccountsAsync, cancellationToken);

    private Task<IReadOnlyCollection<ComputerAccountInfo>> CollectComputerAccountsAsync(CancellationToken cancellationToken)
    {
        return Task.Run(() =>
        {
            var computers = new List<ComputerAccountInfo>();
            try
            {
                using var entry = Bind(_defaultNamingContext.Value);
                using var searcher = new DirectorySearcher(entry)
                {
                    Filter = "(objectCategory=computer)",
                    PageSize = 1000
                };

                foreach (var attribute in new[]
                         {
                             "name", "operatingSystem", "userAccountControl", "lastLogonTimestamp", "pwdLastSet",
                             "msDS-SupportedEncryptionTypes", "sIDHistory",
                             "ms-Mcs-AdmPwdExpirationTime", "msLAPS-PasswordExpirationTime", "dNSHostName", "servicePrincipalName",
                             "msDS-AllowedToDelegateTo", "msDS-AllowedToActOnBehalfOfOtherIdentity", "primaryGroupID",
                             "whenCreated", "distinguishedName", "operatingSystemVersion", "objectSid"
                         })
                {
                    searcher.PropertiesToLoad.Add(attribute);
                }

                using var results = searcher.FindAll();
                foreach (SearchResult result in results)
                {
                    cancellationToken.ThrowIfCancellationRequested();

                    var name = ReadString(result, "name");
                    if (string.IsNullOrWhiteSpace(name))
                    {
                        continue;
                    }

                    var uac = ReadInt(result, "userAccountControl");
                    computers.Add(new ComputerAccountInfo
                    {
                        Name = name,
                        OperatingSystem = ReadString(result, "operatingSystem"),
                        Enabled = (uac & AccountDisableFlag) == 0,
                        AccessDenied = result.Properties["userAccountControl"].Count == 0,
                        IsDomainController = (uac & (ServerTrustAccountFlag | PartialSecretsAccountFlag)) != 0,
                        LastLogon = ConvertToDateTime(ReadProperty(result, "lastLogonTimestamp")),
                        PasswordLastSet = ConvertToDateTime(ReadProperty(result, "pwdLastSet")),
                        TrustedForDelegation = (uac & TrustedForDelegationFlag) == TrustedForDelegationFlag,
                        TrustedToAuthForDelegation = (uac & TrustedToAuthForDelegationFlag) == TrustedToAuthForDelegationFlag,
                        SupportedEncryptionTypes = ReadInt(result, "msDS-SupportedEncryptionTypes"),
                        HasLapsPassword = result.Properties["ms-Mcs-AdmPwdExpirationTime"].Count > 0
                                          || result.Properties["msLAPS-PasswordExpirationTime"].Count > 0,
                        SidHistory = ReadSidCollection(result, "sIDHistory"),
                        DnsHostName = ReadString(result, "dNSHostName"),
                        ServicePrincipalNames = ReadStringCollection(result, "servicePrincipalName"),
                        DelegationTargets = ReadStringCollection(result, "msDS-AllowedToDelegateTo"),
                        HasResourceBasedDelegation = result.Properties["msDS-AllowedToActOnBehalfOfOtherIdentity"].Count > 0,
                        PrimaryGroupId = ReadInt(result, "primaryGroupID"),
                        IsReadOnlyDomainController = (uac & PartialSecretsAccountFlag) != 0,
                        WhenCreated = ReadDirectoryDate(result, "whenCreated"),
                        DistinguishedName = ReadString(result, "distinguishedName"),
                        OperatingSystemVersion = ReadString(result, "operatingSystemVersion"),
                        PasswordReversibleEncryption = (uac & EncryptedTextPasswordAllowedFlag) == EncryptedTextPasswordAllowedFlag,
                        PasswordNotRequired = (uac & PasswordNotRequiredFlag) == PasswordNotRequiredFlag,
                        Sid = ReadProperty(result, "objectSid") is byte[] sidBytes ? new SecurityIdentifier(sidBytes, 0).Value : string.Empty
                    });
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // AccountInventory recognizes an incomplete list by the first words of this sentence
                WarnBrokenOff(nameof(GetComputerAccountsAsync), $"Computer accounts could not be enumerated completely: {ex.Message}");
            }

            return (IReadOnlyCollection<ComputerAccountInfo>)computers;
        }, cancellationToken);
    }

    public Task<DnsZoneSecurityStatus> GetDnsZoneSecurityStatusAsync(CancellationToken cancellationToken = default) =>
        Cached("GetDnsZoneSecurityStatusAsync", CollectDnsZoneSecurityStatusAsync, cancellationToken);

    private async Task<DnsZoneSecurityStatus> CollectDnsZoneSecurityStatusAsync(CancellationToken cancellationToken)
    {
        var acls = (await GetDirectoryAclsAsync(cancellationToken)).Where(a => a.Kind == DirectoryAclKind.DnsZone)
            .GroupBy(a => a.DistinguishedName, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        return await Task.Run(() =>
        {
            var zones = new List<DnsZoneSecurityInfo>();
            foreach (var container in DnsContainers())
            {
                try
                {
                    foreach (var zone in Search(container, "(objectClass=dnsZone)", new[] { "name", "distinguishedName", "dNSProperty" }, 100, MaxDnsZones, cancellationToken, System.DirectoryServices.SearchScope.OneLevel))
                    {
                        var name = ReadString(zone, "name");
                        if (name is null || name.StartsWith("..", StringComparison.Ordinal) || name.Equals("RootDNSServers", StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }

                        // the default right of Authenticated Users to create records is no control over the zone
                        bool? broad = acls.TryGetValue(ReadString(zone, "distinguishedName") ?? string.Empty, out var acl)
                            ? acl.Entries.Any(e => e.IsAllow && PolicyAccounts.IsBroad(e.PrincipalSid) && AclAnalysis.DescribeControl(e, includeChildManagement: false) is not null)
                            : null;
                        zones.Add(new DnsZoneSecurityInfo(name, DnsZoneProperties.SecureUpdatesOnly(zone.Properties["dNSProperty"].OfType<byte[]>()), TransfersRestricted: null, broad));
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    WarnUnlessMissing(ex, $"DNS zones in '{container}' skipped: {Describe(ex)}");
                }
            }

            return new DnsZoneSecurityStatus(zones.Count > 0, zones, zones.Count > 0 ? null : "No DNS zone was found in the directory, or the zones are not readable.");
        }, cancellationToken);
    }

    /// <summary>The containers of AD-integrated zones: replicated in the domain, in the forest (for example _msdcs), and the old place in the domain partition.</summary>
    private IReadOnlyList<string> DnsContainers()
    {
        var domain = _defaultNamingContext.Value;
        return new[] { $"CN=MicrosoftDNS,DC=DomainDnsZones,{domain}", $"CN=MicrosoftDNS,DC=ForestDnsZones,{ReadNamingContext("rootDomainNamingContext")}", $"CN=MicrosoftDNS,CN=System,{domain}" };
    }

    public async Task<SmbSigningStatus> GetSmbSigningStatusAsync(CancellationToken cancellationToken = default)
    {
        var policy = await GetPolicySettingsAsync(cancellationToken);
        if (!policy.HasData)
        {
            return new SmbSigningStatus(false, false, false, "Group Policy settings could not be read.");
        }

        const string serverKey = @"system\currentcontrolset\services\lanmanserver\parameters";
        const string clientKey = @"system\currentcontrolset\services\lanmanworkstation\parameters";
        var server = policy.ForDomainControllers(PolicyHive.Machine, serverKey, "RequireSecuritySignature");
        var client = policy.ForDomain(PolicyHive.Machine, clientKey, "RequireSecuritySignature");

        // Domain controllers require SMB signing by default; clients do not (before Windows 11 24H2)
        var serverRequired = server is null || server.Value.Number == 1;
        var clientRequired = client?.Value.Number == 1;
        return new SmbSigningStatus(
            HasData: true,
            ClientSigningRequired: clientRequired,
            ServerSigningRequired: serverRequired,
            Detail: $"Server: {(server is null ? "not configured by GPO (domain controller default: required)" : $"{server.GpoName} = {server.Value.Number}")}; " +
                    $"client: {(client is null ? "not configured by GPO (default: not required)" : $"{client.GpoName} = {client.Value.Number}")}.");
    }

    public Task<SysvolReplicationStatus> GetSysvolReplicationStatusAsync(CancellationToken cancellationToken = default) => Task.Run(() =>
    {
        try
        {
            var system = $"CN=System,{_defaultNamingContext.Value}";
            int? state = null;
            if (Exists($"CN=DFSR-GlobalSettings,{system}"))
            {
                using var settings = Bind($"CN=DFSR-GlobalSettings,{system}");
                settings.RefreshCache(new[] { "msDFSR-Flags" });
                state = settings.Properties["msDFSR-Flags"]?.Value as int?;
            }

            var mode = SysvolReplicationMode.Evaluate(state,
                Exists($"CN=Domain System Volume,CN=DFSR-GlobalSettings,{system}"),
                Exists($"CN=Domain System Volume (SYSVOL share),CN=File Replication Service,{system}"));
            return new SysvolReplicationStatus(mode is not null, mode?.UsesDfsr ?? false, mode?.Detail ?? "The directory does not show which service replicates SYSVOL.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Warn($"The SYSVOL replication mode could not be read: {ex.Message}");
            return new SysvolReplicationStatus(HasData: false, UsesDfsr: false, Detail: ex.Message);
        }
    }, cancellationToken);

    private bool Exists(string distinguishedName)
    {
        using var entry = Bind(distinguishedName);
        return DirectoryEntry.Exists(entry.Path);
    }

    public Task<IReadOnlyCollection<UserAccountInfo>> GetUserAccountsAsync(CancellationToken cancellationToken = default) =>
        Cached("GetUserAccountsAsync", CollectUserAccountsAsync, cancellationToken);

    private Task<IReadOnlyCollection<UserAccountInfo>> CollectUserAccountsAsync(CancellationToken cancellationToken)
    {
        return Task.Run(() =>
        {
            var users = new List<UserAccountInfo>();
            try
            {
                using var entry = Bind(_defaultNamingContext.Value);
                using var searcher = new DirectorySearcher(entry)
                {
                    // interdomain trust accounts (UF_INTERDOMAIN_TRUST_ACCOUNT, NAME$) are not user accounts: their flags would show up in the password checks
                    Filter = "(&(objectCategory=person)(objectClass=user)(!(objectClass=computer))(!(userAccountControl:1.2.840.113556.1.4.803:=2048)))",
                    PageSize = 1000
                };

                searcher.PropertiesToLoad.Add("sAMAccountName");
                searcher.PropertiesToLoad.Add("userAccountControl");
                searcher.PropertiesToLoad.Add("lastLogonTimestamp");
                searcher.PropertiesToLoad.Add("memberOf");
                searcher.PropertiesToLoad.Add("servicePrincipalName");
                searcher.PropertiesToLoad.Add("msDS-SupportedEncryptionTypes");
                searcher.PropertiesToLoad.Add("msDS-AllowedToDelegateTo");
                searcher.PropertiesToLoad.Add("msDS-AllowedToActOnBehalfOfOtherIdentity");
                searcher.PropertiesToLoad.Add("msDS-KeyCredentialLink");
                searcher.PropertiesToLoad.Add("sIDHistory");
                searcher.PropertiesToLoad.Add("adminCount");
                searcher.PropertiesToLoad.Add("primaryGroupID");
                searcher.PropertiesToLoad.Add("pwdLastSet");
                searcher.PropertiesToLoad.Add("whenCreated");
                searcher.PropertiesToLoad.Add("distinguishedName");
                // constructed attribute, bit 0x10 = account is currently locked out
                searcher.PropertiesToLoad.Add("msDS-User-Account-Control-Computed");
                searcher.PropertiesToLoad.Add("userPassword");
                searcher.PropertiesToLoad.Add("unixUserPassword");
                searcher.PropertiesToLoad.Add("msSFU30Password");
                searcher.PropertiesToLoad.Add("altSecurityIdentities");
                searcher.PropertiesToLoad.Add("description");
                searcher.PropertiesToLoad.Add("info");
                searcher.PropertiesToLoad.Add("mail");
                searcher.PropertiesToLoad.Add("homeMDB");
                searcher.PropertiesToLoad.Add("msExchRecipientTypeDetails");

                var groupNames = WellKnownGroupNames;
                using var results = searcher.FindAll();

                foreach (SearchResult result in results)
                {
                    cancellationToken.ThrowIfCancellationRequested();

                    var sam = ReadString(result, "sAMAccountName");
                    if (string.IsNullOrWhiteSpace(sam))
                    {
                        continue;
                    }

                    var uac = ReadInt(result, "userAccountControl");
                    var enabled = (uac & AccountDisableFlag) == 0;
                    var pwdNeverExpires = (uac & PasswordNeverExpiresFlag) == PasswordNeverExpiresFlag;
                    var passwordNotRequired = (uac & PasswordNotRequiredFlag) == PasswordNotRequiredFlag;
                    var serviceAccount = result.Properties["servicePrincipalName"].Count > 0;

                    var lastLogon = ConvertToDateTime(ReadProperty(result, "lastLogonTimestamp"));
                    // well-known groups are named in English whatever the language of the domain; other groups keep their DN
                    var membership = ReadStringCollection(result, "memberOf").Select(dn => groupNames.TryGetValue(dn, out var known) ? known : dn).ToArray();
                    var servicePrincipalNames = ReadStringCollection(result, "servicePrincipalName");
                    var delegationTargets = ReadStringCollection(result, "msDS-AllowedToDelegateTo");
                    var sidHistory = ReadSidCollection(result, "sIDHistory");
                    var supportedEncryption = ReadInt(result, "msDS-SupportedEncryptionTypes");
                    var hasResourceBasedDelegation = result.Properties["msDS-AllowedToActOnBehalfOfOtherIdentity"].Count > 0;
                    var hasShadowCredentials = result.Properties["msDS-KeyCredentialLink"].Count > 0;
                    var adminCount = ReadInt(result, "adminCount") > 0;

                    var isProtectedUser = membership.Contains("Protected Users", StringComparer.Ordinal);

                    users.Add(new UserAccountInfo(
                        sam,
                        enabled,
                        pwdNeverExpires,
                        passwordNotRequired,
                        serviceAccount,
                        lastLogon,
                        membership,
                        doNotRequirePreAuthentication: (uac & DontRequirePreauthFlag) == DontRequirePreauthFlag,
                        passwordReversibleEncryption: (uac & EncryptedTextPasswordAllowedFlag) == EncryptedTextPasswordAllowedFlag,
                        trustedForDelegation: (uac & TrustedForDelegationFlag) == TrustedForDelegationFlag,
                        trustedToAuthForDelegation: (uac & TrustedToAuthForDelegationFlag) == TrustedToAuthForDelegationFlag,
                        sensitiveAndNotDelegated: (uac & SensitiveAndNotDelegatedFlag) == SensitiveAndNotDelegatedFlag,
                        isProtectedUser: isProtectedUser,
                        supportedEncryptionTypes: supportedEncryption,
                        servicePrincipalNames: servicePrincipalNames,
                        delegationTargets: delegationTargets,
                        hasResourceBasedDelegation: hasResourceBasedDelegation,
                        hasShadowCredentials: hasShadowCredentials,
                        sidHistory: sidHistory,
                        isAdminCount: adminCount,
                        passwordLastSet: ConvertToDateTime(ReadProperty(result, "pwdLastSet")),
                        passwordAttributes: new[] { "userPassword", "unixUserPassword", "msSFU30Password" }
                            .Where(a => result.Properties[a].Count > 0).ToArray())
                    {
                        // only the names of the attributes are kept: a password in a description must not end up in the report
                        PasswordHintAttributes = new[] { "description", "info" }
                            .Where(a => ReadStringCollection(result, a).Any(PasswordHintDetector.InText)).ToArray(),
                        WhenCreated = ReadDirectoryDate(result, "whenCreated"),
                        DistinguishedName = ReadString(result, "distinguishedName"),
                        IsLockedOut = (ReadInt(result, "msDS-User-Account-Control-Computed") & 0x10) != 0,
                        PrimaryGroupId = ReadInt(result, "primaryGroupID"),
                        SmartCardRequired = (uac & SmartCardRequiredFlag) == SmartCardRequiredFlag,
                        AccessDenied = result.Properties["userAccountControl"].Count == 0,
                        UseDesKeyOnly = (uac & UseDesKeyOnlyFlag) == UseDesKeyOnlyFlag,
                        AltSecurityIdentities = ReadStringCollection(result, "altSecurityIdentities"),
                        HasMailbox = result.Properties["homeMDB"].Count > 0 || result.Properties["msExchRecipientTypeDetails"].Count > 0,
                        Mail = string.IsNullOrWhiteSpace(ReadString(result, "mail")) ? null : ReadString(result, "mail")
                    });
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // AccountInventory recognizes an incomplete list by the first words of this sentence
                WarnBrokenOff(nameof(GetUserAccountsAsync), $"User accounts could not be enumerated completely: {ex.Message}");
            }

            return (IReadOnlyCollection<UserAccountInfo>)users;
        }, cancellationToken);
    }

    public Task<PasswordPolicyInfo> GetPasswordPolicyAsync(CancellationToken cancellationToken = default) =>
        Cached("GetPasswordPolicyAsync", CollectPasswordPolicyAsync, cancellationToken);

    private Task<PasswordPolicyInfo> CollectPasswordPolicyAsync(CancellationToken cancellationToken)
    {
        return Task.Run(() =>
        {
            using var entry = Bind(_defaultNamingContext.Value);

            entry.RefreshCache(new[]
            {
                "minPwdLength",
                "minPwdAge",
                "maxPwdAge",
                "pwdHistoryLength",
                "pwdProperties",
                "lockoutThreshold",
                "lockoutDuration",
                "lockOutObservationWindow"
            });

            var minLength = ReadInt(entry, "minPwdLength");
            var minAge = ReadTimeSpan(entry, "minPwdAge");
            var maxAge = ReadTimeSpan(entry, "maxPwdAge");
            var history = ReadInt(entry, "pwdHistoryLength");
            var pwdProperties = ReadInt(entry, "pwdProperties");

            var complexityEnabled = (pwdProperties & 1) == 1;
            var reversibleEncryption = (pwdProperties & 0x10) == 0x10;

            return new PasswordPolicyInfo(
                MinimumPasswordLength: minLength,
                PasswordHistory: history,
                MaximumPasswordAge: maxAge,
                MinimumPasswordAge: minAge,
                ComplexityEnabled: complexityEnabled,
                ReversibleEncryptionEnabled: reversibleEncryption)
            {
                // an attribute that is not returned is unknown, not "0 = never lock"
                LockoutThreshold = entry.Properties["lockoutThreshold"]?.Value is null ? null : ReadInt(entry, "lockoutThreshold"),
                LockoutDuration = entry.Properties["lockoutDuration"]?.Value is null ? null : ReadTimeSpan(entry, "lockoutDuration"),
                LockoutObservationWindow = entry.Properties["lockOutObservationWindow"]?.Value is null ? null : ReadTimeSpan(entry, "lockOutObservationWindow")
            };
        }, cancellationToken);
    }

    public async Task<LdapSecuritySettings> GetLdapSecuritySettingsAsync(CancellationToken cancellationToken = default)
    {
        var policy = await GetPolicySettingsAsync(cancellationToken);
        var detail = new List<string>();
        var signingFromPolicy = false;
        var channelBinding = false;

        if (policy.HasData)
        {
            var signing = policy.ForDomainControllers(PolicyHive.Machine, Checks.GroupPolicy.PolicyKeys.NtdsParameters, "LDAPServerIntegrity");
            var binding = policy.ForDomainControllers(PolicyHive.Machine, Checks.GroupPolicy.PolicyKeys.NtdsParameters, "LdapEnforceChannelBinding");
            signingFromPolicy = signing?.Value.Number == 2;
            channelBinding = binding?.Value.Number == 2; // 1 = "when supported" does not stop clients that do not send a token
            detail.Add(Checks.GroupPolicy.PolicyValues.Describe("LDAP server signing requirement", signing));
            detail.Add(Checks.GroupPolicy.PolicyValues.Describe("LDAP channel binding", binding));
        }
        else
        {
            detail.Add($"Group Policy settings could not be read{(string.IsNullOrWhiteSpace(policy.Detail) ? string.Empty : ": " + policy.Detail)}.");
        }

        // passive mode: no unsigned bind against the domain controllers; the Group Policy setting is all that is evaluated
        var probe = _passive
            ? (SigningRequired: false, Reached: 0, Accepting: 0, Detail: (string?)"Passive mode: the unsigned LDAP bind probe was not run.")
            : await Task.Run(ProbeLdapSigningRequirement, cancellationToken);
        if (!string.IsNullOrWhiteSpace(probe.Detail))
        {
            detail.Add(probe.Detail);
        }

        return new LdapSecuritySettings(signingFromPolicy || probe.SigningRequired, channelBinding, string.Join(" | ", detail))
        {
            HasData = policy.HasData || probe.Reached > 0,
            SigningRequiredByPolicy = signingFromPolicy,
            ProbedControllers = probe.Reached,
            AcceptingUnsignedBinds = probe.Accepting
        };
    }

    // English names of the well-known groups by RID (domain-relative) or full SID (built-in); the domain's own language is irrelevant
    private static readonly Dictionary<string, string> WellKnownGroupSidNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ["512"] = "Domain Admins",
        ["518"] = "Schema Admins",
        ["519"] = "Enterprise Admins",
        ["520"] = "Group Policy Creator Owners",
        ["525"] = "Protected Users",
        ["526"] = "Key Admins",
        ["527"] = "Enterprise Key Admins",
        ["S-1-5-32-544"] = "Administrators",
        ["S-1-5-32-548"] = "Account Operators",
        ["S-1-5-32-549"] = "Server Operators",
        ["S-1-5-32-550"] = "Print Operators",
        ["S-1-5-32-551"] = "Backup Operators",
        ["S-1-5-32-554"] = "Pre-Windows 2000 Compatible Access"
    };

    private readonly object _groupNamesLock = new();
    private Dictionary<string, string>? _wellKnownGroupNames;

    /// <summary>
    /// Maps the distinguished name of every well-known group to its English name, so that group-name checks also work in
    /// localized domains (the DN of "Domain Admins" is "CN=Domänen-Admins,..." in a German one). Empty when the domain cannot be read.
    /// </summary>
    private Dictionary<string, string> WellKnownGroupNames
    {
        get
        {
            lock (_groupNamesLock)
            {
                if (_wellKnownGroupNames is not null)
                {
                    return _wellKnownGroupNames;
                }

                var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                try
                {
                    var domainSid = ReadObjectSid(_defaultNamingContext.Value);
                    using var root = Bind(_defaultNamingContext.Value);
                    using var searcher = new DirectorySearcher(root)
                    {
                        Filter = "(&(objectCategory=group)(isCriticalSystemObject=TRUE))",
                        SearchScope = System.DirectoryServices.SearchScope.Subtree,
                        PageSize = 500
                    };
                    searcher.PropertiesToLoad.Add("distinguishedName");
                    searcher.PropertiesToLoad.Add("objectSid");
                    using var results = searcher.FindAll();
                    foreach (SearchResult result in results)
                    {
                        if (ReadProperty(result, "objectSid") is not byte[] bytes || ReadString(result, "distinguishedName") is not { Length: > 0 } dn)
                        {
                            continue;
                        }

                        var sid = new SecurityIdentifier(bytes, 0).Value;
                        var key = sid.StartsWith(domainSid + "-", StringComparison.OrdinalIgnoreCase) ? sid[(domainSid.Length + 1)..] : sid;
                        if (WellKnownGroupSidNames.TryGetValue(key, out var name))
                        {
                            map[dn] = name;
                        }
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    Warn($"The well-known groups could not be resolved; group names stay distinguished names: {ex.Message}");
                }

                return _wellKnownGroupNames = map;
            }
        }
    }

    /// <summary>Recognized by the SID of the group: its name depends on the language of the domain.</summary>
    private bool IsInProtectedUsers(IEnumerable<string> memberOf)
    {
        var names = WellKnownGroupNames;
        return memberOf.Any(dn => names.GetValueOrDefault(dn) == "Protected Users");
    }

    private static readonly (string Name, string Sid, bool RootDomain)[] PrivilegedGroupDefinitions =
    {
        ("Domain Admins", "{domain}-512", false),
        ("Enterprise Admins", "{root}-519", true),
        ("Schema Admins", "{root}-518", true),
        ("Administrators", "S-1-5-32-544", false),
        ("Account Operators", "S-1-5-32-548", false),
        ("Server Operators", "S-1-5-32-549", false),
        ("Print Operators", "S-1-5-32-550", false),
        ("Backup Operators", "S-1-5-32-551", false),
        ("Group Policy Creator Owners", "{domain}-520", false),
        ("Cert Publishers", "{domain}-517", false),
        ("Replicator", "S-1-5-32-552", false),
        ("Read-only Domain Controllers", "{domain}-521", false),
        ("Enterprise Read-only Domain Controllers", "{root}-498", true),
        ("Key Admins", "{domain}-526", false),
        ("Enterprise Key Admins", "{root}-527", true)
    };

    private const int MaxDirectMembersPerGroup = 300;

    private static readonly HashSet<string> InformationalGroups = new(StringComparer.OrdinalIgnoreCase)
    {
        "Cert Publishers", "Replicator", "Read-only Domain Controllers", "Enterprise Read-only Domain Controllers"
    };

    public Task<IReadOnlyCollection<PrivilegedGroupInfo>> GetPrivilegedGroupsAsync(CancellationToken cancellationToken = default) =>
        Cached("GetPrivilegedGroupsAsync", CollectPrivilegedGroupsAsync, cancellationToken);

    private Task<IReadOnlyCollection<PrivilegedGroupInfo>> CollectPrivilegedGroupsAsync(CancellationToken cancellationToken)
    {
        return Task.Run(() =>
        {
            var groups = new List<PrivilegedGroupInfo>();
            try
            {
                var domainSid = ReadObjectSid(_defaultNamingContext.Value);
                string? rootSid = null;
                try
                {
                    using var rootDse = Bind("RootDSE");
                    rootDse.RefreshCache(new[] { "rootDomainNamingContext" });
                    var rootNc = rootDse.Properties["rootDomainNamingContext"]?.Value?.ToString();
                    rootSid = string.IsNullOrWhiteSpace(rootNc) ? null : ReadObjectSid(rootNc);
                }
                catch (Exception ex)
                {
                    Warn($"Unable to resolve the forest root domain SID: {ex.Message}");
                }

                foreach (var (name, template, rootDomain) in PrivilegedGroupDefinitions)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var baseSid = rootDomain ? rootSid : domainSid;
                    if (template.Contains('{') && string.IsNullOrEmpty(baseSid))
                    {
                        continue;
                    }

                    var sid = template.Replace("{domain}", domainSid).Replace("{root}", rootSid);
                    var group = ReadGroup(name, $"<SID={sid}>", cancellationToken);
                    if (group is not null)
                    {
                        groups.Add(group);
                    }
                }

                // DnsAdmins exists only when the DNS Server role was installed and has no well-known RID
                using var domainEntry = Bind(_defaultNamingContext.Value);
                using var dnsSearcher = new DirectorySearcher(domainEntry)
                {
                    Filter = "(&(objectClass=group)(sAMAccountName=DnsAdmins))",
                    SearchScope = System.DirectoryServices.SearchScope.Subtree
                };
                dnsSearcher.PropertiesToLoad.Add("distinguishedName");
                var dns = dnsSearcher.FindOne();
                if (dns is not null && ReadString(dns, "distinguishedName") is { } dnsDn)
                {
                    var group = ReadGroup("DnsAdmins", dnsDn, cancellationToken);
                    if (group is not null)
                    {
                        groups.Add(group);
                    }
                }
            }
            catch (Exception ex)
            {
                WarnBrokenOff(nameof(GetPrivilegedGroupsAsync), $"Failed to enumerate privileged groups: {ex.Message}");
            }

            return (IReadOnlyCollection<PrivilegedGroupInfo>)groups;
        }, cancellationToken);
    }

    private PrivilegedGroupInfo? ReadGroup(string name, string bindPath, CancellationToken cancellationToken)
    {
        try
        {
            using var group = Bind(bindPath);
            group.RefreshCache(new[] { "member", "distinguishedName" });
            var groupDn = group.Properties["distinguishedName"]?.Value?.ToString();
            var memberDns = ReadMembers(group);

            var directMembers = new List<string>();
            var nestedGroups = new List<string>();
            var computerMembers = new List<string>();
            var externalMembers = memberDns.Count(dn => dn.Contains("CN=ForeignSecurityPrincipals", StringComparison.OrdinalIgnoreCase));
            var groupNames = WellKnownGroupNames;
            if (memberDns.Count > MaxDirectMembersPerGroup)
            {
                Warn($"{groupDn}: only the first {MaxDirectMembersPerGroup} of {memberDns.Count} direct members were inspected.");
            }

            foreach (var memberDn in memberDns.Take(MaxDirectMembersPerGroup))
            {
                cancellationToken.ThrowIfCancellationRequested();
                try
                {
                    using var member = Bind(memberDn);
                    member.RefreshCache(new[] { "objectClass", "sAMAccountName" });
                    var display = member.Properties["sAMAccountName"]?.Value?.ToString() ?? CommonName(memberDn);
                    directMembers.Add(display);
                    var objectClasses = member.Properties["objectClass"].Cast<object>().Select(c => c?.ToString()).ToList();
                    if (objectClasses.Any(c => string.Equals(c, "group", StringComparison.OrdinalIgnoreCase)))
                    {
                        // the English name of a well-known group, whatever the language of the domain
                        nestedGroups.Add(groupNames.TryGetValue(memberDn, out var known) ? known : display);
                    }
                    else if (objectClasses.Any(c => string.Equals(c, "computer", StringComparison.OrdinalIgnoreCase)))
                    {
                        computerMembers.Add(display);
                    }
                }
                catch (Exception)
                {
                    // foreign security principals and unreachable objects are listed by their distinguished name
                    directMembers.Add(CommonName(memberDn));
                }
            }

            var effective = new List<PrivilegedGroupMember>();
            if (!string.IsNullOrEmpty(groupDn))
            {
                using var domainEntry = Bind(_defaultNamingContext.Value);
                using var searcher = new DirectorySearcher(domainEntry)
                {
                    // LDAP_MATCHING_RULE_IN_CHAIN resolves nested membership on the server
                    Filter = $"(&(objectCategory=person)(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:={EscapeLdapFilterValue(groupDn)}))",
                    PageSize = 1000
                };
                foreach (var attribute in new[] { "sAMAccountName", "userAccountControl", "lastLogonTimestamp", "pwdLastSet", "servicePrincipalName", "whenCreated", "distinguishedName", "memberOf" })
                {
                    searcher.PropertiesToLoad.Add(attribute);
                }

                using var results = searcher.FindAll();
                foreach (SearchResult result in results)
                {
                    var sam = ReadString(result, "sAMAccountName");
                    if (string.IsNullOrWhiteSpace(sam))
                    {
                        continue;
                    }

                    var memberUac = ReadInt(result, "userAccountControl");
                    effective.Add(new PrivilegedGroupMember
                    {
                        SamAccountName = sam,
                        Enabled = (memberUac & AccountDisableFlag) == 0,
                        LastLogon = ConvertToDateTime(ReadProperty(result, "lastLogonTimestamp")),
                        PasswordLastSet = ConvertToDateTime(ReadProperty(result, "pwdLastSet")),
                        IsServiceAccount = result.Properties["servicePrincipalName"].Count > 0,
                        PasswordNeverExpires = (memberUac & PasswordNeverExpiresFlag) == PasswordNeverExpiresFlag,
                        SmartCardRequired = (memberUac & SmartCardRequiredFlag) == SmartCardRequiredFlag,
                        CanBeDelegated = (memberUac & SensitiveAndNotDelegatedFlag) == 0,
                        IsProtectedUser = IsInProtectedUsers(ReadStringCollection(result, "memberOf")),
                        WhenCreated = ReadDirectoryDate(result, "whenCreated"),
                        DistinguishedName = ReadString(result, "distinguishedName")
                    });
                }
            }

            return new PrivilegedGroupInfo
            {
                Name = name,
                DirectMembers = directMembers,
                NestedGroups = nestedGroups,
                EffectiveUsers = effective,
                ExternalMemberCount = externalMembers,
                ComputerMembers = computerMembers,
                IsInformational = InformationalGroups.Contains(name)
            };
        }
        catch (Exception ex)
        {
            // the group does not exist in this domain (for example Schema Admins outside the forest root) or is not readable
            WarnUnlessMissing(ex, $"Group '{name}' skipped: {ex.Message}");
            return null;
        }
    }

    private static readonly (int Rid, string Role)[] WellKnownAccountDefinitions =
    {
        (500, "Built-in Administrator"),
        (501, "Built-in Guest"),
        (502, "Key Distribution Center service account"),
        (503, "Built-in DefaultAccount")
    };

    public Task<IReadOnlyCollection<WellKnownAccountInfo>> GetWellKnownAccountsAsync(CancellationToken cancellationToken = default)
    {
        return Task.Run(() =>
        {
            var accounts = new List<WellKnownAccountInfo>();
            try
            {
                var domainSid = ReadObjectSid(_defaultNamingContext.Value);
                foreach (var (rid, role) in WellKnownAccountDefinitions)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    try
                    {
                        // a base search returns large integers (pwdLastSet, lastLogonTimestamp) as plain longs
                        using var accountEntry = Bind($"<SID={domainSid}-{rid}>");
                        using var searcher = new DirectorySearcher(accountEntry)
                        {
                            Filter = "(objectClass=*)",
                            SearchScope = System.DirectoryServices.SearchScope.Base
                        };
                        foreach (var attribute in new[]
                                 {
                                     "sAMAccountName", "userAccountControl", "pwdLastSet", "lastLogonTimestamp",
                                     "whenCreated", "distinguishedName", "memberOf"
                                 })
                        {
                            searcher.PropertiesToLoad.Add(attribute);
                        }

                        var account = searcher.FindOne();
                        if (account is null)
                        {
                            continue;
                        }

                        var uac = ReadInt(account, "userAccountControl");
                        accounts.Add(new WellKnownAccountInfo
                        {
                            Rid = rid,
                            Role = role,
                            SamAccountName = ReadString(account, "sAMAccountName") ?? $"RID {rid}",
                            Enabled = (uac & AccountDisableFlag) == 0,
                            LastLogon = ConvertToDateTime(ReadProperty(account, "lastLogonTimestamp")),
                            PasswordLastSet = ConvertToDateTime(ReadProperty(account, "pwdLastSet")),
                            WhenCreated = ReadDirectoryDate(account, "whenCreated"),
                            PasswordNeverExpires = (uac & PasswordNeverExpiresFlag) == PasswordNeverExpiresFlag,
                            SmartCardRequired = (uac & SmartCardRequiredFlag) == SmartCardRequiredFlag,
                            CanBeDelegated = (uac & SensitiveAndNotDelegatedFlag) == 0,
                            IsProtectedUser = IsInProtectedUsers(ReadStringCollection(account, "memberOf")),
                            DistinguishedName = ReadString(account, "distinguishedName")
                        });
                    }
                    catch (Exception)
                    {
                        // DefaultAccount only exists from Windows Server 2016 on; other accounts are skipped when unreadable
                    }
                }
            }
            catch (Exception ex)
            {
                Warn($"Failed to read the well-known accounts: {ex.Message}");
            }

            return (IReadOnlyCollection<WellKnownAccountInfo>)accounts;
        }, cancellationToken);
    }

    public Task<IReadOnlyCollection<DomainControllerInfo>> GetDomainControllersAsync(CancellationToken cancellationToken = default) =>
        Cached("GetDomainControllersAsync", CollectDomainControllersAsync, cancellationToken);

    private Task<IReadOnlyCollection<DomainControllerInfo>> CollectDomainControllersAsync(CancellationToken cancellationToken)
    {
        return Task.Run(() =>
        {
            var controllers = new List<DomainControllerInfo>();
            try
            {
                var sites = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                var globalCatalogs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var fsmo = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
                CollectTopology(sites, globalCatalogs, fsmo, cancellationToken);

                using var entry = Bind(_defaultNamingContext.Value);
                using var searcher = new DirectorySearcher(entry)
                {
                    Filter = "(&(objectCategory=computer)(|(userAccountControl:1.2.840.113556.1.4.803:=8192)(userAccountControl:1.2.840.113556.1.4.803:=67108864)))",
                    PageSize = 1000
                };
                foreach (var attribute in new[]
                         {
                             "name", "dNSHostName", "operatingSystem", "operatingSystemVersion", "whenCreated", "lastLogonTimestamp",
                             "pwdLastSet", "userAccountControl", "distinguishedName"
                         })
                {
                    searcher.PropertiesToLoad.Add(attribute);
                }

                using var results = searcher.FindAll();
                foreach (SearchResult result in results)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var name = ReadString(result, "name");
                    if (string.IsNullOrWhiteSpace(name))
                    {
                        continue;
                    }

                    var uac = ReadInt(result, "userAccountControl");
                    var (ownerName, ownerSid) = ReadOwner(result);
                    controllers.Add(new DomainControllerInfo
                    {
                        Name = name,
                        DnsHostName = ReadString(result, "dNSHostName"),
                        OperatingSystem = ReadString(result, "operatingSystem"),
                        OperatingSystemVersion = ReadString(result, "operatingSystemVersion"),
                        SiteName = sites.GetValueOrDefault(name),
                        IsReadOnly = (uac & PartialSecretsAccountFlag) != 0,
                        IsGlobalCatalog = globalCatalogs.Contains(name),
                        FsmoRoles = fsmo.TryGetValue(name, out var roles) ? roles : new List<string>(),
                        WhenCreated = ReadDirectoryDate(result, "whenCreated"),
                        LastLogon = ConvertToDateTime(ReadProperty(result, "lastLogonTimestamp")),
                        PasswordLastSet = ConvertToDateTime(ReadProperty(result, "pwdLastSet")),
                        Owner = ownerName,
                        OwnerSid = ownerSid,
                        Enabled = (uac & AccountDisableFlag) == 0,
                        DistinguishedName = ReadString(result, "distinguishedName")
                    });
                }
            }
            catch (Exception ex)
            {
                Warn($"Failed to enumerate domain controllers: {ex.Message}");
            }

            return (IReadOnlyCollection<DomainControllerInfo>)controllers.OrderBy(c => c.Name, StringComparer.OrdinalIgnoreCase).ToList();
        }, cancellationToken);
    }

    /// <summary>
    /// Reads site membership, global catalog flag and FSMO role owners from the configuration partition.
    /// Everything is keyed by the short server name.
    /// </summary>
    private void CollectTopology(
        Dictionary<string, string> sites,
        HashSet<string> globalCatalogs,
        Dictionary<string, List<string>> fsmo,
        CancellationToken cancellationToken)
    {
        var configNc = _configurationNamingContext.Value;
        var domainNc = _defaultNamingContext.Value;

        try
        {
            // server objects: CN=<server>,CN=Servers,CN=<site>,CN=Sites,...
            using var sitesEntry = Bind($"CN=Sites,{configNc}");
            using var serverSearcher = new DirectorySearcher(sitesEntry) { Filter = "(objectClass=server)", PageSize = 1000 };
            serverSearcher.PropertiesToLoad.Add("distinguishedName");
            using var servers = serverSearcher.FindAll();
            foreach (SearchResult server in servers)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var parts = SplitDistinguishedName(ReadString(server, "distinguishedName") ?? string.Empty);
                if (parts.Count > 2)
                {
                    sites[RdnValue(parts[0])] = RdnValue(parts[2]);
                }
            }

            // NTDS Settings objects with the global catalog option: CN=NTDS Settings,CN=<server>,CN=Servers,...
            using var ntdsSearcher = new DirectorySearcher(sitesEntry)
            {
                Filter = "(&(objectClass=nTDSDSA)(options:1.2.840.113556.1.4.803:=1))",
                PageSize = 1000
            };
            ntdsSearcher.PropertiesToLoad.Add("distinguishedName");
            using var ntdsResults = ntdsSearcher.FindAll();
            foreach (SearchResult ntds in ntdsResults)
            {
                var parts = SplitDistinguishedName(ReadString(ntds, "distinguishedName") ?? string.Empty);
                if (parts.Count > 1)
                {
                    globalCatalogs.Add(RdnValue(parts[1]));
                }
            }
        }
        catch (Exception ex)
        {
            Warn($"Unable to read the site topology: {ex.Message}");
        }

        foreach (var (path, role) in new[]
                 {
                     (domainNc, "PDC emulator"),
                     ($"CN=RID Manager$,CN=System,{domainNc}", "RID master"),
                     ($"CN=Infrastructure,{domainNc}", "Infrastructure master"),
                     ($"CN=Schema,{configNc}", "Schema master"),
                     ($"CN=Partitions,{configNc}", "Domain naming master")
                 })
        {
            try
            {
                using var holder = Bind(path);
                holder.RefreshCache(new[] { "fSMORoleOwner" });
                var owner = holder.Properties["fSMORoleOwner"]?.Value?.ToString();
                var parts = SplitDistinguishedName(owner ?? string.Empty);
                if (parts.Count > 1)
                {
                    var server = RdnValue(parts[1]);
                    if (!fsmo.TryGetValue(server, out var roles))
                    {
                        fsmo[server] = roles = new List<string>();
                    }

                    roles.Add(role);
                }
            }
            catch (Exception ex)
            {
                Warn($"Unable to read the {role} holder: {ex.Message}");
            }
        }
    }

    /// <summary>
    /// Owner of a directory object as "DOMAIN\name"; <c>null</c> when the security descriptor is not readable.
    /// </summary>
    private (string? Name, string? Sid) ReadOwner(SearchResult result)
    {
        try
        {
            using var entry = result.GetDirectoryEntry();
            if (entry.Options is { } options)
            {
                options.SecurityMasks = System.DirectoryServices.SecurityMasks.Owner;
            }

            entry.RefreshCache(new[] { "nTSecurityDescriptor" });
            return entry.ObjectSecurity?.GetOwner(typeof(SecurityIdentifier)) is SecurityIdentifier sid
                ? (ResolveName(sid), sid.Value)
                : (null, null);
        }
        catch (Exception)
        {
            return (null, null);
        }
    }

    private static List<string> SplitDistinguishedName(string distinguishedName)
    {
        var parts = new List<string>();
        var current = new System.Text.StringBuilder();
        for (var i = 0; i < distinguishedName.Length; i++)
        {
            var c = distinguishedName[i];
            if (c == '\\' && i + 1 < distinguishedName.Length)
            {
                current.Append(c).Append(distinguishedName[++i]);
                continue;
            }

            if (c == ',')
            {
                parts.Add(current.ToString());
                current.Clear();
                continue;
            }

            current.Append(c);
        }

        if (current.Length > 0)
        {
            parts.Add(current.ToString());
        }

        return parts;
    }

    private static string RdnValue(string relativeDistinguishedName)
    {
        var equals = relativeDistinguishedName.IndexOf('=');
        return (equals < 0 ? relativeDistinguishedName : relativeDistinguishedName[(equals + 1)..]).Replace("\\,", ",");
    }

    public Task<IReadOnlyCollection<FinePasswordPolicyInfo>> GetFineGrainedPasswordPoliciesAsync(CancellationToken cancellationToken = default) =>
        Cached("GetFineGrainedPasswordPoliciesAsync", CollectFineGrainedPasswordPoliciesAsync, cancellationToken);

    private Task<IReadOnlyCollection<FinePasswordPolicyInfo>> CollectFineGrainedPasswordPoliciesAsync(CancellationToken cancellationToken)
    {
        return Task.Run(() =>
        {
            var policies = new List<FinePasswordPolicyInfo>();
            try
            {
                using var container = Bind($"CN=Password Settings Container,CN=System,{_defaultNamingContext.Value}");
                using var searcher = new DirectorySearcher(container)
                {
                    Filter = "(objectClass=msDS-PasswordSettings)",
                    SearchScope = System.DirectoryServices.SearchScope.OneLevel
                };
                foreach (var attribute in new[]
                         {
                             "name", "msDS-PasswordSettingsPrecedence", "msDS-MinimumPasswordLength", "msDS-PasswordHistoryLength",
                             "msDS-PasswordComplexityEnabled", "msDS-PasswordReversibleEncryptionEnabled", "msDS-MaximumPasswordAge",
                             "msDS-PSOAppliesTo"
                         })
                {
                    searcher.PropertiesToLoad.Add(attribute);
                }

                var groupNames = WellKnownGroupNames;
                using var results = searcher.FindAll();
                foreach (SearchResult result in results)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var maxAge = ReadProperty(result, "msDS-MaximumPasswordAge") is { } raw ? Helpers.AdIntervals.ToTimeSpan(ConvertLargeInteger(raw)) : TimeSpan.Zero;
                    policies.Add(new FinePasswordPolicyInfo
                    {
                        Name = ReadString(result, "name") ?? string.Empty,
                        Precedence = ReadInt(result, "msDS-PasswordSettingsPrecedence"),
                        MinimumPasswordLength = ReadInt(result, "msDS-MinimumPasswordLength"),
                        PasswordHistory = ReadInt(result, "msDS-PasswordHistoryLength"),
                        ComplexityEnabled = ReadProperty(result, "msDS-PasswordComplexityEnabled") is true,
                        ReversibleEncryptionEnabled = ReadProperty(result, "msDS-PasswordReversibleEncryptionEnabled") is true,
                        MaximumPasswordAge = maxAge,
                        AppliesTo = ReadStringCollection(result, "msDS-PSOAppliesTo").Select(dn => groupNames.TryGetValue(dn, out var known) ? known : CommonName(dn)).ToArray()
                    });
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // non-administrators cannot read the Password Settings Container: an empty list then means "not readable"
                Warn($"{CollectionMessages.FineGrainedPoliciesUnreadable} (the Password Settings Container needs read access): {Describe(ex)}");
            }

            return (IReadOnlyCollection<FinePasswordPolicyInfo>)policies;
        }, cancellationToken);
    }

    private const int MaxOrganizationalUnits = 500;

    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, string> _sidNames = new(StringComparer.OrdinalIgnoreCase);

    private readonly Lazy<Task<PolicySettingsSnapshot>> _policySettings;

    public Task<PolicySettingsSnapshot> GetPolicySettingsAsync(CancellationToken cancellationToken = default) =>
        _policySettings.Value;

    private Task<PolicySettingsSnapshot> LoadPolicySettingsAsync() => Task.Run(() =>
    {
        try
        {
            var snapshot = new PolicySettingsCollector(Bind, _defaultNamingContext.Value, _configurationNamingContext.Value, Warn).Collect(_gpoEntries.Value, CancellationToken.None);
            if (snapshot.HasData && snapshot.UnreadableGpoCount > 0)
            {
                Warn(snapshot.UnreadableGpoCount == 1
                    ? "1 GPO could not be read from SYSVOL; settings in it count as \"not configured\"."
                    : $"{snapshot.UnreadableGpoCount} GPOs could not be read from SYSVOL; settings in them count as \"not configured\".");
            }

            if (snapshot.Truncated)
            {
                Warn("The Group Policy collection stopped at its GPO limit; the remaining GPOs were not assessed.");
            }

            if (!snapshot.HasData)
            {
                Warn(snapshot.Detail);
            }

            return snapshot;
        }
        catch (Exception ex)
        {
            Warn($"Failed to collect policy settings: {ex.Message}");
            return new PolicySettingsSnapshot { HasData = false, Detail = ex.Message };
        }
    });

    public Task<GppScanResult> GetGppCredentialsAsync(CancellationToken cancellationToken = default) =>
        Cached("GetGppCredentialsAsync", CollectGppCredentialsAsync, cancellationToken);

    private Task<GppScanResult> CollectGppCredentialsAsync(CancellationToken cancellationToken)
    {
        return Task.Run(() =>
        {
            try
            {
                return GppPasswordScanner.Scan(_gpoEntries.Value, cancellationToken);
            }
            catch (Exception ex)
            {
                Warn($"GPP scan failed: {ex.Message}");
                return new GppScanResult { HasData = false, Detail = ex.Message };
            }
        }, cancellationToken);
    }

    public Task<IReadOnlyCollection<DirectoryObjectAcl>> GetDirectoryAclsAsync(CancellationToken cancellationToken = default) =>
        Cached("GetDirectoryAclsAsync", CollectDirectoryAclsAsync, cancellationToken);

    private Task<IReadOnlyCollection<DirectoryObjectAcl>> CollectDirectoryAclsAsync(CancellationToken cancellationToken)
    {
        return Task.Run(() =>
        {
            var acls = new List<DirectoryObjectAcl>();
            try
            {
                var domainNc = _defaultNamingContext.Value;
                var protectedDns = ReadProtectedObjectDns(domainNc);

                void Add(string dn, DirectoryAclKind kind, bool includeInherited, bool audit = false)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var acl = ReadDirectoryAcl(dn, kind, includeInherited, protectedDns, audit);
                    if (acl is not null)
                    {
                        acls.Add(acl);
                    }
                }

                Add(domainNc, DirectoryAclKind.DomainRoot, includeInherited: true, audit: true);
                Add($"CN=AdminSDHolder,CN=System,{domainNc}", DirectoryAclKind.AdminSdHolder, includeInherited: true, audit: true);
                Add($"OU=Domain Controllers,{domainNc}", DirectoryAclKind.DomainControllersOu, includeInherited: true, audit: true);
                Add($"CN=Policies,CN=System,{domainNc}", DirectoryAclKind.GroupPolicyContainer, includeInherited: true);

                // privileged groups are bound by well-known SID so that localized names do not matter
                // Enterprise and Schema Admins belong to the forest root domain, which differs from this one in a child domain
                var domainSid = ReadObjectSid(domainNc);
                var rootSid = domainSid;
                try
                {
                    using var rootDse = Bind("RootDSE");
                    rootDse.RefreshCache(new[] { "rootDomainNamingContext" });
                    if (rootDse.Properties["rootDomainNamingContext"]?.Value?.ToString() is { Length: > 0 } rootNc)
                    {
                        rootSid = ReadObjectSid(rootNc);
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    Warn($"The forest root SID could not be read; Enterprise and Schema Admins ACLs were skipped: {ex.Message}");
                    rootSid = string.Empty;
                }

                foreach (var sid in new[] { $"{domainSid}-512", string.IsNullOrEmpty(rootSid) ? null : $"{rootSid}-519", string.IsNullOrEmpty(rootSid) ? null : $"{rootSid}-518", "S-1-5-32-544" })
                {
                    if (sid is null)
                    {
                        continue;
                    }

                    var dn = TryResolveDistinguishedName($"<SID={sid}>");
                    if (dn is not null)
                    {
                        Add(dn, DirectoryAclKind.PrivilegedGroup, includeInherited: true, audit: true);
                    }
                }

                CollectDnsZoneAndFederationObjects(domainNc, Add, cancellationToken);
                acls.AddRange(CollectConfigurationManagerObjects(domainNc, protectedDns, cancellationToken));

                // computer objects of the domain controllers (SERVER_TRUST_ACCOUNT)
                using (var dcRoot = Bind(domainNc))
                using (var dcSearcher = new DirectorySearcher(dcRoot)
                       {
                           Filter = "(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))",
                           SearchScope = System.DirectoryServices.SearchScope.Subtree,
                           PageSize = 100
                       })
                {
                    dcSearcher.PropertiesToLoad.Add("distinguishedName");
                    using var dcResults = dcSearcher.FindAll();
                    foreach (SearchResult dcResult in dcResults)
                    {
                        if (ReadString(dcResult, "distinguishedName") is { } dcDn)
                        {
                            Add(dcDn, DirectoryAclKind.DomainControllerObject, includeInherited: false);
                        }
                    }
                }

                // organizational units: only explicit entries, inherited ones repeat the parent's ACL
                using var domainEntry = Bind(domainNc);
                using var searcher = new DirectorySearcher(domainEntry)
                {
                    Filter = "(objectClass=organizationalUnit)",
                    SearchScope = System.DirectoryServices.SearchScope.Subtree,
                    PageSize = 500
                };
                searcher.PropertiesToLoad.Add("distinguishedName");
                using var results = searcher.FindAll();
                var count = 0;
                foreach (SearchResult result in results)
                {
                    var dn = ReadString(result, "distinguishedName");
                    if (dn is null || string.Equals(dn, $"OU=Domain Controllers,{domainNc}", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    if (++count > MaxOrganizationalUnits)
                    {
                        Warn($"ACL collection was limited to {MaxOrganizationalUnits} organizational units; further OUs were not assessed.");
                        break;
                    }

                    Add(dn, DirectoryAclKind.OrganizationalUnit, includeInherited: false);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                Warn($"Directory ACLs could not be collected completely: {ex.Message}");
            }

            return (IReadOnlyCollection<DirectoryObjectAcl>)acls;
        }, cancellationToken);
    }

    private const int MaxCertificateTemplates = 400;

    public Task<CertificateServicesInfo> GetCertificateServicesAsync(CancellationToken cancellationToken = default) =>
        Cached("GetCertificateServicesAsync", CollectCertificateServicesAsync, cancellationToken);

    private Task<CertificateServicesInfo> CollectCertificateServicesAsync(CancellationToken cancellationToken)
    {
        return Task.Run(() =>
        {
            try
            {
                var pkiDn = $"CN=Public Key Services,CN=Services,{_configurationNamingContext.Value}";
                using var pki = Bind(pkiDn);
                if (!DirectoryEntry.Exists($"LDAP://{(string.IsNullOrWhiteSpace(_domain) ? string.Empty : _domain + "/")}{pkiDn}"))
                {
                    return new CertificateServicesInfo { HasData = true, Detail = "The Public Key Services container does not exist." };
                }

                // enterprise CAs and the templates they publish
                var authorities = new List<CertificationAuthorityInfo>();
                var empty = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                using (var enrollment = Bind($"CN=Enrollment Services,{pkiDn}"))
                using (var caSearcher = new DirectorySearcher(enrollment) { Filter = "(objectClass=pKIEnrollmentService)", PageSize = 200 })
                {
                    foreach (var attribute in new[] { "cn", "dNSHostName", "certificateTemplates", "distinguishedName" })
                    {
                        caSearcher.PropertiesToLoad.Add(attribute);
                    }

                    using var caResults = caSearcher.FindAll();
                    foreach (SearchResult result in caResults)
                    {
                        var dn = ReadString(result, "distinguishedName") ?? string.Empty;
                        authorities.Add(new CertificationAuthorityInfo
                        {
                            Name = ReadString(result, "cn") ?? dn,
                            DnsHostName = ReadString(result, "dNSHostName") ?? string.Empty,
                            DistinguishedName = dn,
                            Templates = ReadStringCollection(result, "certificateTemplates").ToArray(),
                            Acl = ReadDirectoryAcl(dn, DirectoryAclKind.PublicKeyInfrastructure, true, empty)
                        });
                    }
                }

                // certificate templates
                var templates = new List<CertificateTemplateInfo>();
                using (var container = Bind($"CN=Certificate Templates,{pkiDn}"))
                using (var searcher = new DirectorySearcher(container) { Filter = "(objectClass=pKICertificateTemplate)", PageSize = 200 })
                {
                    foreach (var attribute in new[]
                             {
                                 "cn", "displayName", "distinguishedName", "msPKI-Template-Schema-Version", "msPKI-Certificate-Name-Flag",
                                 "msPKI-Enrollment-Flag", "msPKI-Private-Key-Flag", "msPKI-RA-Signature", "msPKI-Minimal-Key-Size", "pKIExpirationPeriod",
                                 "pKIExtendedKeyUsage", "msPKI-Certificate-Application-Policy", "msPKI-Certificate-Policy", "msPKI-RA-Application-Policies"
                             })
                    {
                        searcher.PropertiesToLoad.Add(attribute);
                    }

                    using var results = searcher.FindAll();
                    foreach (SearchResult result in results)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        if (templates.Count >= MaxCertificateTemplates)
                        {
                            Warn($"Certificate template collection was limited to {MaxCertificateTemplates}; further templates were not assessed.");
                            break;
                        }

                        var name = ReadString(result, "cn") ?? string.Empty;
                        var dn = ReadString(result, "distinguishedName") ?? string.Empty;
                        var usages = ReadStringCollection(result, "msPKI-Certificate-Application-Policy");
                        if (usages.Count == 0)
                        {
                            usages = ReadStringCollection(result, "pKIExtendedKeyUsage");
                        }

                        templates.Add(new CertificateTemplateInfo
                        {
                            Name = name,
                            DisplayName = ReadString(result, "displayName") ?? name,
                            DistinguishedName = dn,
                            SchemaVersion = ReadInt(result, "msPKI-Template-Schema-Version"),
                            NameFlags = unchecked((uint)ReadInt(result, "msPKI-Certificate-Name-Flag")),
                            EnrollmentFlags = unchecked((uint)ReadInt(result, "msPKI-Enrollment-Flag")),
                            PrivateKeyFlags = unchecked((uint)ReadInt(result, "msPKI-Private-Key-Flag")),
                            RaSignatureCount = ReadInt(result, "msPKI-RA-Signature"),
                            MinimalKeySize = ReadInt(result, "msPKI-Minimal-Key-Size"),
                            ValidityPeriod = CaCertificateParser.ValidityPeriod(ReadProperty(result, "pKIExpirationPeriod") as byte[]),
                            ExtendedKeyUsages = usages.ToArray(),
                            IssuancePolicies = ReadStringCollection(result, "msPKI-Certificate-Policy").ToArray(),
                            RaApplicationPolicies = ReadStringCollection(result, "msPKI-RA-Application-Policies").ToArray(),
                            PublishedOn = authorities
                                .Where(a => a.Templates.Contains(name, StringComparer.OrdinalIgnoreCase))
                                .Select(a => a.Name)
                                .ToArray(),
                            Acl = ReadDirectoryAcl(dn, DirectoryAclKind.CertificateTemplate, true, empty)
                        });
                    }
                }

                // issuance policies, the group links matter for ESC13
                var policies = new List<IssuancePolicyInfo>();
                try
                {
                    using var oidContainer = Bind($"CN=OID,{pkiDn}");
                    using var oidSearcher = new DirectorySearcher(oidContainer) { Filter = "(objectClass=msPKI-Enterprise-Oid)", PageSize = 500 };
                    foreach (var attribute in new[] { "msPKI-Cert-Template-OID", "displayName", "cn", "msDS-OIDToGroupLink" })
                    {
                        oidSearcher.PropertiesToLoad.Add(attribute);
                    }

                    using var oidResults = oidSearcher.FindAll();
                    foreach (SearchResult result in oidResults)
                    {
                        policies.Add(new IssuancePolicyInfo
                        {
                            Oid = ReadString(result, "msPKI-Cert-Template-OID") ?? string.Empty,
                            DisplayName = ReadString(result, "displayName") ?? ReadString(result, "cn") ?? string.Empty,
                            LinkedGroupDn = ReadString(result, "msDS-OIDToGroupLink"),
                            WellKnownGroupName = ReadString(result, "msDS-OIDToGroupLink") is { } groupDn && WellKnownGroupNames.TryGetValue(groupDn, out var wellKnown) ? wellKnown : null
                        });
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    Warn($"The issuance policies (OID container) could not be read: {ex.Message}");
                }

                // containers whose control equals control over the PKI (ESC5); the two ancestors are read as well because their entries are
                // inherited down to every PKI object and would otherwise be invisible
                var containers = new List<DirectoryObjectAcl>();
                foreach (var dn in new[]
                         {
                             _configurationNamingContext.Value,
                             $"CN=Services,{_configurationNamingContext.Value}",
                             pkiDn,
                             $"CN=Certificate Templates,{pkiDn}",
                             $"CN=Enrollment Services,{pkiDn}",
                             $"CN=NTAuthCertificates,{pkiDn}"
                         })
                {
                    if (ReadDirectoryAcl(dn, DirectoryAclKind.PublicKeyInfrastructure, true, empty) is { } acl)
                    {
                        containers.Add(acl);
                    }
                }

                return new CertificateServicesInfo
                {
                    HasData = true,
                    Templates = templates,
                    Authorities = authorities,
                    IssuancePolicies = policies,
                    ContainerAcls = containers,
                    Detail = $"Enterprise CAs: {authorities.Count}; certificate templates: {templates.Count}."
                };
            }
            catch (Exception ex)
            {
                Warn($"Failed to collect certificate services: {ex.Message}");
                return CertificateServicesInfo.NoData($"The Public Key Services container could not be read: {ex.Message}");
            }
        }, cancellationToken);
    }

    public Task<IReadOnlyCollection<RodcPolicyInfo>> GetRodcPoliciesAsync(CancellationToken cancellationToken = default) =>
        Cached("GetRodcPoliciesAsync", CollectRodcPoliciesAsync, cancellationToken);

    private Task<IReadOnlyCollection<RodcPolicyInfo>> CollectRodcPoliciesAsync(CancellationToken cancellationToken)
    {
        return Task.Run(() =>
        {
            var rodcs = new List<RodcPolicyInfo>();
            try
            {
                using var entry = Bind(_defaultNamingContext.Value);
                using var searcher = new DirectorySearcher(entry)
                {
                    // primaryGroupID 521 = Read-only Domain Controllers
                    Filter = "(&(objectCategory=computer)(primaryGroupID=521))",
                    PageSize = 100
                };
                foreach (var attribute in new[] { "name", "msDS-RevealOnDemandGroup", "msDS-NeverRevealGroup", "msDS-RevealedUsers", "msDS-KrbTgtLink" })
                {
                    searcher.PropertiesToLoad.Add(attribute);
                }

                using var results = searcher.FindAll();
                foreach (SearchResult result in results)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    rodcs.Add(new RodcPolicyInfo
                    {
                        Name = ReadString(result, "name") ?? string.Empty,
                        KrbtgtAccount = ReadString(result, "msDS-KrbTgtLink") is { } krbtgtDn ? ResolvePrincipal(krbtgtDn).Name : string.Empty,
                        Allowed = ReadStringCollection(result, "msDS-RevealOnDemandGroup").Select(ResolvePrincipal).ToArray(),
                        Denied = ReadStringCollection(result, "msDS-NeverRevealGroup").Select(ResolvePrincipal).ToArray(),
                        RevealedAccounts = ReadStringCollection(result, "msDS-RevealedUsers")
                            .Take(500)
                            .Select(ResolveRevealedAccount)
                            .ToArray()
                    });
                }
            }
            catch (Exception ex)
            {
                Warn($"{CollectionMessages.RodcsUnreadable}: {ex.Message}");
            }

            return (IReadOnlyCollection<RodcPolicyInfo>)rodcs;
        }, cancellationToken);
    }

    private RodcPrincipal ResolvePrincipal(string distinguishedName)
    {
        try
        {
            using var entry = Bind(distinguishedName);
            entry.RefreshCache(new[] { "objectSid", "sAMAccountName" });
            var sid = entry.Properties["objectSid"]?.Value is byte[] bytes ? new SecurityIdentifier(bytes, 0).Value : string.Empty;
            var name = entry.Properties["sAMAccountName"]?.Value?.ToString();
            return new RodcPrincipal { Name = string.IsNullOrWhiteSpace(name) ? Checks.Support.CheckHelpers.GroupName(distinguishedName) : name, Sid = sid };
        }
        catch (Exception)
        {
            return new RodcPrincipal { Name = Checks.Support.CheckHelpers.GroupName(distinguishedName) };
        }
    }

    /// <summary>
    /// msDS-RevealedUsers holds DN-binary values ("B:8:00000000:CN=...,DC=..."); the account name is read from the DN.
    /// </summary>
    private string ResolveRevealedAccount(string value)
    {
        var distinguishedName = value.StartsWith("B:", StringComparison.OrdinalIgnoreCase) ? value.Split(':', 4).LastOrDefault() ?? value : value;
        var principal = ResolvePrincipal(distinguishedName);
        return principal.Name;
    }

    public Task<IReadOnlyCollection<CaCertificateInfo>> GetCaCertificatesAsync(CancellationToken cancellationToken = default) =>
        Cached("GetCaCertificatesAsync", CollectCaCertificatesAsync, cancellationToken);

    private Task<IReadOnlyCollection<CaCertificateInfo>> CollectCaCertificatesAsync(CancellationToken cancellationToken)
    {
        return Task.Run(() =>
        {
            var certificates = new List<CaCertificateInfo>();
            try
            {
                var pki = $"CN=Public Key Services,CN=Services,{_configurationNamingContext.Value}";
                foreach (var (container, store) in new[]
                         {
                             ($"CN=Certification Authorities,{pki}", "Certification Authorities"),
                             ($"CN=AIA,{pki}", "AIA"),
                             ($"CN=NTAuthCertificates,{pki}", "NTAuthCertificates")
                         })
                {
                    try
                    {
                        using var entry = Bind(container);
                        using var searcher = new DirectorySearcher(entry)
                        {
                            Filter = "(|(objectClass=certificationAuthority)(objectClass=pKIEnrollmentService))",
                            SearchScope = store == "NTAuthCertificates" ? System.DirectoryServices.SearchScope.Base : System.DirectoryServices.SearchScope.OneLevel,
                            PageSize = 200
                        };
                        searcher.PropertiesToLoad.Add("cACertificate");
                        using var results = searcher.FindAll();
                        foreach (SearchResult result in results)
                        {
                            cancellationToken.ThrowIfCancellationRequested();
                            if (!result.Properties.Contains("cACertificate"))
                            {
                                continue;
                            }

                            foreach (var value in result.Properties["cACertificate"])
                            {
                                if (value is not byte[] raw)
                                {
                                    continue;
                                }

                                try
                                {
                                    certificates.Add(CaCertificateParser.Parse(raw, store));
                                }
                                catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or ArgumentException)
                                {
                                    Warn($"A certificate in '{store}' could not be parsed: {ex.Message}");
                                }
                            }
                        }
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        WarnUnlessMissing(ex, $"Certificates of '{store}' skipped: {ex.Message}");
                    }
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                Warn($"Failed to collect CA certificates: {ex.Message}");
            }

            return (IReadOnlyCollection<CaCertificateInfo>)certificates
                .GroupBy(c => c.Store + "|" + c.Thumbprint)
                .Select(g => g.First())
                .ToList();
        }, cancellationToken);
    }

    private DirectoryObjectAcl? ReadDirectoryAcl(string dn, DirectoryAclKind kind, bool includeInherited, HashSet<string> protectedDns, bool includeAudit = false)
    {
        try
        {
            using var entry = Bind(dn);
            (entry.Options ?? throw new InvalidOperationException("The directory entry has no options.")).SecurityMasks = System.DirectoryServices.SecurityMasks.Owner | System.DirectoryServices.SecurityMasks.Dacl;
            entry.RefreshCache(new[] { "nTSecurityDescriptor" });
            var security = entry.ObjectSecurity ?? throw new InvalidOperationException("The security descriptor is not readable.");

            var owner = security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            var entries = new List<DirectoryAclEntry>();
            foreach (ActiveDirectoryAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (rule.IsInherited && !includeInherited)
                {
                    continue;
                }

                var sid = (SecurityIdentifier)rule.IdentityReference;
                entries.Add(new DirectoryAclEntry
                {
                    Principal = ResolveName(sid),
                    PrincipalSid = sid.Value,
                    IsAllow = rule.AccessControlType == AccessControlType.Allow,
                    Rights = (DirectoryAccessRights)(int)rule.ActiveDirectoryRights,
                    ObjectType = rule.ObjectType == Guid.Empty ? null : rule.ObjectType,
                    IsInherited = rule.IsInherited,
                    InheritOnly = (rule.PropagationFlags & PropagationFlags.InheritOnly) != 0,
                    InheritedObjectType = rule.InheritedObjectType == Guid.Empty ? null : rule.InheritedObjectType
                });
            }

            IReadOnlyList<DirectoryAuditEntry> auditEntries = Array.Empty<DirectoryAuditEntry>();
            var auditCollected = false;
            if (includeAudit)
            {
                auditEntries = ReadAuditEntries(dn, out auditCollected);
            }

            return new DirectoryObjectAcl
            {
                DistinguishedName = dn,
                Kind = kind,
                OwnerSid = owner?.Value ?? string.Empty,
                OwnerName = owner is null ? string.Empty : ResolveName(owner),
                ContainsProtectedObjects = kind == DirectoryAclKind.OrganizationalUnit
                                           && protectedDns.Any(p => p.EndsWith("," + dn, StringComparison.OrdinalIgnoreCase)),
                Entries = entries,
                AuditCollected = auditCollected,
                AuditEntries = auditEntries
            };
        }
        catch (Exception ex)
        {
            WarnUnlessMissing(ex, $"ACL of '{dn}' skipped: {ex.Message}");
            return null;
        }
    }

    private HashSet<string> ReadProtectedObjectDns(string domainNc)
    {
        var dns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var entry = Bind(domainNc);
            using var searcher = new DirectorySearcher(entry) { Filter = "(adminCount=1)", PageSize = 1000 };
            searcher.PropertiesToLoad.Add("distinguishedName");
            using var results = searcher.FindAll();
            foreach (SearchResult result in results)
            {
                if (ReadString(result, "distinguishedName") is { } dn)
                {
                    dns.Add(dn);
                }
            }
        }
        catch (Exception ex)
        {
            Warn($"Unable to list protected objects: {ex.Message}");
        }

        return dns;
    }

    private string? TryResolveDistinguishedName(string bindPath)
    {
        try
        {
            using var entry = Bind(bindPath);
            entry.RefreshCache(new[] { "distinguishedName" });
            return entry.Properties["distinguishedName"]?.Value?.ToString();
        }
        catch (Exception)
        {
            return null;
        }
    }

    private string ResolveName(SecurityIdentifier sid)
    {
        if (_sidNames.TryGetValue(sid.Value, out var cached))
        {
            return cached;
        }

        string name;
        try
        {
            name = WellKnownGroup.EnglishName(sid.Value, sid.Translate(typeof(NTAccount)).Value);
        }
        catch (Exception)
        {
            name = WellKnownGroup.EnglishName(sid.Value, sid.Value);
        }

        _sidNames[sid.Value] = name;
        return name;
    }

    private static readonly System.Security.AccessControl.FileSystemRights WriteLikeRights =
        System.Security.AccessControl.FileSystemRights.WriteData
        | System.Security.AccessControl.FileSystemRights.AppendData
        | System.Security.AccessControl.FileSystemRights.DeleteSubdirectoriesAndFiles
        | System.Security.AccessControl.FileSystemRights.Delete
        | System.Security.AccessControl.FileSystemRights.ChangePermissions
        | System.Security.AccessControl.FileSystemRights.TakeOwnership;

    public Task<IReadOnlyCollection<FileSystemAclInfo>> GetSysvolAclsAsync(CancellationToken cancellationToken = default) =>
        Cached("GetSysvolAclsAsync", CollectSysvolAclsAsync, cancellationToken);

    private Task<IReadOnlyCollection<FileSystemAclInfo>> CollectSysvolAclsAsync(CancellationToken cancellationToken)
    {
        return Task.Run(() =>
        {
            var acls = new List<FileSystemAclInfo>();
            try
            {
                string dnsName;
                using (var domain = GetDomainContext())
                {
                    dnsName = domain.Name;
                }

                var paths = new[]
                {
                    $@"\\{dnsName}\SYSVOL\{dnsName}\Policies",
                    $@"\\{dnsName}\SYSVOL\{dnsName}\scripts",
                    $@"\\{dnsName}\NETLOGON"
                };

                foreach (var path in paths)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    try
                    {
                        var security = new DirectoryInfo(path).GetAccessControl(AccessControlSections.Access);
                        var entries = new List<FileSystemAclEntry>();
                        foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                        {
                            var sid = (SecurityIdentifier)rule.IdentityReference;
                            entries.Add(new FileSystemAclEntry
                            {
                                Principal = ResolveName(sid),
                                PrincipalSid = sid.Value,
                                IsAllow = rule.AccessControlType == AccessControlType.Allow,
                                CanWrite = (rule.FileSystemRights & WriteLikeRights) != 0,
                                Rights = rule.FileSystemRights.ToString()
                            });
                        }

                        acls.Add(new FileSystemAclInfo { Path = path, Entries = entries });
                    }
                    catch (Exception ex)
                    {
                        Warn($"ACL of '{path}' skipped: {ex.Message}");
                    }
                }
            }
            catch (Exception ex)
            {
                Warn($"Failed to collect SYSVOL ACLs: {ex.Message}");
            }

            return (IReadOnlyCollection<FileSystemAclInfo>)acls;
        }, cancellationToken);
    }

    private string ReadObjectSid(string distinguishedName)
    {
        using var entry = Bind(distinguishedName);
        entry.RefreshCache(new[] { "objectSid" });
        return entry.Properties["objectSid"]?.Value is byte[] bytes
            ? new SecurityIdentifier(bytes, 0).Value
            : throw new InvalidOperationException($"objectSid of {distinguishedName} is not readable.");
    }

    private static string EscapeLdapFilterValue(string value) =>
        value.Replace("\\", "\\5c").Replace("*", "\\2a").Replace("(", "\\28").Replace(")", "\\29").Replace("\0", "\\00");

    private Domain GetDomainContext()
    {
        var context = string.IsNullOrWhiteSpace(_domain)
            ? new DirectoryContext(DirectoryContextType.Domain)
            : new DirectoryContext(DirectoryContextType.Domain, _domain);

        return Domain.GetDomain(context);
    }

    private DirectoryEntry Bind(string? relativePath = null)
    {
        if (string.IsNullOrWhiteSpace(relativePath))
        {
            return string.IsNullOrWhiteSpace(_domain)
                ? new DirectoryEntry()
                : new DirectoryEntry($"LDAP://{_domain}");
        }

        if (relativePath.StartsWith("LDAP://", StringComparison.OrdinalIgnoreCase))
        {
            return new DirectoryEntry(relativePath);
        }

        // ADSI paths treat an unescaped "/" as a separator, but a DN may contain one ("CN=AC/DC,OU=...")
        var path = relativePath.StartsWith('<') ? relativePath : relativePath.Replace("/", "\\/", StringComparison.Ordinal).Replace("\\\\/", "\\/", StringComparison.Ordinal);
        return string.IsNullOrWhiteSpace(_domain)
            ? new DirectoryEntry($"LDAP://{path}")
            : new DirectoryEntry($"LDAP://{_domain}/{path}");
    }

    private string ReadNamingContext(string attribute)
    {
        using var root = Bind("RootDSE");
        root.RefreshCache(new[] { attribute });
        var value = root.Properties[attribute]?.Value?.ToString();
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new InvalidOperationException($"Unable to resolve {attribute} from RootDSE.");
        }

        return value;
    }

    private static string? ReadString(SearchResult result, string property)
    {
        return result.Properties.Contains(property) && result.Properties[property].Count > 0
            ? result.Properties[property][0]?.ToString()
            : null;
    }

    private static object? ReadProperty(SearchResult result, string property)
    {
        return result.Properties.Contains(property) && result.Properties[property].Count > 0
            ? result.Properties[property][0]
            : null;
    }

    private static IReadOnlyCollection<string> ReadStringCollection(SearchResult result, string property)
    {
        if (!result.Properties.Contains(property) || result.Properties[property].Count == 0)
        {
            return Array.Empty<string>();
        }

        return result.Properties[property]
            .Cast<object>()
            .Select(o => o?.ToString())
            .Where(s => !string.IsNullOrWhiteSpace(s))
            .Select(s => s!)
            .ToArray();
    }

    private static IReadOnlyCollection<string> ReadSidCollection(SearchResult result, string property)
    {
        if (!result.Properties.Contains(property) || result.Properties[property].Count == 0)
        {
            return Array.Empty<string>();
        }

        var sids = new List<string>();
        foreach (var value in result.Properties[property])
        {
            switch (value)
            {
                case byte[] bytes when bytes.Length >= 8:
                    sids.Add(new SecurityIdentifier(bytes, 0).Value);
                    break;
                case not null:
                    var text = value.ToString();
                    if (!string.IsNullOrWhiteSpace(text))
                    {
                        sids.Add(text);
                    }

                    break;
            }
        }

        return sids;
    }

    /// <summary>All members of a group. The directory returns at most 1500 values at once, so a large group is read in ranges.</summary>
    private static IReadOnlyCollection<string> ReadMembers(DirectoryEntry group)
    {
        const string range = "member;range=";
        var members = new List<string>();
        while (true)
        {
            using var searcher = new DirectorySearcher(group, "(objectClass=*)", new[] { $"{range}{members.Count}-*" }, System.DirectoryServices.SearchScope.Base);
            var found = searcher.FindOne()?.Properties;
            var name = found?.PropertyNames.Cast<string>().FirstOrDefault(n => n.StartsWith(range, StringComparison.OrdinalIgnoreCase));
            if (name is null || found![name].Count == 0)
            {
                return members;
            }

            members.AddRange(found[name].Cast<object>().Select(v => v.ToString()!));
            if (name.EndsWith("-*", StringComparison.Ordinal))
            {
                return members;
            }
        }
    }

    private static IReadOnlyCollection<string> ReadDirectoryEntryStrings(DirectoryEntry entry, string property)
    {
        var values = entry.Properties[property];
        if (values is null || values.Count == 0)
        {
            return Array.Empty<string>();
        }

        return values
            .Cast<object>()
            .Select(v => v?.ToString())
            .Where(v => !string.IsNullOrWhiteSpace(v))
            .Select(v => v!)
            .ToArray();
    }

    private static DateTimeOffset? ReadDirectoryDate(SearchResult result, string property)
    {
        // generalized time values are UTC; a value that arrives as local time is converted, anything else is taken as UTC
        return ReadProperty(result, property) is DateTime date
            ? new DateTimeOffset(date.Kind == DateTimeKind.Local ? date.ToUniversalTime() : DateTime.SpecifyKind(date, DateTimeKind.Utc))
            : null;
    }

    private static int ReadInt(SearchResult result, string property)
    {
        if (!result.Properties.Contains(property) || result.Properties[property].Count == 0)
        {
            return 0;
        }

        return Convert.ToInt32(result.Properties[property][0], CultureInfo.InvariantCulture);
    }

    private static int ReadInt(DirectoryEntry entry, string property)
    {
        var raw = entry.Properties[property]?.Value;
        return raw is null ? 0 : Convert.ToInt32(raw, CultureInfo.InvariantCulture);
    }

    private static TimeSpan ReadTimeSpan(DirectoryEntry entry, string property)
    {
        var raw = entry.Properties[property]?.Value;
        if (raw is null)
        {
            return TimeSpan.Zero;
        }

        return Helpers.AdIntervals.ToTimeSpan(ConvertLargeInteger(raw));
    }

    private static DateTimeOffset? ConvertToDateTime(object? value)
    {
        if (value is null)
        {
            return null;
        }

        var fileTime = ConvertLargeInteger(value);
        if (fileTime <= 0)
        {
            return null;
        }

        return DateTimeOffset.FromFileTime(fileTime).ToUniversalTime();
    }

    private static long ConvertLargeInteger(object value)
    {
        return value switch
        {
            long longValue => longValue,
            int intValue => intValue,
            _ => TryReadLargeInteger(value, out var converted) ? converted : 0
        };
    }

    private static bool TryReadLargeInteger(object value, out long result)
    {
        result = 0;
        // a DirectoryEntry hands out an IADsLargeInteger as a late-bound COM object: reflection finds no properties on it, IDispatch does
        object? high;
        object? low;
        try
        {
            high = value.GetType().InvokeMember("HighPart", System.Reflection.BindingFlags.GetProperty, null, value, null, CultureInfo.InvariantCulture);
            low = value.GetType().InvokeMember("LowPart", System.Reflection.BindingFlags.GetProperty, null, value, null, CultureInfo.InvariantCulture);
        }
        catch (Exception ex) when (ex is MissingMemberException or System.Reflection.TargetInvocationException or NotSupportedException or ArgumentException)
        {
            return false;
        }

        if (high is null || low is null)
        {
            return false;
        }

        result = ((long)Convert.ToInt32(high, CultureInfo.InvariantCulture) << 32) + (uint)Convert.ToInt32(low, CultureInfo.InvariantCulture);
        return true;
    }

    /// <summary>
    /// Binds without signing to every domain controller: signing counts as required only when every reachable one refuses
    /// (one DC that still accepts an unsigned bind is enough for a relay).
    /// </summary>
    private (bool SigningRequired, int Reached, int Accepting, string? Detail) ProbeLdapSigningRequirement()
    {
        var notes = new List<string>();
        var enforcing = 0;
        var accepting = 0;
        try
        {
            using var domain = GetDomainContext();
            foreach (DomainController controller in domain.DomainControllers)
            {
                using var dc = controller;
                var identifier = new LdapDirectoryIdentifier(dc.Name, 389);
                using var connection = new LdapConnection(identifier)
                {
                    AuthType = AuthType.Negotiate
                };

                connection.SessionOptions.Signing = false;
                connection.SessionOptions.Sealing = false;
                connection.SessionOptions.ProtocolVersion = 3;

                try
                {
                    connection.Bind();
                    connection.SendRequest(new SearchRequest(
                        string.Empty,
                        "(objectClass=*)",
                        System.DirectoryServices.Protocols.SearchScope.Base,
                        Array.Empty<string>()));
                    accepting++;
                    notes.Add($"{dc.Name} accepts unsigned binds");
                }
                catch (LdapException ex) when (ex.ErrorCode == 8 || ex.ErrorCode == 13)
                {
                    enforcing++;
                    notes.Add($"{dc.Name} enforces signing");
                }
                catch (LdapException ex)
                {
                    notes.Add($"{dc.Name} not probed: {ex.Message}");
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Warn($"The LDAP signing probe failed: {ex.Message}");
            return (false, enforcing + accepting, accepting, $"LDAP signing probe error: {ex.Message}");
        }

        var reached = enforcing + accepting;
        if (reached == 0)
        {
            return (false, 0, 0, "No domain controller could be probed for LDAP signing" + (notes.Count > 0 ? ": " + string.Join("; ", notes) : "."));
        }

        return (accepting == 0, reached, accepting, $"LDAP signing probe ({reached} DC): " + string.Join("; ", notes));
    }
}
