using System.DirectoryServices;
using System.Security.AccessControl;
using System.Security.Principal;
using ADSecurityScanner.Core.Adapters.Helpers;
using ADSecurityScanner.Core.Models;
using Microsoft.Win32;

namespace ADSecurityScanner.Core.Adapters;

// Collectors that go beyond reading attributes: the auditing entries (SACL) of sensitive objects, the AD FS key container and
// DNS zone objects, the TLS endpoints of the domain controllers and CAs, and the configuration on the CA hosts.
public sealed partial class SystemDirectoryServicesAdapter
{
    /// <summary>Whether the security privilege is enabled in the token of this process; set once, before the first SACL is read.</summary>
    private static readonly Lazy<bool> SecurityPrivilegeEnabled = new(() => Helpers.TokenPrivilege.TryEnable(Helpers.TokenPrivilege.Security));

    /// <summary>The exception with its type and error code (for example <c>COMException 0x8007200A</c>): the message alone says too little to find the cause.</summary>
    internal static string Describe(Exception ex) => $"{ex.GetType().Name} 0x{ex.HResult:X8}: {ex.Message}";

    private const int MaxDnsZones = 60;
    private const int MaxFederationObjects = 12;
    private const int MaxParallelProbes = 6;
    private static readonly TimeSpan ProbeTimeout = TimeSpan.FromSeconds(6);

    /// <summary>
    /// Reads the SACL of an object. Needs the security privilege (held by Domain Admins on a domain controller); without it
    /// <paramref name="collected"/> is <c>false</c> and nothing can be said about auditing.
    /// </summary>
    private IReadOnlyList<DirectoryAuditEntry> ReadAuditEntries(string dn, out bool collected)
    {
        collected = false;
        _ = SecurityPrivilegeEnabled.Value;
        try
        {
            using var entry = Bind(dn);
            (entry.Options ?? throw new InvalidOperationException("The directory entry has no options.")).SecurityMasks = SecurityMasks.Sacl;
            entry.RefreshCache(new[] { "nTSecurityDescriptor" });
            var security = entry.ObjectSecurity ?? throw new InvalidOperationException("The security descriptor is not readable.");

            var entries = new List<DirectoryAuditEntry>();
            foreach (ActiveDirectoryAuditRule rule in security.GetAuditRules(true, true, typeof(SecurityIdentifier)))
            {
                var sid = (SecurityIdentifier)rule.IdentityReference;
                entries.Add(new DirectoryAuditEntry
                {
                    Principal = ResolveName(sid),
                    PrincipalSid = sid.Value,
                    Success = (rule.AuditFlags & AuditFlags.Success) != 0,
                    Failure = (rule.AuditFlags & AuditFlags.Failure) != 0,
                    Rights = (DirectoryAccessRights)(int)rule.ActiveDirectoryRights,
                    ObjectType = rule.ObjectType == Guid.Empty ? null : rule.ObjectType
                });
            }

            collected = true;
            return entries;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[SystemDirectoryServicesAdapter] SACL of '{dn}' not readable (needs the security privilege, enabled in this process: {(SecurityPrivilegeEnabled.Value ? "yes" : "no")}): {Describe(ex)}");
            return Array.Empty<DirectoryAuditEntry>();
        }
    }

    /// <summary>Adds the AD-integrated DNS zones (with their SACL) and the AD FS key container when they exist.</summary>
    private void CollectDnsZoneAndFederationObjects(string domainNc, Action<string, DirectoryAclKind, bool, bool> add, CancellationToken cancellationToken)
    {
        foreach (var container in new[] { $"CN=MicrosoftDNS,DC=DomainDnsZones,{domainNc}", $"CN=MicrosoftDNS,CN=System,{domainNc}" })
        {
            try
            {
                using var entry = Bind(container);
                using var searcher = new DirectorySearcher(entry)
                {
                    Filter = "(objectClass=dnsZone)",
                    SearchScope = System.DirectoryServices.SearchScope.OneLevel,
                    PageSize = 100
                };
                searcher.PropertiesToLoad.Add("distinguishedName");
                using var results = searcher.FindAll();
                var count = 0;
                foreach (SearchResult result in results)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var dn = ReadString(result, "distinguishedName");
                    if (dn is null || dn.StartsWith("DC=RootDNSServers", StringComparison.OrdinalIgnoreCase) || dn.StartsWith("DC=..", StringComparison.Ordinal))
                    {
                        continue;
                    }

                    if (++count > MaxDnsZones)
                    {
                        break;
                    }

                    add(dn, DirectoryAclKind.DnsZone, false, true);
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // the partition does not exist or is not readable: no zones from this container
                Console.Error.WriteLine($"[SystemDirectoryServicesAdapter] DNS zones in '{container}' skipped: {Describe(ex)}");
            }
        }

        var adfs = $"CN=ADFS,CN=Microsoft,CN=Program Data,{domainNc}";
        try
        {
            if (!DirectoryEntry.Exists($"LDAP://{(string.IsNullOrWhiteSpace(_domain) ? string.Empty : _domain + "/")}{adfs}"))
            {
                return;
            }

            add(adfs, DirectoryAclKind.FederationKey, true, false);
            using var entry = Bind(adfs);
            using var searcher = new DirectorySearcher(entry) { Filter = "(objectClass=*)", SearchScope = System.DirectoryServices.SearchScope.OneLevel, PageSize = 50 };
            searcher.PropertiesToLoad.Add("distinguishedName");
            using var results = searcher.FindAll();
            var count = 0;
            foreach (SearchResult result in results)
            {
                if (ReadString(result, "distinguishedName") is { } dn && ++count <= MaxFederationObjects)
                {
                    add(dn, DirectoryAclKind.FederationKey, true, false);
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Console.Error.WriteLine($"[SystemDirectoryServicesAdapter] AD FS container skipped: {ex.Message}");
        }
    }

    /// <summary>The container System Management of Configuration Manager with its management points; empty when the domain has none.</summary>
    private List<DirectoryObjectAcl> CollectConfigurationManagerObjects(string domainNc, HashSet<string> protectedDns, CancellationToken cancellationToken)
    {
        var objects = new List<DirectoryObjectAcl>();
        var container = $"CN=System Management,CN=System,{domainNc}";
        try
        {
            if (!DirectoryEntry.Exists($"LDAP://{(string.IsNullOrWhiteSpace(_domain) ? string.Empty : _domain + "/")}{container}"))
            {
                return objects;
            }

            // an object without owner and entries says "exists, but not readable": the checks must not take it for a missing component
            objects.Add(ReadDirectoryAcl(container, DirectoryAclKind.ConfigurationManager, true, protectedDns)
                        ?? new DirectoryObjectAcl { DistinguishedName = container, Kind = DirectoryAclKind.ConfigurationManager });
            using var entry = Bind(container);
            using var searcher = new DirectorySearcher(entry)
            {
                Filter = "(objectClass=mSSMSManagementPoint)",
                SearchScope = System.DirectoryServices.SearchScope.Subtree,
                PageSize = 100
            };
            searcher.PropertiesToLoad.Add("distinguishedName");
            searcher.PropertiesToLoad.Add("dNSHostName");
            using var results = searcher.FindAll();
            foreach (SearchResult result in results)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (ReadString(result, "distinguishedName") is { } dn)
                {
                    objects.Add((ReadDirectoryAcl(dn, DirectoryAclKind.ConfigurationManager, true, protectedDns)
                                 ?? new DirectoryObjectAcl { DistinguishedName = dn, Kind = DirectoryAclKind.ConfigurationManager }) with { HostName = ReadString(result, "dNSHostName") });
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Console.Error.WriteLine($"[SystemDirectoryServicesAdapter] Configuration Manager container not fully read: {Describe(ex)}");
            if (objects.Count == 0)
            {
                objects.Add(new DirectoryObjectAcl { DistinguishedName = container, Kind = DirectoryAclKind.ConfigurationManager });
            }
        }

        return objects;
    }

    public Task<IReadOnlyCollection<TlsEndpointInfo>> GetTlsEndpointsAsync(CancellationToken cancellationToken = default) =>
        Cached("GetTlsEndpointsAsync", CollectTlsEndpointsAsync, cancellationToken);

    private async Task<IReadOnlyCollection<TlsEndpointInfo>> CollectTlsEndpointsAsync(CancellationToken cancellationToken)
    {
        var targets = new List<(string Host, int Port, string Role)>();
        try
        {
            foreach (var status in await GetDomainControllerReplicationStatusAsync(cancellationToken))
            {
                if (!string.IsNullOrWhiteSpace(status.Name) && status.Name.Contains('.'))
                {
                    targets.Add((status.Name, 636, "LDAPS"));
                }
            }

            var services = await GetCertificateServicesAsync(cancellationToken);
            foreach (var authority in services.Authorities.Where(a => !string.IsNullOrWhiteSpace(a.DnsHostName)))
            {
                targets.Add((authority.DnsHostName, 443, "CA web enrollment"));
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Console.Error.WriteLine($"[SystemDirectoryServicesAdapter] TLS endpoint targets could not be determined: {ex.Message}");
        }

        using var gate = new SemaphoreSlim(MaxParallelProbes);
        var probes = targets.Distinct().Select(async target =>
        {
            await gate.WaitAsync(cancellationToken);
            try
            {
                return await TlsEndpointProbe.ProbeAsync(target.Host, target.Port, target.Role, ProbeTimeout, cancellationToken);
            }
            finally
            {
                gate.Release();
            }
        });

        return (await Task.WhenAll(probes)).OrderBy(e => e.Role).ThenBy(e => e.Host, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public Task<IReadOnlyCollection<CaHostInfo>> GetCaHostsAsync(CancellationToken cancellationToken = default) =>
        Cached("GetCaHostsAsync", CollectCaHostsAsync, cancellationToken);

    private async Task<IReadOnlyCollection<CaHostInfo>> CollectCaHostsAsync(CancellationToken cancellationToken)
    {
        var hosts = new List<CaHostInfo>();
        try
        {
            var services = await GetCertificateServicesAsync(cancellationToken);
            var controllers = (await GetDomainControllerReplicationStatusAsync(cancellationToken))
                .Select(s => s.Name)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            hosts.AddRange(await LimitedParallel.SelectAsync(
                services.Authorities.Where(a => !string.IsNullOrWhiteSpace(a.DnsHostName)).ToList(),
                authority => CollectCaHostAsync(authority, controllers.Contains(authority.DnsHostName), cancellationToken),
                MaxParallelProbes,
                cancellationToken));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Console.Error.WriteLine($"[SystemDirectoryServicesAdapter] Failed to collect CA host configuration: {ex.Message}");
        }

        return hosts;
    }

    private async Task<CaHostInfo> CollectCaHostAsync(CertificationAuthorityInfo authority, bool isDomainController, CancellationToken cancellationToken)
    {
        var detail = new List<string>();
        uint? editFlags = null;
        uint? interfaceFlags = null;
        IReadOnlyList<string>? disabledExtensions = null;
        var provider = string.Empty;
        var signatureHash = string.Empty;
        uint? auditFilter = null;
        IReadOnlyList<CaAccessEntry> permissions = Array.Empty<CaAccessEntry>();
        var hasRegistry = false;

        try
        {
            using var hklm = RemoteRegistry.Open(authority.DnsHostName);
            using var configuration = hklm.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\{authority.Name}")
                                      ?? throw new InvalidOperationException($"The CA configuration '{authority.Name}' does not exist on the host.");
            hasRegistry = true;
            interfaceFlags = ReadDword(configuration.GetValue("InterfaceFlags"));
            auditFilter = ReadDword(configuration.GetValue("AuditFilter"));

            using (var policy = configuration.OpenSubKey(@"PolicyModules\CertificateAuthority_MicrosoftDefault.Policy"))
            {
                editFlags = ReadDword(policy?.GetValue("EditFlags"));
                disabledExtensions = policy?.GetValue("DisableExtensionList") is string[] list ? list : policy is null ? null : Array.Empty<string>();
            }

            using (var csp = configuration.OpenSubKey("CSP"))
            {
                provider = csp?.GetValue("Provider") as string ?? string.Empty;
                signatureHash = CaCertificateParser.IssuingHash(
                    ReadDword(csp?.GetValue("ProviderType")), csp?.GetValue("CNGHashAlgorithm") as string, ReadDword(csp?.GetValue("HashAlgorithm")));
            }

            if (configuration.GetValue("Security") is byte[] descriptor)
            {
                permissions = CaSecurityDescriptorParser.Parse(descriptor, sid => ResolveName(new SecurityIdentifier(sid)));
            }
            else
            {
                detail.Add("The CA permissions (Security value) could not be read.");
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            detail.Add($"Registry of {authority.DnsHostName} not readable (the Remote Registry service must run and the account needs access): {ex.Message}");
        }

        CaWebEnrollmentInfo? web = null;
        try
        {
            web = await CaWebEnrollmentProbe.ProbeAsync(authority.DnsHostName, ProbeTimeout, cancellationToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            detail.Add($"Web enrollment probe failed: {ex.Message}");
        }

        return new CaHostInfo
        {
            Name = authority.Name,
            Host = authority.DnsHostName,
            IsDomainController = isDomainController,
            HasRegistryData = hasRegistry,
            EditFlags = editFlags,
            InterfaceFlags = interfaceFlags,
            DisabledExtensions = disabledExtensions,
            KeyProvider = provider,
            SignatureHash = signatureHash,
            AuditFilter = auditFilter,
            Permissions = permissions,
            WebEnrollment = web,
            Detail = detail.Count == 0 ? null : string.Join(" ", detail)
        };
    }

    public Task<IReadOnlyCollection<CertificateMappingStatus>> GetCertificateMappingStatusAsync(CancellationToken cancellationToken = default) =>
        Cached("GetCertificateMappingStatusAsync", CollectCertificateMappingStatusAsync, cancellationToken);

    private async Task<IReadOnlyCollection<CertificateMappingStatus>> CollectCertificateMappingStatusAsync(CancellationToken cancellationToken)
    {
        var rows = new List<CertificateMappingStatus>();
        try
        {
            var controllers = (await GetDomainControllerReplicationStatusAsync(cancellationToken)).Select(c => c.Name).ToList();
            rows.AddRange(await LimitedParallel.SelectAsync(controllers, name => Task.Run(() => ReadCertificateMapping(name), cancellationToken), MaxParallelProbes, cancellationToken));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Warn($"The certificate mapping settings of the domain controllers could not be collected: {ex.Message}");
        }

        return rows;
    }

    private static CertificateMappingStatus ReadCertificateMapping(string controller)
    {
        try
        {
            using var hklm = RemoteRegistry.Open(controller);
            using var kdc = hklm.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Kdc");
            using var schannel = hklm.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\SecurityProviders\Schannel");
            var (build, revision) = ReadWindowsBuild(hklm);
            return new CertificateMappingStatus
            {
                DomainController = controller,
                HasData = true,
                StrongCertificateBindingEnforcement = ReadDword(kdc?.GetValue("StrongCertificateBindingEnforcement")) is { } enforcement ? (int)enforcement : null,
                SchannelMappingMethods = ReadDword(schannel?.GetValue("CertificateMappingMethods")),
                Build = build,
                BuildRevision = revision
            };
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return new CertificateMappingStatus { DomainController = controller, Detail = $"Registry of {controller} not readable: {ex.Message}" };
        }
    }

    /// <summary>The patch level of a host. A failure here must not discard the mapping settings that were read.</summary>
    private static (int? Build, int? Revision) ReadWindowsBuild(RegistryKey hklm)
    {
        try
        {
            using var version = hklm.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
            return (int.TryParse(version?.GetValue("CurrentBuildNumber") as string, out var build) ? build : null, (int?)ReadDword(version?.GetValue("UBR")));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return (null, null);
        }
    }

    public Task<IReadOnlyCollection<NetlogonEnforcementStatus>> GetNetlogonEnforcementAsync(CancellationToken cancellationToken = default) =>
        Cached("GetNetlogonEnforcementAsync", CollectNetlogonEnforcementAsync, cancellationToken);

    private async Task<IReadOnlyCollection<NetlogonEnforcementStatus>> CollectNetlogonEnforcementAsync(CancellationToken cancellationToken)
    {
        var rows = new List<NetlogonEnforcementStatus>();
        try
        {
            var controllers = (await GetDomainControllerReplicationStatusAsync(cancellationToken)).Select(c => c.Name).ToList();
            rows.AddRange(await LimitedParallel.SelectAsync(controllers, name => Task.Run(() => ReadNetlogonEnforcement(name), cancellationToken), MaxParallelProbes, cancellationToken));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Warn($"The Netlogon enforcement settings of the domain controllers could not be collected: {ex.Message}");
        }

        return rows;
    }

    private static NetlogonEnforcementStatus ReadNetlogonEnforcement(string controller)
    {
        try
        {
            using var hklm = RemoteRegistry.Open(controller);
            using var parameters = hklm.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters");
            return new NetlogonEnforcementStatus
            {
                DomainController = controller,
                HasData = true,
                FullSecureChannelProtection = ReadDword(parameters?.GetValue("FullSecureChannelProtection")) is { } value ? (int)value : null,
                VulnerableChannelAllowList = parameters?.GetValue("VulnerableChannelAllowList") as string
            };
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return new NetlogonEnforcementStatus { DomainController = controller, Detail = $"Registry of {controller} not readable: {ex.Message}" };
        }
    }

    private static uint? ReadDword(object? value) => value switch
    {
        int i => unchecked((uint)i),
        uint u => u,
        long l => unchecked((uint)l),
        _ => null
    };
}
