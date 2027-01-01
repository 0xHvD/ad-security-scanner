using System.Globalization;
using System.Text.RegularExpressions;
using System.Text.Json;
using System.Text.Json.Serialization;
using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Adapters.Helpers;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Adapters;

/// <summary>
/// Provides deterministic data for local development and testing.
/// </summary>
public sealed class SimulationActiveDirectoryAdapter : IActiveDirectoryAdapter
{
    private readonly SimulationData _data;

    public SimulationActiveDirectoryAdapter(string? seedPath)
    {
        _data = LoadSimulationData(seedPath);
    }

    public Task<IReadOnlyCollection<DomainControllerReplicationStatus>> GetDomainControllerReplicationStatusAsync(CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyCollection<DomainControllerReplicationStatus>>(_data.DomainControllers);

    public Task<IReadOnlyCollection<UserAccountInfo>> GetUserAccountsAsync(CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyCollection<UserAccountInfo>>(_data.Users);

    public Task<PasswordPolicyInfo> GetPasswordPolicyAsync(CancellationToken cancellationToken = default)
        => Task.FromResult(_data.PasswordPolicy);

    public Task<LdapSecuritySettings> GetLdapSecuritySettingsAsync(CancellationToken cancellationToken = default)
        => Task.FromResult(_data.LdapSecurity);

    public Task<InfrastructureProtocolSettings> GetInfrastructureProtocolsAsync(CancellationToken cancellationToken = default)
        => Task.FromResult(_data.ProtocolSettings);

    public Task<IReadOnlyCollection<GroupPolicyObject>> GetGroupPolicyObjectsAsync(CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyCollection<GroupPolicyObject>>(_data.GroupPolicies);

    public Task<AuditPolicyStatus> GetAuditPolicyStatusAsync(CancellationToken cancellationToken = default)
        => Task.FromResult(_data.AuditPolicy);

    public Task<RdpSecurityStatus> GetRdpSecurityStatusAsync(CancellationToken cancellationToken = default)
        => Task.FromResult(_data.RdpSecurity);

    public Task<UncHardeningStatus> GetUncHardeningStatusAsync(CancellationToken cancellationToken = default)
        => Task.FromResult(_data.UncHardening);

    public Task<IReadOnlyCollection<DomainControllerBackupStatus>> GetDomainControllerBackupsAsync(CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyCollection<DomainControllerBackupStatus>>(_data.Backups);

    public Task<IReadOnlyCollection<ActiveDirectorySiteInfo>> GetActiveDirectorySitesAsync(CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyCollection<ActiveDirectorySiteInfo>>(_data.Sites);

    public Task<ScriptEnginePolicyStatus> GetScriptEnginePolicyStatusAsync(CancellationToken cancellationToken = default)
        => Task.FromResult(_data.ScriptEngines);

    public Task<NameResolutionPolicyStatus> GetNameResolutionPolicyStatusAsync(CancellationToken cancellationToken = default)
        => Task.FromResult(_data.NameResolution);

    public Task<IReadOnlyCollection<DomainControllerServiceStatus>> GetDomainControllerServiceStatusAsync(CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyCollection<DomainControllerServiceStatus>>(_data.ServiceStatus);

    public Task<IReadOnlyCollection<DomainTrustInfo>> GetDomainTrustsAsync(CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyCollection<DomainTrustInfo>>(_data.Trusts);

    public Task<IReadOnlyCollection<PrivilegedGroupInfo>> GetPrivilegedGroupsAsync(CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyCollection<PrivilegedGroupInfo>>(_data.PrivilegedGroups);

    public Task<IReadOnlyCollection<FinePasswordPolicyInfo>> GetFineGrainedPasswordPoliciesAsync(CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyCollection<FinePasswordPolicyInfo>>(_data.PasswordSettings);

    public Task<IReadOnlyCollection<DirectoryObjectAcl>> GetDirectoryAclsAsync(CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyCollection<DirectoryObjectAcl>>(_data.DirectoryAcls);

    public Task<IReadOnlyCollection<FileSystemAclInfo>> GetSysvolAclsAsync(CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyCollection<FileSystemAclInfo>>(_data.SysvolAcls);

    public Task<PolicySettingsSnapshot> GetPolicySettingsAsync(CancellationToken cancellationToken = default)
        => Task.FromResult(_data.PolicySettings);

    public Task<GppScanResult> GetGppCredentialsAsync(CancellationToken cancellationToken = default)
        => Task.FromResult(_data.GppCredentials);

    public Task<CertificateServicesInfo> GetCertificateServicesAsync(CancellationToken cancellationToken = default)
        => Task.FromResult(_data.CertificateServices);

    public Task<IReadOnlyCollection<RodcPolicyInfo>> GetRodcPoliciesAsync(CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyCollection<RodcPolicyInfo>>(_data.Rodcs);

    public Task<IReadOnlyCollection<CaCertificateInfo>> GetCaCertificatesAsync(CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyCollection<CaCertificateInfo>>(_data.CaCertificates);

    public Task<IReadOnlyCollection<TlsEndpointInfo>> GetTlsEndpointsAsync(CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyCollection<TlsEndpointInfo>>(_data.TlsEndpoints);

    public Task<IReadOnlyCollection<CertificateMappingStatus>> GetCertificateMappingStatusAsync(CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyCollection<CertificateMappingStatus>>(_data.CertificateMappings);

    public Task<IReadOnlyCollection<NetlogonEnforcementStatus>> GetNetlogonEnforcementAsync(CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyCollection<NetlogonEnforcementStatus>>(_data.NetlogonEnforcement);

    public Task<ManagedServiceAccountScan> GetManagedServiceAccountsAsync(CancellationToken cancellationToken = default)
        => Task.FromResult(_data.ManagedAccounts);

    public Task<GpoFilterMembership> GetGpoFilterMembershipAsync(CancellationToken cancellationToken = default)
        => Task.FromResult(_data.FilterMembership);

    public Task<IReadOnlyDictionary<string, PrincipalKind>> GetPrincipalKindsAsync(IReadOnlyCollection<string> sids, CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyDictionary<string, PrincipalKind>>(_data.PrincipalKinds.Where(k => sids.Contains(k.Key)).ToDictionary(k => k.Key, k => k.Value));

    public Task<GpoContentScanResult> GetGpoContentAsync(CancellationToken cancellationToken = default)
        => Task.FromResult(_data.GpoContent);

    public Task<ExtendedDirectoryInfo> GetExtendedDirectoryInfoAsync(CancellationToken cancellationToken = default)
        => Task.FromResult(_data.Extended);

    public Task<DomainServicesInfo> GetDomainServicesAsync(CancellationToken cancellationToken = default)
        => Task.FromResult(WithSimulatedObjects(_data.DomainServices));

    /// <summary>The Entra accounts and the Configuration Manager servers come from the simulated objects, so that this page and the findings show the same data for every seed.</summary>
    private DomainServicesInfo WithSimulatedObjects(DomainServicesInfo services)
    {
        var accounts = _data.Users.Where(u => EntraObjects.IsEntraConnectAccount(u.SamAccountName)).Select(u => (Name: u.SamAccountName, u.WhenCreated, u.PasswordLastSet))
            .Concat(_data.Computers.Where(c => c.Name.TrimEnd('$').ToUpperInvariant() is "AZUREADSSOACC" or "AZUREADKERBEROS")
                .Select(c => (Name: c.Name.TrimEnd('$') + "$", c.WhenCreated, c.PasswordLastSet)))
            .Select(a =>
            {
                var known = services.EntraObjects.FirstOrDefault(o => o.Name.Equals(a.Name, StringComparison.OrdinalIgnoreCase));
                return new EntraSyncObject { Name = a.Name, Description = known?.Description, WhenCreated = a.WhenCreated ?? known?.WhenCreated, PasswordLastSet = a.PasswordLastSet };
            }).ToList();
        // only servers with a computer account: a seed with its own computers must not show servers that it does not have
        bool Exists(string? host) => _data.Computers.Any(c => c.Name.Equals(host?.Split('.')[0], StringComparison.OrdinalIgnoreCase));
        var exchange = services.ExchangeServers.Where(s => Exists(s.Name)).ToList();
        services = services with
        {
            DhcpServers = services.DhcpServers.Where(s => Exists(s.Name)).ToList(),
            ExchangeServers = exchange,
            ExchangeOrganization = exchange.Count > 0 ? services.ExchangeOrganization : null
        };

        // the same servers that the Configuration Manager checks find
        var servers = ConfigurationManager.Servers(ConfigurationManager.Objects(_data.DirectoryAcls));
        services = services with
        {
            ManagementPoints = services.ManagementPoints.Take(1).SelectMany(p => servers.Select(s => p with { Name = s.Contains('.') ? s : $"{s}.{_data.Domain.DomainName}" })).ToList(),
            ConfigurationManagerSites = servers.Count > 0 ? services.ConfigurationManagerSites : Array.Empty<RegisteredServer>()
        };
        return accounts.Count > 0
            ? services with { EntraObjects = accounts }
            : services with { EntraObjects = accounts, EntraTenantName = null, EntraTenantId = null };
    }

    public Task<IReadOnlyCollection<DomainControllerMaintenance>> GetDomainControllerMaintenanceAsync(CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyCollection<DomainControllerMaintenance>>(_data.Maintenance);

    public Task<IReadOnlyCollection<CaHostInfo>> GetCaHostsAsync(CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyCollection<CaHostInfo>>(_data.CaHosts);

    public Task<DomainInfo> GetDomainInfoAsync(CancellationToken cancellationToken = default)
        => Task.FromResult(_data.Domain);

    public Task<IReadOnlyCollection<DomainControllerInfo>> GetDomainControllersAsync(CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyCollection<DomainControllerInfo>>(_data.DomainControllerDetails);

    public Task<IReadOnlyCollection<WellKnownAccountInfo>> GetWellKnownAccountsAsync(CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyCollection<WellKnownAccountInfo>>(_data.WellKnownAccounts);

    public Task<IReadOnlyCollection<ComputerAccountInfo>> GetComputerAccountsAsync(CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyCollection<ComputerAccountInfo>>(_data.Computers);

    public Task<DnsZoneSecurityStatus> GetDnsZoneSecurityStatusAsync(CancellationToken cancellationToken = default)
        => Task.FromResult(_data.DnsZones);

    public Task<SmbSigningStatus> GetSmbSigningStatusAsync(CancellationToken cancellationToken = default)
        => Task.FromResult(_data.SmbSigning);

    public Task<SysvolReplicationStatus> GetSysvolReplicationStatusAsync(CancellationToken cancellationToken = default)
        => Task.FromResult(_data.SysvolReplication);

    public Task<LdapClientDiscoveryStatus> GetLdapClientDiscoveryStatusAsync(CancellationToken cancellationToken = default)
        => Task.FromResult(_data.LdapDiscovery);

    private static SimulationData LoadSimulationData(string? seedPath)
    {
        if (!string.IsNullOrWhiteSpace(seedPath))
        {
            // a mistyped path must not produce a plausible report from the built-in data
            if (!File.Exists(seedPath))
            {
                throw new FileNotFoundException($"The simulation seed '{seedPath}' does not exist.", seedPath);
            }

            // "@-30d" is a date thirty days before now, "@30d" after it: with absolute dates the simulated accounts would age
            var now = DateTimeOffset.UtcNow;
            var json = Regex.Replace(File.ReadAllText(seedPath), "\"@(-?\\d{1,5})d\"",
                m => JsonSerializer.Serialize(now.AddDays(int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture))));
            var fromFile = JsonSerializer.Deserialize<SimulationData>(json, new JsonSerializerOptions
            {
                PropertyNameCaseInsensitive = true,
                Converters = { new JsonStringEnumConverter() }
            });

            if (fromFile is not null)
            {
                return fromFile.WithDefaults();
            }
        }

        return SimulationData.CreateDefault();
    }

    private sealed record SimulationData(
        List<DomainControllerReplicationStatus> DomainControllers,
        List<UserAccountInfo> Users,
        PasswordPolicyInfo PasswordPolicy,
        LdapSecuritySettings LdapSecurity,
        InfrastructureProtocolSettings ProtocolSettings,
        List<GroupPolicyObject> GroupPolicies,
        AuditPolicyStatus AuditPolicy,
        RdpSecurityStatus RdpSecurity,
        UncHardeningStatus UncHardening,
        List<DomainControllerBackupStatus> Backups,
        List<ActiveDirectorySiteInfo> Sites,
        ScriptEnginePolicyStatus ScriptEngines,
        NameResolutionPolicyStatus NameResolution,
        List<DomainControllerServiceStatus> ServiceStatus,
        DnsZoneSecurityStatus DnsZones,
        SmbSigningStatus SmbSigning,
        SysvolReplicationStatus SysvolReplication,
        LdapClientDiscoveryStatus LdapDiscovery,
        DomainInfo Domain,
        List<ComputerAccountInfo> Computers,
        List<DomainTrustInfo> Trusts,
        List<PrivilegedGroupInfo> PrivilegedGroups,
        List<FinePasswordPolicyInfo> PasswordSettings,
        List<DirectoryObjectAcl> DirectoryAcls,
        List<FileSystemAclInfo> SysvolAcls,
        PolicySettingsSnapshot PolicySettings,
        GppScanResult GppCredentials,
        CertificateServicesInfo CertificateServices,
        List<RodcPolicyInfo> Rodcs,
        List<CaCertificateInfo> CaCertificates,
        List<TlsEndpointInfo> TlsEndpoints,
        List<CaHostInfo> CaHosts,
        List<DomainControllerInfo> DomainControllerDetails,
        List<WellKnownAccountInfo> WellKnownAccounts,
        ExtendedDirectoryInfo Extended = null!,
        DomainServicesInfo DomainServices = null!,
        List<DomainControllerMaintenance> Maintenance = null!,
        List<CertificateMappingStatus> CertificateMappings = null!,
        List<NetlogonEnforcementStatus> NetlogonEnforcement = null!,
        ManagedServiceAccountScan ManagedAccounts = null!,
        GpoContentScanResult GpoContent = null!,
        GpoFilterMembership FilterMembership = null!,
        IReadOnlyDictionary<string, PrincipalKind> PrincipalKinds = null!)
    {
        public SimulationData WithDefaults()
        {
            var defaults = CreateDefault();
            return this with
            {
                DomainControllers = DomainControllers ?? defaults.DomainControllers,
                Users = Users ?? defaults.Users,
                PasswordPolicy = PasswordPolicy ?? defaults.PasswordPolicy,
                LdapSecurity = LdapSecurity ?? defaults.LdapSecurity,
                ProtocolSettings = ProtocolSettings ?? (PolicySettings is null ? defaults.ProtocolSettings : PolicyStatusBuilder.Protocols(PolicySettings)),
                GroupPolicies = GroupPolicies ?? defaults.GroupPolicies,
                // a seed that brings its own policy snapshot gets the status objects derived from it, not those of the built-in snapshot
                AuditPolicy = AuditPolicy ?? (PolicySettings is null ? defaults.AuditPolicy : PolicyStatusBuilder.Audit(PolicySettings, DirectoryAcls ?? defaults.DirectoryAcls)),
                RdpSecurity = RdpSecurity ?? (PolicySettings is null ? defaults.RdpSecurity : PolicyStatusBuilder.Rdp(PolicySettings, GroupPolicies ?? defaults.GroupPolicies)),
                UncHardening = UncHardening ?? (PolicySettings is null ? defaults.UncHardening : PolicyStatusBuilder.Unc(PolicySettings)),
                Backups = Backups ?? defaults.Backups,
                Sites = Sites ?? defaults.Sites,
                ScriptEngines = ScriptEngines ?? (PolicySettings is null ? defaults.ScriptEngines : PolicyStatusBuilder.ScriptEngines(PolicySettings)),
                NameResolution = NameResolution ?? (PolicySettings is null ? defaults.NameResolution : PolicyStatusBuilder.NameResolution(PolicySettings)),
                ServiceStatus = ServiceStatus ?? defaults.ServiceStatus,
                DnsZones = DnsZones ?? defaults.DnsZones,
                SmbSigning = SmbSigning ?? defaults.SmbSigning,
                SysvolReplication = SysvolReplication ?? defaults.SysvolReplication,
                LdapDiscovery = LdapDiscovery ?? defaults.LdapDiscovery,
                Domain = Domain ?? defaults.Domain,
                Computers = Computers ?? defaults.Computers,
                Trusts = Trusts ?? defaults.Trusts,
                PrivilegedGroups = PrivilegedGroups ?? defaults.PrivilegedGroups,
                PasswordSettings = PasswordSettings ?? defaults.PasswordSettings,
                DirectoryAcls = DirectoryAcls ?? defaults.DirectoryAcls,
                SysvolAcls = SysvolAcls ?? defaults.SysvolAcls,
                PolicySettings = PolicySettings ?? defaults.PolicySettings,
                GppCredentials = GppCredentials ?? defaults.GppCredentials,
                CertificateServices = CertificateServices ?? defaults.CertificateServices,
                Rodcs = Rodcs ?? defaults.Rodcs,
                CaCertificates = CaCertificates ?? defaults.CaCertificates,
                TlsEndpoints = TlsEndpoints ?? defaults.TlsEndpoints,
                CaHosts = CaHosts ?? defaults.CaHosts,
                DomainControllerDetails = DomainControllerDetails ?? defaults.DomainControllerDetails,
                WellKnownAccounts = WellKnownAccounts ?? defaults.WellKnownAccounts,
                Extended = Extended ?? defaults.Extended,
                DomainServices = DomainServices ?? defaults.DomainServices,
                Maintenance = Maintenance ?? defaults.Maintenance,
                CertificateMappings = CertificateMappings ?? defaults.CertificateMappings,
                NetlogonEnforcement = NetlogonEnforcement ?? defaults.NetlogonEnforcement,
                ManagedAccounts = ManagedAccounts ?? defaults.ManagedAccounts,
                GpoContent = GpoContent ?? defaults.GpoContent,
                FilterMembership = FilterMembership ?? defaults.FilterMembership,
                PrincipalKinds = PrincipalKinds ?? defaults.PrincipalKinds
            };
        }


        private const string DomainSid = "S-1-5-21-1004336348-1177238915-682003330";
        private const string DomainDn = "DC=lab,DC=local";

        private static readonly Guid LapsLegacyPasswordGuid = Guid.Parse("e48d0154-bcf8-11d1-8702-00c04fb96050");
        private static readonly Guid WindowsLapsPasswordGuid = Guid.Parse("b9b6b3c4-8b0e-4c1f-a8d2-5f1d6a4c9e11");
        private static readonly Guid ReplicationGetChanges = Guid.Parse("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2");
        private static readonly Guid ReplicationGetChangesAll = Guid.Parse("1131f6ad-9c07-11d1-f79f-00c04fc2dcd2");

        private static DirectoryAclEntry Ace(string principal, string sid, DirectoryAccessRights rights, Guid? objectType = null, bool inherited = false) =>
            new() { Principal = principal, PrincipalSid = sid, Rights = rights, ObjectType = objectType, IsInherited = inherited };

        private static List<DirectoryObjectAcl> CreateSimulatedDirectoryAcls()
        {
            // The domain root is audited for writes; AdminSDHolder, the privileged groups and the Domain Controllers OU
            // have a readable SACL without entries, so no directory change event is ever written for them.
            var audited = CreateSimulatedDirectoryAclsCore()
                .Select(acl => acl.Kind switch
                {
                    DirectoryAclKind.DomainRoot => acl with
                    {
                        AuditCollected = true,
                        AuditEntries = new[]
                        {
                            new DirectoryAuditEntry { Principal = "Everyone", PrincipalSid = "S-1-1-0", Success = true, Rights = DirectoryAccessRights.WriteProperty | DirectoryAccessRights.WriteDacl | DirectoryAccessRights.WriteOwner }
                        }
                    },
                    DirectoryAclKind.AdminSdHolder or DirectoryAclKind.PrivilegedGroup or DirectoryAclKind.DomainControllersOu => acl with { AuditCollected = true },
                    _ => acl
                })
                .ToList();

            const string zone = "DC=lab.local,CN=MicrosoftDNS,DC=DomainDnsZones," + DomainDn;
            audited.Add(new DirectoryObjectAcl
            {
                DistinguishedName = zone,
                Kind = DirectoryAclKind.DnsZone,
                OwnerSid = DomainSid + "-512",
                OwnerName = "LAB\\Domain Admins",
                Entries = new[] { Ace("LAB\\Domain Admins", DomainSid + "-512", DirectoryAccessRights.GenericAll), Ace("LAB\\DnsAdmins", DomainSid + "-1101", DirectoryAccessRights.GenericAll) },
                AuditCollected = true
            });

            const string adfs = "CN=ADFS,CN=Microsoft,CN=Program Data," + DomainDn;
            audited.Add(new DirectoryObjectAcl
            {
                DistinguishedName = adfs,
                Kind = DirectoryAclKind.FederationKey,
                OwnerSid = DomainSid + "-512",
                OwnerName = "LAB\\Domain Admins",
                Entries = new[]
                {
                    Ace("LAB\\Domain Admins", DomainSid + "-512", DirectoryAccessRights.GenericAll),
                    Ace("NT AUTHORITY\\SYSTEM", "S-1-5-18", DirectoryAccessRights.GenericAll)
                }
            });
            audited.Add(new DirectoryObjectAcl
            {
                DistinguishedName = "CN=a1b2c3d4-0000-4000-8000-1234567890ab," + adfs,
                Kind = DirectoryAclKind.FederationKey,
                OwnerSid = DomainSid + "-512",
                OwnerName = "LAB\\Domain Admins",
                Entries = new[]
                {
                    Ace("LAB\\Domain Admins", DomainSid + "-512", DirectoryAccessRights.GenericAll),
                    Ace("NT AUTHORITY\\SYSTEM", "S-1-5-18", DirectoryAccessRights.GenericAll),
                    Ace("LAB\\svc_adfs", DomainSid + "-1188", DirectoryAccessRights.GenericAll),
                    Ace("LAB\\Helpdesk Tier2", DomainSid + "-1150", DirectoryAccessRights.ReadProperty)
                }
            });

            // Configuration Manager: SRV-APP01 is the site server; the installation gave the rights to an administrator and all computers as well
            const string systemManagement = "CN=System Management,CN=System," + DomainDn;
            var siteServer = Ace("LAB\\SRV-APP01$", DomainSid + "-1190", DirectoryAccessRights.GenericAll);
            audited.Add(new DirectoryObjectAcl
            {
                DistinguishedName = systemManagement,
                Kind = DirectoryAclKind.ConfigurationManager,
                OwnerSid = DomainSid + "-512",
                OwnerName = "LAB\\Domain Admins",
                Entries = new[]
                {
                    Ace("LAB\\Domain Admins", DomainSid + "-512", DirectoryAccessRights.GenericAll),
                    siteServer,
                    Ace("LAB\\Domain Computers", DomainSid + "-515", DirectoryAccessRights.GenericAll),
                    Ace("LAB\\FileOps Team", DomainSid + "-1170", DirectoryAccessRights.GenericWrite)
                }
            });
            audited.Add(new DirectoryObjectAcl
            {
                DistinguishedName = "CN=SMS-MP-LAB-SRV-APP01.LAB.LOCAL," + systemManagement,
                Kind = DirectoryAclKind.ConfigurationManager,
                HostName = "srv-app01.lab.local",
                OwnerSid = DomainSid + "-1190",
                OwnerName = "LAB\\SRV-APP01$",
                Entries = new[] { siteServer }
            });
            return audited;
        }

        private static List<DirectoryObjectAcl> CreateSimulatedDirectoryAclsCore()
        {
            var administrators = Ace("BUILTIN\\Administrators", "S-1-5-32-544", DirectoryAccessRights.GenericAll);
            var domainAdmins = Ace("LAB\\Domain Admins", DomainSid + "-512", DirectoryAccessRights.GenericAll);
            var system = Ace("NT AUTHORITY\\SYSTEM", "S-1-5-18", DirectoryAccessRights.GenericAll);

            return new List<DirectoryObjectAcl>
            {
                new()
                {
                    DistinguishedName = DomainDn,
                    Kind = DirectoryAclKind.DomainRoot,
                    OwnerSid = DomainSid + "-512",
                    OwnerName = "LAB\\Domain Admins",
                    Entries = new[]
                    {
                        administrators, domainAdmins, system,
                        Ace("NT AUTHORITY\\ENTERPRISE DOMAIN CONTROLLERS", "S-1-5-9", DirectoryAccessRights.ExtendedRight, ReplicationGetChanges),
                        Ace("LAB\\Domain Controllers", DomainSid + "-516", DirectoryAccessRights.ExtendedRight, ReplicationGetChangesAll),
                        Ace("LAB\\MSOL_4f2a91c3", DomainSid + "-1142", DirectoryAccessRights.ExtendedRight, ReplicationGetChanges),
                        Ace("LAB\\MSOL_4f2a91c3", DomainSid + "-1142", DirectoryAccessRights.ExtendedRight, ReplicationGetChangesAll),
                        Ace("LAB\\svc_backup_sync", DomainSid + "-1177", DirectoryAccessRights.ExtendedRight, ReplicationGetChanges),
                        Ace("LAB\\svc_backup_sync", DomainSid + "-1177", DirectoryAccessRights.ExtendedRight, ReplicationGetChangesAll),
                        Ace("LAB\\Reporting Tool", DomainSid + "-1185", DirectoryAccessRights.ExtendedRight, ReplicationGetChanges),
                        Ace("LAB\\Exchange Windows Permissions", DomainSid + "-1121", DirectoryAccessRights.WriteDacl)
                    }
                },
                new()
                {
                    DistinguishedName = "CN=AdminSDHolder,CN=System," + DomainDn,
                    Kind = DirectoryAclKind.AdminSdHolder,
                    OwnerSid = DomainSid + "-512",
                    OwnerName = "LAB\\Domain Admins",
                    Entries = new[]
                    {
                        administrators, domainAdmins, system,
                        Ace("NT AUTHORITY\\Authenticated Users", "S-1-5-11", DirectoryAccessRights.GenericRead),
                        Ace("LAB\\Helpdesk Tier2", DomainSid + "-1150", DirectoryAccessRights.GenericAll)
                    }
                },
                new()
                {
                    DistinguishedName = "OU=Domain Controllers," + DomainDn,
                    Kind = DirectoryAclKind.DomainControllersOu,
                    OwnerSid = DomainSid + "-512",
                    OwnerName = "LAB\\Domain Admins",
                    Entries = new[]
                    {
                        administrators, domainAdmins, system,
                        Ace("LAB\\Server Admins", DomainSid + "-1160", DirectoryAccessRights.GenericWrite)
                    }
                },
                new()
                {
                    DistinguishedName = "CN=Policies,CN=System," + DomainDn,
                    Kind = DirectoryAclKind.GroupPolicyContainer,
                    OwnerSid = DomainSid + "-512",
                    OwnerName = "LAB\\Domain Admins",
                    Entries = new[]
                    {
                        administrators, domainAdmins, system,
                        Ace("LAB\\Group Policy Creator Owners", DomainSid + "-520", DirectoryAccessRights.CreateChild)
                    }
                },
                new()
                {
                    DistinguishedName = "CN=Domain Admins,CN=Users," + DomainDn,
                    Kind = DirectoryAclKind.PrivilegedGroup,
                    OwnerSid = DomainSid + "-1150",
                    OwnerName = "LAB\\Helpdesk Tier2",
                    Entries = new[] { administrators, domainAdmins, system }
                },
                new()
                {
                    DistinguishedName = "OU=Workstations," + DomainDn,
                    Kind = DirectoryAclKind.OrganizationalUnit,
                    OwnerSid = DomainSid + "-512",
                    OwnerName = "LAB\\Domain Admins",
                    Entries = new[]
                    {
                        Ace("LAB\\Helpdesk Tier2", DomainSid + "-1150", DirectoryAccessRights.GenericAll),
                        // the delegation of Set-AdmPwdReadPasswordPermission: read of the confidential LAPS attribute
                        Ace("LAB\\Helpdesk Tier2", DomainSid + "-1150", DirectoryAccessRights.ReadProperty | DirectoryAccessRights.ExtendedRight, LapsLegacyPasswordGuid)
                    }
                },
                new()
                {
                    DistinguishedName = "OU=Staff," + DomainDn,
                    Kind = DirectoryAclKind.OrganizationalUnit,
                    OwnerSid = DomainSid + "-512",
                    OwnerName = "LAB\\Domain Admins",
                    Entries = new[] { Ace("Everyone", "S-1-1-0", DirectoryAccessRights.Delete | DirectoryAccessRights.DeleteTree) with { IsAllow = false } }
                },
                new()
                {
                    DistinguishedName = "CN=DC01,OU=Domain Controllers," + DomainDn,
                    Kind = DirectoryAclKind.DomainControllerObject,
                    OwnerSid = DomainSid + "-1105",
                    OwnerName = "LAB\\Helpdesk",
                    Entries = new[] { Ace("LAB\\Helpdesk", DomainSid + "-1105", DirectoryAccessRights.GenericWrite) }
                },
                new()
                {
                    DistinguishedName = "CN=DC02,OU=Domain Controllers," + DomainDn,
                    Kind = DirectoryAclKind.DomainControllerObject,
                    OwnerSid = DomainSid + "-512",
                    OwnerName = "LAB\\Domain Admins",
                    Entries = new[] { domainAdmins, system }
                },
                new()
                {
                    DistinguishedName = "OU=Servers," + DomainDn,
                    Kind = DirectoryAclKind.OrganizationalUnit,
                    OwnerSid = DomainSid + "-512",
                    OwnerName = "LAB\\Domain Admins",
                    ContainsProtectedObjects = true,
                    Entries = new[]
                    {
                        Ace("LAB\\Domain Users", DomainSid + "-513", DirectoryAccessRights.WriteProperty),
                        Ace("LAB\\FileOps Team", DomainSid + "-1170", DirectoryAccessRights.WriteDacl)
                    }
                }
            };
        }

        private static List<FileSystemAclInfo> CreateSimulatedSysvolAcls()
        {
            static FileSystemAclEntry Entry(string principal, string sid, bool canWrite, string rights) =>
                new() { Principal = principal, PrincipalSid = sid, CanWrite = canWrite, Rights = rights };

            return new List<FileSystemAclInfo>
            {
                new()
                {
                    Path = @"\\lab.local\SYSVOL\lab.local\Policies",
                    Entries = new[]
                    {
                        Entry("NT AUTHORITY\\SYSTEM", "S-1-5-18", true, "FullControl"),
                        Entry("BUILTIN\\Administrators", "S-1-5-32-544", true, "FullControl"),
                        Entry("LAB\\Group Policy Creator Owners", DomainSid + "-520", true, "Modify"),
                        Entry("NT AUTHORITY\\Authenticated Users", "S-1-5-11", true, "Modify")
                    }
                },
                new()
                {
                    Path = @"\\lab.local\SYSVOL\lab.local\scripts",
                    Entries = new[]
                    {
                        Entry("NT AUTHORITY\\SYSTEM", "S-1-5-18", true, "FullControl"),
                        Entry("BUILTIN\\Administrators", "S-1-5-32-544", true, "FullControl"),
                        Entry("LAB\\Script Editors", DomainSid + "-1190", true, "Modify"),
                        Entry("NT AUTHORITY\\Authenticated Users", "S-1-5-11", false, "ReadAndExecute")
                    }
                },
                new()
                {
                    Path = @"\\lab.local\NETLOGON",
                    Entries = new[]
                    {
                        Entry("NT AUTHORITY\\SYSTEM", "S-1-5-18", true, "FullControl"),
                        Entry("BUILTIN\\Administrators", "S-1-5-32-544", true, "FullControl"),
                        Entry("NT AUTHORITY\\Authenticated Users", "S-1-5-11", false, "ReadAndExecute")
                    }
                }
            };
        }

        private static PolicyValue Dword(string key, string name, long value, PolicyHive hive = PolicyHive.Machine) =>
            new() { Hive = hive, Key = PolicyValue.NormalizeKey(key), Name = name.ToLowerInvariant(), Number = value };

        private static PolicyValue Text(string key, string name, string value) =>
            new() { Key = PolicyValue.NormalizeKey(key), Name = name.ToLowerInvariant(), Text = value };

        private static PolicyValue Right(string right, params string[] accounts) =>
            new() { Key = PolicyValue.UserRightsKey, Name = right, Text = string.Join('|', accounts) };

        private static PolicyValue RestrictedGroup(string groupSid, params string[] members) =>
            new() { Key = PolicyValue.GroupMembershipKey, Name = groupSid.ToLowerInvariant() + "__members", Text = string.Join('|', members) };

        private static PolicySettingsSnapshot CreateSimulatedPolicySettings()
        {
            const string netlogon = @"system\currentcontrolset\services\netlogon\parameters";
            const string terminalServices = @"software\policies\microsoft\windows nt\terminal services";
            const string scriptBlock = @"software\policies\microsoft\windows\powershell\scriptblocklogging";
            const string processAudit = @"software\microsoft\windows\currentversion\policies\system\audit";
            const string asrRules = @"software\policies\microsoft\windows defender\windows defender exploit guard\asr\rules";
            const string recoveryConsole = @"software\microsoft\windows nt\currentversion\setup\recoveryconsole";
            const string lsa = @"system\currentcontrolset\control\lsa";
            const string msv1 = @"system\currentcontrolset\control\lsa\msv1_0";
            const string server = @"system\currentcontrolset\services\lanmanserver\parameters";
            const string workstation = @"system\currentcontrolset\services\lanmanworkstation\parameters";
            const string wdigest = @"system\currentcontrolset\control\securityproviders\wdigest";
            const string lsaPolicy = @"software\policies\microsoft\windows\system";
            const string installer = @"software\policies\microsoft\windows\installer";
            const string winrmService = @"software\policies\microsoft\windows\winrm\service";

            var domainPolicy = Guid.Parse("31b2f340-016d-11d2-945f-00c04fb984f9");
            var dcPolicy = Guid.Parse("6ac1786c-016f-11d2-945f-00c04fb984f9");
            var workstationHardening = Guid.Parse("aaaaaaaa-0000-0000-0000-000000000003");
            var legacyDeployment = Guid.Parse("aaaaaaaa-0000-0000-0000-000000000004");
            var wdigestCompat = Guid.Parse("aaaaaaaa-0000-0000-0000-000000000005");
            var timeSettings = Guid.Parse("aaaaaaaa-0000-0000-0000-000000000006");
            const string w32Parameters = @"software\policies\microsoft\w32time\parameters";
            const string w32Config = @"software\policies\microsoft\w32time\config";
            const string windowsUpdate = @"software\policies\microsoft\windows\windowsupdate";
            const string eventLogSecurity = @"software\policies\microsoft\windows\eventlog\security";
            var wsusPolicy = Guid.Parse("aaaaaaaa-0000-0000-0000-000000000007");
            var clientPilot = Guid.Parse("aaaaaaaa-0000-0000-0000-000000000008");
            var fileServers = Guid.Parse("aaaaaaaa-0000-0000-0000-000000000009");
            var oldPrinters = Guid.Parse("aaaaaaaa-0000-0000-0000-00000000000a");
            var pilotEmpty = Guid.Parse("aaaaaaaa-0000-0000-0000-00000000000b");
            const string firewall = @"software\policies\microsoft\windowsfirewall";

            static PolicyValue Audit(string key, string name, int setting) => new() { Key = key, Name = name, Number = setting };

            return new PolicySettingsSnapshot
            {
                HasData = true,
                Detail = "Simulated Group Policy settings.",
                DomainDn = DomainDn,
                DomainControllersOuDn = "OU=Domain Controllers," + DomainDn,
                Gpos = new[]
                {
                    new GpoPolicySettings
                    {
                        Id = domainPolicy, Name = "Default Domain Policy",
                        Values = new[]
                        {
                            Dword(lsa, "LmCompatibilityLevel", 2), Dword(workstation, "RequireSecuritySignature", 0),
                            new PolicyValue { Key = PolicyValue.KerberosKey, Name = "maxticketage", Number = 24 },
                            new PolicyValue { Key = PolicyValue.KerberosKey, Name = "maxclockskew", Number = 5 },
                            new PolicyValue { Key = PolicyValue.KerberosKey, Name = "ticketvalidateclient", Number = 0 },
                            new PolicyValue { Key = PolicyValue.SystemAccessKey, Name = "minimumpasswordlength", Number = 8 },
                            new PolicyValue { Key = PolicyValue.SystemAccessKey, Name = "passwordcomplexity", Number = 1 },
                            new PolicyValue { Key = PolicyValue.SystemAccessKey, Name = "passwordhistorysize", Number = 12 },
                            new PolicyValue { Key = PolicyValue.SystemAccessKey, Name = "lockoutbadcount", Number = 0 },
                            new PolicyValue { Key = PolicyValue.SystemAccessKey, Name = "cleartextpassword", Number = 1 },
                            Dword(lsa, "RestrictAnonymousSAM", 1)
                        }
                    },
                    new GpoPolicySettings
                    {
                        Id = dcPolicy, Name = "Default Domain Controllers Policy",
                        Values = new[]
                        {
                            Dword(lsa, "LmCompatibilityLevel", 3),
                            Dword(server, "RequireSecuritySignature", 0),
                            Dword(msv1, "AuditReceivingNTLMTraffic", 2),
                            Dword(lsa, "EveryoneIncludesAnonymous", 1),
                            // legacy account management auditing (success) only; no directory change auditing
                            Audit(PolicyValue.LegacyAuditKey, "auditaccountmanage", 1),
                            Audit(PolicyValue.LegacyAuditKey, "auditlogonevents", 3),
                            Dword(lsa, "RestrictAnonymous", 0),
                            Right("seinteractivelogonright", "S-1-5-32-544", "S-1-5-32-545"),
                            Right("sedebugprivilege", "S-1-5-32-544"),
                            Right("seloaddriverprivilege", "S-1-5-32-544", "S-1-5-32-550"),
                            Audit(PolicyValue.AdvancedAuditKey, "0cce923f-69ae-11d9-bed3-505054503030", 3),
                            Audit(PolicyValue.AdvancedAuditKey, "0cce9215-69ae-11d9-bed3-505054503030", 1),
                            Dword(@"software\policies\microsoft\windows\deviceguard", "EnableVirtualizationBasedSecurity", 1),
                            Text(server, "NullSessionPipes", "browser|spoolss")
                        }
                    },
                    new GpoPolicySettings
                    {
                        Id = workstationHardening, Name = "Workstation Hardening",
                        Values = new[]
                        {
                            Dword(lsaPolicy, "RunAsPPL", 1),
                            Right("sedenyinteractivelogonright", DomainSid + "-512"),
                            RestrictedGroup("S-1-5-32-544", DomainSid + "-512", DomainSid + "-513")
                        }
                    },
                    new GpoPolicySettings
                    {
                        Id = legacyDeployment, Name = "Legacy Software Deployment",
                        Values = new[]
                        {
                            Dword(installer, "AlwaysInstallElevated", 1),
                            Dword(installer, "AlwaysInstallElevated", 1, PolicyHive.User),
                            Dword(winrmService, "AllowUnencryptedTraffic", 1),
                            Dword(winrmService, "AllowAutoConfig", 1),
                            Text(winrmService, "IPv4Filter", "*"),
                            Dword(lsa, "LimitBlankPasswordUse", 0),
                            Dword(lsa, "NoLMHash", 0),
                            Dword(netlogon, "DisablePasswordChange", 1),
                            Dword(terminalServices, "fDenyTSConnections", 0),   // Remote Desktop on for every machine of the domain, domain controllers included
                            Dword(terminalServices, "UserAuthentication", 0),
                            Dword(terminalServices, "SecurityLayer", 1),
                            Right("sedebugprivilege", "S-1-5-32-544", "S-1-5-11"),
                            Dword(scriptBlock, "EnableScriptBlockLogging", 1),
                            Dword(processAudit, "ProcessCreationIncludeCmdLine_Enabled", 0),
                            Text(asrRules, "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2", "2")
                        }
                    },
                    new GpoPolicySettings
                    {
                        Id = timeSettings, Name = "Time Settings",
                        Values = new[]
                        {
                            Text(w32Parameters, "Type", "NTP"),
                            Text(w32Parameters, "NtpServer", "time.example.org,0x9"),
                            Dword(w32Config, "MaxPosPhaseCorrection", 4294967295),
                            Dword(w32Config, "MaxNegPhaseCorrection", 172800)
                        }
                    },
                    new GpoPolicySettings
                    {
                        Id = wsusPolicy, Name = "WSUS Client Settings",
                        Values = new[]
                        {
                            Text(windowsUpdate, "WUServer", "http://wsus.lab.local:8530"),
                            Dword(windowsUpdate + @"\au", "UseWUServer", 1),
                            Dword(eventLogSecurity, "MaxSize", 102400)
                        }
                    },
                    new GpoPolicySettings
                    {
                        Id = clientPilot, Name = "Client Hardening Pilot (Laptops)",
                        Values = new[]
                        {
                            Dword(lsa, "LmCompatibilityLevel", 5), Dword(lsa, "NoLMHash", 1), Dword(lsa, "RunAsPPL", 1), Dword(wdigest, "UseLogonCredential", 0),
                            Dword(workstation, "RequireSecuritySignature", 1), Dword(workstation, "EnableSecuritySignature", 1), Dword(server, "SMB1", 0),
                            Dword(firewall + @"\domainprofile", "EnableFirewall", 1), Dword(firewall + @"\privateprofile", "EnableFirewall", 1), Dword(firewall + @"\publicprofile", "EnableFirewall", 1),
                            Dword(@"software\microsoft\windows\currentversion\policies\system", "EnableLUA", 1), Dword(@"software\microsoft\windows\currentversion\policies\system", "FilterAdministratorToken", 1),
                            Dword(@"software\microsoft\windows\currentversion\policies\system", "LocalAccountTokenFilterPolicy", 0),
                            Audit(PolicyValue.AdvancedAuditKey, "0cce923f-69ae-11d9-bed3-505054503030", 3),
                            Right("seremoteinteractivelogonright", "S-1-5-32-544", "S-1-5-32-555"),
                            Right("sedebugprivilege", "S-1-5-32-544")
                        }
                    },
                    new GpoPolicySettings
                    {
                        Id = fileServers, Name = "File Server Management",
                        Values = new[] { Dword(server, "AutoDisconnect", 15) }
                    },
                    new GpoPolicySettings
                    {
                        Id = wdigestCompat, Name = "Legacy SSO Compatibility",
                        Values = new[] { Dword(wdigest, "UseLogonCredential", 1), Dword(recoveryConsole, "SecurityLevel", 1) }
                    },
                    new GpoPolicySettings { Id = oldPrinters, Name = "Old Printer Mapping" },
                    new GpoPolicySettings { Id = pilotEmpty, Name = "Pilot Settings (Empty)" }
                },
                Containers = new[]
                {
                    new GpoContainer { DistinguishedName = DomainDn, Links = new[] { new GpoLink(domainPolicy), new GpoLink(legacyDeployment) } },
                    new GpoContainer { DistinguishedName = "OU=Domain Controllers," + DomainDn, Links = new[] { new GpoLink(dcPolicy), new GpoLink(timeSettings), new GpoLink(wsusPolicy) } },
                    new GpoContainer { DistinguishedName = "OU=Workstations," + DomainDn, Links = new[] { new GpoLink(workstationHardening), new GpoLink(wdigestCompat) } },
                    new GpoContainer { DistinguishedName = "OU=Laptops," + DomainDn, Links = new[] { new GpoLink(clientPilot), new GpoLink(pilotEmpty) } },
                    new GpoContainer { DistinguishedName = "OU=Servers," + DomainDn, Links = new[] { new GpoLink(fileServers) } },
                    new GpoContainer { DistinguishedName = "OU=Legacy,OU=Servers," + DomainDn, BlocksInheritance = true }
                }
            };
        }

        private static FileSystemAclInfo ContentAcl(string path, params (string Name, string Sid, bool Write)[] entries) => new()
        {
            Path = path,
            Entries = entries.Select(e => new FileSystemAclEntry
            {
                Principal = e.Name, PrincipalSid = e.Sid, CanWrite = e.Write, Rights = e.Write ? "Modify" : "ReadAndExecute"
            }).ToList()
        };

        /// <summary>What the simulated GPOs deliver: a software package that every user can replace, a logon script with a password, ...</summary>
        private static GpoContentScanResult CreateSimulatedGpoContent()
        {
            const string policies = @"\\lab.local\SYSVOL\lab.local\Policies";
            string Folder(string id) => $@"{policies}\{{{id}}}";
            var administrators = ("BUILTIN\\Administrators", "S-1-5-32-544", true);
            var system = ("NT AUTHORITY\\SYSTEM", "S-1-5-18", true);
            var domainAdmins = ("LAB\\Domain Admins", DomainSid + "-512", true);

            GpoFolderInfo Gpo(string id, string name, long adVersion = 65537, long? sysvolVersion = 65537, bool exists = true, bool hasSettings = true) =>
                new() { Id = Guid.Parse(id), Name = name, AdVersion = adVersion, SysvolVersion = exists ? sysvolVersion : null, FolderExists = exists, HasSettings = exists && hasSettings };

            return new GpoContentScanResult
            {
                HasData = true,
                Detail = "Simulated SYSVOL content.",
                FilesScanned = 14,
                Gpos = new[]
                {
                    Gpo("31b2f340-016d-11d2-945f-00c04fb984f9", "Default Domain Policy"),
                    Gpo("6ac1786c-016f-11d2-945f-00c04fb984f9", "Default Domain Controllers Policy"),
                    Gpo("aaaaaaaa-0000-0000-0000-000000000003", "Workstation Hardening", adVersion: 65539, sysvolVersion: 65537),   // edited on a DC that has not replicated yet
                    Gpo("aaaaaaaa-0000-0000-0000-000000000004", "Legacy Software Deployment"),
                    Gpo("aaaaaaaa-0000-0000-0000-000000000005", "Legacy SSO Compatibility"),
                    Gpo("aaaaaaaa-0000-0000-0000-000000000006", "Time Settings"),
                    Gpo("aaaaaaaa-0000-0000-0000-000000000007", "WSUS Client Settings"),
                    Gpo("aaaaaaaa-0000-0000-0000-000000000008", "Client Hardening Pilot (Laptops)"),
                    Gpo("aaaaaaaa-0000-0000-0000-000000000009", "File Server Management"),
                    Gpo("aaaaaaaa-0000-0000-0000-00000000000a", "Old Printer Mapping", exists: false),
                    Gpo("aaaaaaaa-0000-0000-0000-00000000000b", "Pilot Settings (Empty)", hasSettings: false)
                },
                Items = new GpoContentItem[]
                {
                    new()
                    {
                        GpoId = Guid.Parse("aaaaaaaa-0000-0000-0000-000000000004"), GpoName = "Legacy Software Deployment", Kind = GpoContentKind.SoftwarePackage,
                        Source = "Software installation", Name = "Legacy Accounting Client", Path = @"\\fs01.lab.local\deploy$\accounting-setup.msi",
                        Location = GpoPathLocation.Share, Server = "fs01.lab.local",
                        Acl = ContentAcl(@"\\fs01.lab.local\deploy$\accounting-setup.msi", administrators, system, ("LAB\\Domain Users", DomainSid + "-513", true))
                    },
                    new()
                    {
                        GpoId = Guid.Parse("aaaaaaaa-0000-0000-0000-000000000003"), GpoName = "Workstation Hardening", Kind = GpoContentKind.LogonScript,
                        Source = @"User\Scripts\scripts.ini", Path = Folder("aaaaaaaa-0000-0000-0000-000000000003") + @"\User\Scripts\Logon\map-drives.bat",
                        Location = GpoPathLocation.GpoFolder,
                        Acl = ContentAcl(Folder("aaaaaaaa-0000-0000-0000-000000000003") + @"\User\Scripts\Logon\map-drives.bat", administrators, system, domainAdmins),
                        CredentialHints = new[] { "map-drives.bat, line 7: a password is passed to net use" }
                    },
                    new()
                    {
                        GpoId = Guid.Parse("aaaaaaaa-0000-0000-0000-000000000009"), GpoName = "File Server Management", Kind = GpoContentKind.ScheduledTask,
                        Source = @"Machine\Preferences\ScheduledTasks\ScheduledTasks.xml", Name = "Nightly cleanup", Path = @"C:\Tools\cleanup.cmd",
                        Arguments = "-user svc_cleanup -p ***", RunAs = @"LAB\svc_cleanup", Location = GpoPathLocation.Local,
                        CredentialHints = new[] { "the task arguments contain a password" }
                    },
                    new()
                    {
                        GpoId = Guid.Parse("aaaaaaaa-0000-0000-0000-000000000006"), GpoName = "Time Settings", Kind = GpoContentKind.StartupScript,
                        Source = @"Machine\Scripts\scripts.ini", Path = @"\\fs01.lab.local\scripts$\time-fix.ps1", Location = GpoPathLocation.Share, Server = "fs01.lab.local",
                        Acl = ContentAcl(@"\\fs01.lab.local\scripts$\time-fix.ps1", administrators, system, ("LAB\\Helpdesk Tier2", DomainSid + "-1150", true))
                    },
                    new()
                    {
                        GpoId = Guid.Parse("aaaaaaaa-0000-0000-0000-000000000008"), GpoName = "Client Hardening Pilot (Laptops)", Kind = GpoContentKind.FileCopy,
                        Source = @"Machine\Preferences\Files\Files.xml", Name = "Support tool", Path = @"\\files.partner-old.example\share\tool.exe",
                        Location = GpoPathLocation.Share, Server = "files.partner-old.example"
                    }
                },
                MorphedItems = new[] { @"Workstation Hardening: User\Scripts\Logon\NtFrs-0000a1b2-0000-0001" },
                OrphanedFolders = new[] { "{deadbeef-0000-4000-8000-0000000000aa}" }
            };
        }

        /// <summary>One gMSA that sits in Backup Operators and may be retrieved by a server group, one in Domain Admins that every computer may retrieve.</summary>
        private static ManagedServiceAccountScan CreateSimulatedManagedAccounts() => new()
        {
            HasData = true,
            Detail = "Simulated managed service accounts.",
            Accounts = new ManagedServiceAccountInfo[]
            {
                new()
                {
                    Name = "gmsa_backup$", Kind = ManagedServiceAccountKind.Group, DistinguishedName = "CN=gmsa_backup,CN=Managed Service Accounts," + DomainDn,
                    PrivilegedGroups = new[] { "Backup Operators" }, PasswordReadersCollected = true,
                    PasswordReaders = new[] { new ManagedPasswordReader("LAB\\Backup Servers", DomainSid + "-1301") }
                },
                new()
                {
                    Name = "gmsa_deploy$", Kind = ManagedServiceAccountKind.Group, DistinguishedName = "CN=gmsa_deploy,CN=Managed Service Accounts," + DomainDn,
                    PrivilegedGroups = new[] { "Domain Admins" }, PasswordReadersCollected = true,
                    PasswordReaders = new[] { new ManagedPasswordReader("LAB\\Domain Computers", DomainSid + "-515") }
                },
                new()
                {
                    Name = "gmsa_web$", Kind = ManagedServiceAccountKind.Group, DistinguishedName = "CN=gmsa_web,CN=Managed Service Accounts," + DomainDn,
                    PasswordReadersCollected = true,
                    PasswordReaders = new[] { new ManagedPasswordReader("LAB\\Web Servers", DomainSid + "-1302") }
                }
            }
        };

        private static readonly GpoPermissionEntry AuthenticatedUsersRead = new("Authenticated Users", GpoPermissionType.Read) { PrincipalSid = "S-1-5-11" };
        private static readonly GpoPermissionEntry AuthenticatedUsersApply = new("Authenticated Users", GpoPermissionType.Apply) { PrincipalSid = "S-1-5-11" };

        /// <summary>
        /// A GPO as the Group Policy Management Console creates it grants Authenticated Users the right to read it and to apply it. Three of the
        /// simulated GPOs deviate: one has no read right at all, one nobody may apply and one is filtered to the domain computers.
        /// </summary>
        private static List<GroupPolicyObject> CreateSimulatedGroupPolicies() =>
            CreateSimulatedGroupPoliciesCore().Select(gpo =>
            {
                var applied = gpo.Id.ToString() switch
                {
                    "aaaaaaaa-0000-0000-0000-000000000005" => new[] { AuthenticatedUsersApply },
                    "aaaaaaaa-0000-0000-0000-000000000006" => new[] { AuthenticatedUsersRead },
                    "aaaaaaaa-0000-0000-0000-000000000009" => new[]
                    {
                        AuthenticatedUsersRead,   // read for everybody, apply only for the filter group
                        new GpoPermissionEntry("File Servers", GpoPermissionType.Apply) { PrincipalSid = DomainSid + "-1310" }
                    },
                    _ => new[] { AuthenticatedUsersRead, AuthenticatedUsersApply }
                };
                return new GroupPolicyObject(gpo.Id, gpo.Name, gpo.Tier, gpo.LinkedTargets, gpo.DirectoryPermissions.Concat(applied).ToArray(), gpo.SysvolPermissions, gpo.LocalGroupActions) { WmiFilter = gpo.WmiFilter };
            }).ToList();

        private static List<GroupPolicyObject> CreateSimulatedGroupPoliciesCore() =>
            new List<GroupPolicyObject>
                {
                    new(
                        Id: Guid.Parse("31b2f340-016d-11d2-945f-00c04fb984f9"),
                        Name: "Default Domain Policy",
                        Tier: AdministrativeTier.Tier0,
                        LinkedTargets: new[] { DomainDn },
                        DirectoryPermissions: new[] { new GpoPermissionEntry("Domain Admins", GpoPermissionType.EditSettings) },
                        SysvolPermissions: new[]
                        {
                            new GpoPermissionEntry("Domain Admins", GpoPermissionType.EditSettings),
                            new GpoPermissionEntry("Authenticated Users", GpoPermissionType.Read)
                        },
                        LocalGroupActions: Array.Empty<LocalGroupPolicyAction>()),
                    new(
                        Id: Guid.Parse("6ac1786c-016f-11d2-945f-00c04fb984f9"),
                        Name: "Default Domain Controllers Policy",
                        Tier: AdministrativeTier.Tier0,
                        LinkedTargets: new[] { "OU=Domain Controllers," + DomainDn },
                        DirectoryPermissions: new[]
                        {
                            new GpoPermissionEntry("Domain Admins", GpoPermissionType.EditSettings),
                            new GpoPermissionEntry("Server Operators", GpoPermissionType.EditSettings)
                        },
                        SysvolPermissions: new[]
                        {
                            new GpoPermissionEntry("Domain Admins", GpoPermissionType.EditSettings),
                            new GpoPermissionEntry("Authenticated Users", GpoPermissionType.Read)
                        },
                        LocalGroupActions: Array.Empty<LocalGroupPolicyAction>()),
                    new(
                        Id: Guid.Parse("aaaaaaaa-0000-0000-0000-000000000003"),
                        Name: "Workstation Hardening",
                        Tier: AdministrativeTier.Tier2,
                        LinkedTargets: new[] { "OU=Workstations," + DomainDn },
                        DirectoryPermissions: new[] { new GpoPermissionEntry("Domain Admins", GpoPermissionType.EditSettings) },
                        SysvolPermissions: new[]
                        {
                            new GpoPermissionEntry("Domain Admins", GpoPermissionType.EditSettings),
                            new GpoPermissionEntry("Authenticated Users", GpoPermissionType.Read)
                        },
                        LocalGroupActions: Array.Empty<LocalGroupPolicyAction>()),
                    new(
                        Id: Guid.Parse("aaaaaaaa-0000-0000-0000-000000000004"),
                        Name: "Legacy Software Deployment",
                        Tier: AdministrativeTier.Tier0,
                        LinkedTargets: new[] { DomainDn },
                        DirectoryPermissions: new[] { new GpoPermissionEntry("Domain Admins", GpoPermissionType.EditSettings) },
                        SysvolPermissions: new[]
                        {
                            new GpoPermissionEntry("Domain Admins", GpoPermissionType.EditSettings),
                            new GpoPermissionEntry("Authenticated Users", GpoPermissionType.Read)
                        },
                        LocalGroupActions: Array.Empty<LocalGroupPolicyAction>()),
                    new(
                        Id: Guid.Parse("aaaaaaaa-0000-0000-0000-000000000005"),
                        Name: "Legacy SSO Compatibility",
                        Tier: AdministrativeTier.Tier2,
                        LinkedTargets: new[] { "OU=Workstations," + DomainDn },
                        DirectoryPermissions: new[]
                        {
                            new GpoPermissionEntry("Domain Admins", GpoPermissionType.EditSettings),
                            new GpoPermissionEntry("Helpdesk Tier2", GpoPermissionType.EditSettings)
                        },
                        SysvolPermissions: new[]
                        {
                            new GpoPermissionEntry("Domain Admins", GpoPermissionType.EditSettings),
                            new GpoPermissionEntry("Authenticated Users", GpoPermissionType.Apply)
                        },
                        LocalGroupActions: new[]
                        {
                            new LocalGroupPolicyAction(
                                GroupName: "Administrators",
                                ActionType: LocalGroupActionType.Add,
                                Members: new[] { "Domain Users" },
                                TargetTier: AdministrativeTier.Tier2,
                                Scope: "All workstations")
                        }),
                    new(
                        Id: Guid.Parse("aaaaaaaa-0000-0000-0000-000000000006"),
                        Name: "Time Settings",
                        Tier: AdministrativeTier.Tier0,
                        LinkedTargets: new[] { "OU=Domain Controllers," + DomainDn },
                        DirectoryPermissions: new[] { new GpoPermissionEntry("Domain Admins", GpoPermissionType.EditSettings) },
                        SysvolPermissions: new[]
                        {
                            new GpoPermissionEntry("Domain Admins", GpoPermissionType.EditSettings),
                            new GpoPermissionEntry("Authenticated Users", GpoPermissionType.Read)
                        },
                        LocalGroupActions: Array.Empty<LocalGroupPolicyAction>()),
                    new(
                        Id: Guid.Parse("aaaaaaaa-0000-0000-0000-000000000007"),
                        Name: "WSUS Client Settings",
                        Tier: AdministrativeTier.Tier0,
                        LinkedTargets: new[] { "OU=Domain Controllers," + DomainDn },
                        DirectoryPermissions: new[] { new GpoPermissionEntry("Domain Admins", GpoPermissionType.EditSettings) },
                        SysvolPermissions: new[]
                        {
                            new GpoPermissionEntry("Domain Admins", GpoPermissionType.EditSettings),
                            new GpoPermissionEntry("Authenticated Users", GpoPermissionType.Read)
                        },
                        LocalGroupActions: Array.Empty<LocalGroupPolicyAction>()),
                    new(
                        Id: Guid.Parse("aaaaaaaa-0000-0000-0000-000000000008"),
                        Name: "Client Hardening Pilot (Laptops)",
                        Tier: AdministrativeTier.Tier2,
                        LinkedTargets: new[] { "OU=Laptops," + DomainDn },
                        DirectoryPermissions: new[] { new GpoPermissionEntry("Domain Admins", GpoPermissionType.EditSettings) },
                        SysvolPermissions: new[]
                        {
                            new GpoPermissionEntry("Domain Admins", GpoPermissionType.EditSettings),
                            new GpoPermissionEntry("Authenticated Users", GpoPermissionType.Read)
                        },
                        LocalGroupActions: Array.Empty<LocalGroupPolicyAction>())
                    {
                        WmiFilter = "Windows 11 computers (WMI query)"
                    },
                    new(
                        Id: Guid.Parse("aaaaaaaa-0000-0000-0000-000000000009"),
                        Name: "File Server Management",
                        Tier: AdministrativeTier.Tier1,
                        LinkedTargets: new[] { "OU=Servers," + DomainDn },
                        DirectoryPermissions: new[]
                        {
                            new GpoPermissionEntry("Domain Admins", GpoPermissionType.EditSettings),
                            new GpoPermissionEntry("FileOps Team", GpoPermissionType.EditSettings)
                        },
                        SysvolPermissions: new[]
                        {
                            new GpoPermissionEntry("Domain Admins", GpoPermissionType.EditSettings),
                            new GpoPermissionEntry("FileOps Team", GpoPermissionType.EditSettings)
                        },
                        LocalGroupActions: new[]
                        {
                            new LocalGroupPolicyAction(
                                GroupName: "Administrators",
                                ActionType: LocalGroupActionType.Replace,
                                Members: new[] { "FileOps Tier1 Admins" },
                                TargetTier: AdministrativeTier.Tier1,
                                Scope: "File servers"),
                            new LocalGroupPolicyAction(
                                GroupName: "Remote Desktop Users",
                                ActionType: LocalGroupActionType.Add,
                                Members: new[] { "Domain Users", "Tier2-Helpdesk" },
                                TargetTier: AdministrativeTier.Tier1,
                                Scope: "File servers")
                        }),
                    new(
                        Id: Guid.Parse("aaaaaaaa-0000-0000-0000-00000000000a"),
                        Name: "Old Printer Mapping",
                        Tier: AdministrativeTier.Unknown,
                        LinkedTargets: Array.Empty<string>(),
                        DirectoryPermissions: new[] { new GpoPermissionEntry("Domain Admins", GpoPermissionType.EditSettings) },
                        SysvolPermissions: new[] { new GpoPermissionEntry("Domain Admins", GpoPermissionType.EditSettings) },
                        LocalGroupActions: Array.Empty<LocalGroupPolicyAction>()),
                    new(
                        Id: Guid.Parse("aaaaaaaa-0000-0000-0000-00000000000b"),
                        Name: "Pilot Settings (Empty)",
                        Tier: AdministrativeTier.Tier2,
                        LinkedTargets: new[] { "OU=Laptops," + DomainDn },
                        DirectoryPermissions: new[] { new GpoPermissionEntry("Domain Admins", GpoPermissionType.EditSettings) },
                        SysvolPermissions: new[] { new GpoPermissionEntry("Domain Admins", GpoPermissionType.EditSettings) },
                        LocalGroupActions: Array.Empty<LocalGroupPolicyAction>())
                };

        public static SimulationData CreateDefault()
        {
            var now = DateTimeOffset.UtcNow;
            var policySettings = CreateSimulatedPolicySettings();
            var directoryAcls = CreateSimulatedDirectoryAcls();
            var groupPolicies = CreateSimulatedGroupPolicies();
            var data = new SimulationData(
                DomainControllers: new List<DomainControllerReplicationStatus>
                {
                    new("DC01", HasReplicationErrors: false, Detail: null),
                    new("DC02", HasReplicationErrors: true, Detail: "Last success over 12 hours ago.")
                },
                Users: new List<UserAccountInfo>
                {
                    new("alice", true, false, false, false, now.AddDays(-5), new[] { "Domain Users", "DnsAdmins" },
                        supportedEncryptionTypes: 0x18),
                    new("bob", true, true, false, false, now.AddDays(-120), new[] { "Domain Users", "Backup Operators" },
                        sidHistory: new[] { "S-1-5-21-1004336348-1177238915-682003330-512" }),
                    new("svc_sql", true, true, false, true, now.AddDays(-40), new[] { "Domain Users", "Domain Admins" },
                        passwordLastSet: now.AddDays(-800),
                        servicePrincipalNames: new[] { "MSSQLSvc/sql.lab.local:1433" },
                        supportedEncryptionTypes: 0x04,
                        trustedForDelegation: true),
                    new("carol", false, true, true, false, null, new[] { "Domain Users" }),
                    new("legacyapp", true, true, true, true, now.AddDays(-200), new[] { "Domain Users" },
                        servicePrincipalNames: new[] { "HTTP/legacy.lab.local" },
                        passwordLastSet: now.AddDays(-1500),
                        passwordAttributes: new[] { "userPassword" },
                        doNotRequirePreAuthentication: true,
                        passwordReversibleEncryption: true,
                        supportedEncryptionTypes: 0x03,
                        sidHistory: new[] { "S-1-5-21-1111111111-2222222222-3333333333-1105" }),
                    new("delegsvc", true, true, false, true, now.AddDays(-60), new[] { "Domain Users", "Server Operators" },
                        passwordLastSet: now.AddDays(-500),
                        servicePrincipalNames: new[] { "cifs/delegsvc.lab.local" },
                        supportedEncryptionTypes: 0x00,
                        delegationTargets: new[] { "cifs/file.lab.local" },
                        hasResourceBasedDelegation: true),
                    new("shadowadmin", true, true, false, false, now.AddDays(-15), new[] { "Domain Admins" },
                        hasShadowCredentials: true,
                        supportedEncryptionTypes: 0x18) { PrimaryGroupId = 512 },
                    new("tier0-admin", true, false, false, false, now.AddDays(-1), new[] { "Domain Admins", "Protected Users" },
                        isProtectedUser: true,
                        isAdminCount: true,
                        sensitiveAndNotDelegated: true)
                    {
                        // ESC14: a weak explicit mapping (RFC822 name) on a Domain Admin
                        AltSecurityIdentities = new[] { "X509:<RFC822>tier0-admin@lab.local" },
                        DistinguishedName = "CN=tier0-admin,OU=Admins," + DomainDn
                    },
                    new("smart.admin", true, true, false, false, now.AddDays(-2), new[] { "Domain Admins" },
                        isAdminCount: true,
                        passwordLastSet: now.AddDays(-700)) { SmartCardRequired = true },
                    new("krbtgt_9999", false, false, false, false, null, new[] { "Denied RODC Password Replication Group" },
                        passwordLastSet: now.AddDays(-1000)),
                    new("MSOL_4f2a91c3", true, true, false, true, now.AddDays(-1), new[] { "Domain Users" },
                        passwordLastSet: now.AddDays(-900)),
                    new("MSOL_77c1d002", true, true, false, true, now.AddDays(-420), new[] { "Domain Users", "Account Operators" },
                        passwordLastSet: now.AddDays(-1300)),
                    new("svc_adfs", true, true, false, true, now.AddDays(-1), new[] { "Domain Users", "Domain Admins" },
                        passwordLastSet: now.AddDays(-640),
                        servicePrincipalNames: new[] { "host/adfs.lab.local" },
                        isAdminCount: true),
                    new("breakglass01", true, true, false, false, now.AddDays(-20), new[] { "Domain Users", "Domain Admins" },
                        passwordLastSet: now.AddDays(-1200),
                        isAdminCount: true),
                    // the accounts that the privileged groups below list; the user list and the groups describe the same people
                    new("Administrator", true, true, false, false, now.AddDays(-200), new[] { "Domain Users", "Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators" },
                        passwordLastSet: now.AddDays(-900),
                        isAdminCount: true),
                    new("helpdesk.lead", true, false, false, false, now.AddDays(-3), new[] { "Domain Users", "Helpdesk Leads" },
                        passwordLastSet: now.AddDays(-60)),
                    new("former.contractor", false, false, false, false, now.AddDays(-400), new[] { "Domain Users", "Helpdesk Leads" },
                        passwordLastSet: now.AddDays(-420)),
                    new("svc_backup", true, true, false, true, now.AddDays(-1), new[] { "Domain Users", "Backup Operators" },
                        passwordLastSet: now.AddDays(-30)),
                    new("dns.ops", true, false, false, false, now.AddDays(-9), new[] { "Domain Users", "DnsAdmins" },
                        passwordLastSet: now.AddDays(-40)),
                    new("net.admin1", true, false, false, false, now.AddDays(-9), new[] { "Domain Users", "Network Team" },
                        passwordLastSet: now.AddDays(-40)),
                    new("svc_dns", true, true, false, true, now.AddDays(-1), new[] { "Domain Users", "DnsAdmins" },
                        passwordLastSet: now.AddDays(-700))
                },
                PasswordPolicy: new PasswordPolicyInfo(
                    MinimumPasswordLength: 8,
                    PasswordHistory: 12,
                    MaximumPasswordAge: TimeSpan.FromDays(90),
                    MinimumPasswordAge: TimeSpan.FromHours(0),
                    ComplexityEnabled: true,
                    ReversibleEncryptionEnabled: true)
                {
                    LockoutThreshold = 0,
                    LockoutDuration = TimeSpan.FromMinutes(30),
                    LockoutObservationWindow = TimeSpan.FromMinutes(30)
                },
                LdapSecurity: new LdapSecuritySettings(
                    LdapSigningRequired: false,
                    LdapChannelBindingEnabled: false,
                    Detail: "GPO 'Domain Controller: LDAP server signing requirements' set to None."),
                // the status objects of the first-generation checks are derived from the policy snapshot, as in a live run, so that they
                // cannot contradict the policy they describe
                ProtocolSettings: PolicyStatusBuilder.Protocols(policySettings),
                GroupPolicies: groupPolicies,
                AuditPolicy: PolicyStatusBuilder.Audit(policySettings, directoryAcls),
                RdpSecurity: PolicyStatusBuilder.Rdp(policySettings, groupPolicies),
                UncHardening: PolicyStatusBuilder.Unc(policySettings),
                Backups: new List<DomainControllerBackupStatus>
                {
                    new("DC01", HasRecentSystemStateBackup: true, LastBackupTime: now.AddDays(-2), IsWritable: true, SiteName: "HQ"),
                    new("DC02", HasRecentSystemStateBackup: false, LastBackupTime: null, IsWritable: true, SiteName: "HQ"),
                    new("RODC01", HasRecentSystemStateBackup: false, LastBackupTime: null, IsWritable: false, SiteName: "Remote01")
                },
                Sites: new List<ActiveDirectorySiteInfo>
                {
                    new("HQ", IsCritical: true, SubnetCount: 3, WritableDomainControllerCount: 2, ReadOnlyDomainControllerCount: 0),
                    new("Remote01", IsCritical: true, SubnetCount: 2, WritableDomainControllerCount: 0, ReadOnlyDomainControllerCount: 1),
                    new("Remote02", IsCritical: false, SubnetCount: 1, WritableDomainControllerCount: 0, ReadOnlyDomainControllerCount: 0)
                },
                ScriptEngines: PolicyStatusBuilder.ScriptEngines(policySettings),
                NameResolution: PolicyStatusBuilder.NameResolution(policySettings),
                ServiceStatus: new List<DomainControllerServiceStatus>
                {
                    new("DC01", SpoolerEnabled: true, WebClientEnabled: true),
                    new("DC02", SpoolerEnabled: true, WebClientEnabled: false),
                    new("RODC01", SpoolerEnabled: false, WebClientEnabled: true)
                },
                DnsZones: new DnsZoneSecurityStatus(
                    HasData: true,
                    Zones: new[]
                    {
                        new DnsZoneSecurityInfo("lab.local", SecureUpdatesOnly: false, TransfersRestricted: false, HasBroadWriteAcl: true, Detail: "Authenticated Users have write permissions."),
                        new DnsZoneSecurityInfo("1.168.192.in-addr.arpa", SecureUpdatesOnly: true, TransfersRestricted: true, HasBroadWriteAcl: false)
                    },
                    Detail: "Simulation: primary zone allows non-secure updates and open transfers."),
                SmbSigning: new SmbSigningStatus(
                    HasData: true,
                    ClientSigningRequired: false,
                    ServerSigningRequired: false,
                    Detail: "Simulation: SMB signing optional on both client and server."),
                SysvolReplication: new SysvolReplicationStatus(
                    HasData: true,
                    UsesDfsr: false,
                    Detail: "Simulation: SYSVOL still uses FRS."),
                LdapDiscovery: new LdapClientDiscoveryStatus(
                    HasData: true,
                    UnsignedBinds: new[]
                    {
                        new LdapDiscoveryIssue("legacyapp01", "Unsigned simple bind", "EventID 2886"),
                        new LdapDiscoveryIssue("printer01", "Unsigned SASL bind", null)
                    },
                    MissingChannelBinding: new[]
                    {
                        new LdapDiscoveryIssue("middleware01", "Channel binding not enforced", "EventID 3039")
                    },
                    Detail: "Simulation: LDAP discovery events captured for legacy clients."),
                Domain: new DomainInfo
                {
                    HasData = true,
                    DomainName = "lab.local",
                    NetBiosName = "LAB",
                    CreatedAt = now.AddDays(-3100),
                    ForestName = "lab.local",
                    ForestDomains = new[] { "lab.local", "child.lab.local" },
                    DomainSid = "S-1-5-21-1004336348-1177238915-682003330",
                    DomainFunctionalLevel = DomainInfo.FunctionalLevels.Windows2012,
                    ForestFunctionalLevel = DomainInfo.FunctionalLevels.Windows2008R2,
                    SchemaVersion = 88,   // Windows Server 2019 (DC02)
                    KrbtgtPasswordLastSet = now.AddDays(-900),
                    GuestAccountEnabled = true,
                    MachineAccountQuota = 10,
                    TombstoneLifetimeDays = 60,
                    RecycleBinEnabled = false,
                    SchemaAdminMembers = new[] { "CN=Administrator,CN=Users,DC=lab,DC=local" },
                    PreWindows2000NonDefaultMembers = new[] { "CN=svc_legacy,CN=Users,DC=lab,DC=local" },
                    PreWindows2000AnonymousAccess = true,
                    PreWindows2000AuthenticatedUsers = true,
                    DsHeuristics = "0000002000000008",
                    LapsSchemaInstalled = false,
                    AdministratorName = "Administrator",
                    AdministratorEnabled = true,
                    AdministratorLastLogon = now.AddDays(-6),
                    AdministratorPasswordLastSet = now.AddDays(-900),
                    DefaultComputersContainer = "CN=Computers,DC=lab,DC=local",
                    DefaultUsersContainer = "OU=Staff,DC=lab,DC=local"
                },
                Computers: new List<ComputerAccountInfo>
                {
                    new() { Name = "DC01", OperatingSystem = "Windows Server 2012 R2 Standard", IsDomainController = true, PrimaryGroupId = 516, LastLogon = now.AddDays(-1), PasswordLastSet = now.AddDays(-10) },
                    new() { Name = "DC02", OperatingSystem = "Windows Server 2019 Standard", IsDomainController = true, PrimaryGroupId = 516, HasResourceBasedDelegation = true, LastLogon = now.AddDays(-60), PasswordLastSet = now.AddDays(-120) },
                    new() { Name = "SRV-OLD01", DistinguishedName = "CN=SRV-OLD01,OU=Legacy,OU=Servers,DC=lab,DC=local", DnsHostName = "srv-old01.lab.local", ServicePrincipalNames = new[] { "HOST/srv-old01.lab.local", "HTTP/legacy.lab.local" }, OperatingSystem = "Windows Server 2003", LastLogon = now.AddDays(-20), PasswordLastSet = now.AddDays(-400), TrustedForDelegation = true },
                    new() { Name = "SRV-FILE01", DistinguishedName = "CN=SRV-FILE01,OU=Servers,DC=lab,DC=local", OperatingSystem = "Windows Server 2012 R2 Standard", LastLogon = now.AddDays(-2), PasswordLastSet = now.AddDays(-30), SupportedEncryptionTypes = 0x04 },
                    new() { Name = "WKS-001", DnsHostName = "wks-001.lab.local", ServicePrincipalNames = new[] { "HOST/wks-001.lab.local" }, OperatingSystem = "Windows 7 Professional", LastLogon = now.AddDays(-3), PasswordLastSet = now.AddDays(-25) },
                    new() { Name = "WKS-002", DistinguishedName = "CN=WKS-002,OU=Workstations,DC=lab,DC=local", OperatingSystem = "Windows 10 Enterprise", LastLogon = now.AddDays(-1), PasswordLastSet = now.AddDays(-20), HasLapsPassword = true },
                    new() { Name = "WKS-001\nCNF:0f1e2d3c", DnsHostName = "wks-001.lab.local", Enabled = false, OperatingSystem = "Windows 7 Professional", LastLogon = now.AddDays(-300) },
                    new() { Name = "AZUREADSSOACC", OperatingSystem = null, LastLogon = null, PasswordLastSet = now.AddDays(-400) },
                    new() { Name = "CA01", DistinguishedName = "CN=CA01,OU=Servers,DC=lab,DC=local", DnsHostName = "ca01.lab.local", OperatingSystem = "Windows Server 2022 Standard", OperatingSystemVersion = "10.0 (20348)", LastLogon = now.AddDays(-1), PasswordLastSet = now.AddDays(-12) },
                    new() { Name = "EX01", DistinguishedName = "CN=EX01,OU=Servers,DC=lab,DC=local", DnsHostName = "ex01.lab.local", OperatingSystem = "Windows Server 2022 Standard", OperatingSystemVersion = "10.0 (20348)", LastLogon = now.AddDays(-1), PasswordLastSet = now.AddDays(-12) },
                    new() { Name = "SRV-SYNC01", DistinguishedName = "CN=SRV-SYNC01,OU=Servers,DC=lab,DC=local", DnsHostName = "srv-sync01.lab.local", OperatingSystem = "Windows Server 2022 Standard", OperatingSystemVersion = "10.0 (20348)", LastLogon = now.AddDays(-1), PasswordLastSet = now.AddDays(-12) },
                    new() { Name = "WKS-003", OperatingSystem = "Windows 11 Enterprise", PrimaryGroupId = 1107, LastLogon = now.AddDays(-1), PasswordLastSet = now.AddDays(-18) },
                    new() { Name = "WKS-OLD07", DistinguishedName = "CN=WKS-OLD07,CN=Computers,DC=lab,DC=local", OperatingSystem = "Windows 11 Enterprise", LastLogon = now.AddDays(-210), PasswordLastSet = now.AddDays(-215) },
                    new() { Name = "WKS-W11-001", DistinguishedName = "CN=WKS-W11-001,OU=Workstations,DC=lab,DC=local", OperatingSystem = "Windows 11 Enterprise", OperatingSystemVersion = "10.0 (22621)", LastLogon = now.AddDays(-1), PasswordLastSet = now.AddDays(-12), HasLapsPassword = true },
                    new() { Name = "WKS-W11-002", DistinguishedName = "CN=WKS-W11-002,OU=Workstations,DC=lab,DC=local", OperatingSystem = "Windows 11 Enterprise", OperatingSystemVersion = "10.0 (22631)", LastLogon = now.AddDays(-2), PasswordLastSet = now.AddDays(-9), HasLapsPassword = true },
                    new() { Name = "WKS-W11-003", DistinguishedName = "CN=WKS-W11-003,OU=Workstations,DC=lab,DC=local", OperatingSystem = "Windows 11 Enterprise", OperatingSystemVersion = "10.0 (26100)", LastLogon = now.AddDays(-1), PasswordLastSet = now.AddDays(-7) },
                    new() { Name = "LT-W11-001", DistinguishedName = "CN=LT-W11-001,OU=Laptops,DC=lab,DC=local", OperatingSystem = "Windows 11 Enterprise", OperatingSystemVersion = "10.0 (26100)", LastLogon = now.AddDays(-1), PasswordLastSet = now.AddDays(-5), HasLapsPassword = true },
                    new() { Name = "LT-W11-002", DistinguishedName = "CN=LT-W11-002,OU=Laptops,DC=lab,DC=local", OperatingSystem = "Windows 11 Enterprise", OperatingSystemVersion = "10.0 (26200)", LastLogon = now.AddDays(-1), PasswordLastSet = now.AddDays(-3), HasLapsPassword = true },
                    new() { Name = "WKS-W11-004", DistinguishedName = "CN=WKS-W11-004,OU=Workstations,DC=lab,DC=local", OperatingSystem = "Windows 11 Enterprise", OperatingSystemVersion = "10.0 (26200)", LastLogon = now.AddDays(-2), PasswordLastSet = now.AddDays(-4) },
                    // pre-created with the Pre-Windows 2000 option: no password required and the computer has never authenticated
                    new() { Name = "SRV-APP01", DistinguishedName = "CN=SRV-APP01,OU=Servers,DC=lab,DC=local", OperatingSystem = "Windows Server 2022 Standard", OperatingSystemVersion = "10.0 (20348)", LastLogon = now.AddDays(-1), PasswordLastSet = now.AddDays(-12), HasLapsPassword = true },
                    new() { Name = "PRE2K-PRINT01", OperatingSystem = null, PasswordNotRequired = true, LastLogon = null, PasswordLastSet = now.AddDays(-45), WhenCreated = now.AddDays(-45) }
                },
                Trusts: new List<DomainTrustInfo>
                {
                    new("partner.example", TrustDirection.Bidirectional, TrustType.Uplevel,
                        TrustAttributes.ForestTransitive | TrustAttributes.EnableTgtDelegation | TrustAttributes.TreatAsExternal,
                        now.AddDays(-1200), now.AddDays(-10)) { SupportedEncryptionTypes = 0 },
                    new("legacy.nt4", TrustDirection.Outbound, TrustType.Downlevel,
                        TrustAttributes.None, now.AddDays(-3000), now.AddDays(-700)) { SupportedEncryptionTypes = 0x04 },
                    new("child.lab.local", TrustDirection.Bidirectional, TrustType.Uplevel,
                        TrustAttributes.WithinForest, now.AddDays(-2000), now.AddDays(-12)) { SupportedEncryptionTypes = 0x18 }
                },
                PrivilegedGroups: new List<PrivilegedGroupInfo>
                {
                    new()
                    {
                        Name = "Domain Admins",
                        DirectMembers = new[] { "svc_sql", "shadowadmin", "tier0-admin", "smart.admin", "svc_adfs", "breakglass01", "Administrator", "Helpdesk Leads" },
                        NestedGroups = new[] { "Helpdesk Leads" },
                        EffectiveUsers = new[]
                        {
                            new PrivilegedGroupMember { SamAccountName = "svc_sql", IsServiceAccount = true, PasswordNeverExpires = true, LastLogon = now.AddDays(-40), PasswordLastSet = now.AddDays(-800) },
                            new PrivilegedGroupMember { SamAccountName = "shadowadmin", PasswordNeverExpires = true, LastLogon = now.AddDays(-15), PasswordLastSet = now.AddDays(-100) },
                            new PrivilegedGroupMember { SamAccountName = "tier0-admin", DistinguishedName = "CN=tier0-admin,OU=Admins," + DomainDn, LastLogon = now.AddDays(-1), PasswordLastSet = now.AddDays(-30) },
                            new PrivilegedGroupMember { SamAccountName = "smart.admin", PasswordNeverExpires = true, SmartCardRequired = true, LastLogon = now.AddDays(-2), PasswordLastSet = now.AddDays(-700) },
                            new PrivilegedGroupMember { SamAccountName = "svc_adfs", IsServiceAccount = true, PasswordNeverExpires = true, LastLogon = now.AddDays(-1), PasswordLastSet = now.AddDays(-640) },
                            new PrivilegedGroupMember { SamAccountName = "breakglass01", PasswordNeverExpires = true, LastLogon = now.AddDays(-20), PasswordLastSet = now.AddDays(-1200) },
                            new PrivilegedGroupMember { SamAccountName = "Administrator", PasswordNeverExpires = true, LastLogon = now.AddDays(-200), PasswordLastSet = now.AddDays(-900) },
                            new PrivilegedGroupMember { SamAccountName = "helpdesk.lead", LastLogon = now.AddDays(-3), PasswordLastSet = now.AddDays(-60) },
                            new PrivilegedGroupMember { SamAccountName = "former.contractor", Enabled = false, LastLogon = now.AddDays(-400), PasswordLastSet = now.AddDays(-420) }
                        }
                    },
                    new()
                    {
                        Name = "Enterprise Admins",
                        DirectMembers = new[] { "Administrator" },
                        EffectiveUsers = new[] { new PrivilegedGroupMember { SamAccountName = "Administrator", PasswordNeverExpires = true, LastLogon = now.AddDays(-200), PasswordLastSet = now.AddDays(-900) } }
                    },
                    new()
                    {
                        Name = "Schema Admins",
                        DirectMembers = new[] { "Administrator" },
                        EffectiveUsers = new[] { new PrivilegedGroupMember { SamAccountName = "Administrator", PasswordNeverExpires = true, LastLogon = now.AddDays(-200), PasswordLastSet = now.AddDays(-900) } }
                    },
                    new()
                    {
                        Name = "Administrators",
                        DirectMembers = new[] { "Domain Admins", "Enterprise Admins", "Administrator" },
                        NestedGroups = new[] { "Domain Admins", "Enterprise Admins" },
                        EffectiveUsers = new[] { new PrivilegedGroupMember { SamAccountName = "Administrator", PasswordNeverExpires = true, LastLogon = now.AddDays(-200), PasswordLastSet = now.AddDays(-900) } }
                    },
                    new()
                    {
                        Name = "Server Operators",
                        DirectMembers = new[] { "delegsvc" },
                        EffectiveUsers = new[] { new PrivilegedGroupMember { SamAccountName = "delegsvc", IsServiceAccount = true, PasswordNeverExpires = true, LastLogon = now.AddDays(-60), PasswordLastSet = now.AddDays(-500) } }
                    },
                    new()
                    {
                        Name = "Account Operators",
                        DirectMembers = new[] { "MSOL_77c1d002" },
                        EffectiveUsers = new[] { new PrivilegedGroupMember { SamAccountName = "MSOL_77c1d002", IsServiceAccount = true, PasswordNeverExpires = true, LastLogon = now.AddDays(-420), PasswordLastSet = now.AddDays(-1300) } }
                    },
                    new() { Name = "Print Operators", DirectMembers = new[] { "PRINT-GW01$" }, ComputerMembers = new[] { "PRINT-GW01$" } },
                    new() { Name = "Replicator", IsInformational = true },
                    new() { Name = "Cert Publishers", IsInformational = true, DirectMembers = new[] { "DC01$", "DC02$" }, ComputerMembers = new[] { "DC01$", "DC02$" } },
                    new()
                    {
                        Name = "Backup Operators",
                        DirectMembers = new[] { "svc_backup", "bob" },
                        EffectiveUsers = new[]
                        {
                            new PrivilegedGroupMember { SamAccountName = "svc_backup", IsServiceAccount = true, LastLogon = now.AddDays(-1), PasswordLastSet = now.AddDays(-30) },
                            new PrivilegedGroupMember { SamAccountName = "bob", PasswordNeverExpires = true, LastLogon = now.AddDays(-120), PasswordLastSet = now.AddDays(-200) }
                        }
                    },
                    new()
                    {
                        Name = "DnsAdmins",
                        ExternalMemberCount = 1,
                        DirectMembers = new[] { "alice", "dns.ops", "Network Team", "svc_dns" },
                        NestedGroups = new[] { "Network Team" },
                        EffectiveUsers = new[]
                        {
                            new PrivilegedGroupMember { SamAccountName = "alice", LastLogon = now.AddDays(-5), PasswordLastSet = now.AddDays(-20) },
                            new PrivilegedGroupMember { SamAccountName = "dns.ops", LastLogon = now.AddDays(-9), PasswordLastSet = now.AddDays(-40) },
                            new PrivilegedGroupMember { SamAccountName = "net.admin1", LastLogon = now.AddDays(-9), PasswordLastSet = now.AddDays(-40) },
                            new PrivilegedGroupMember { SamAccountName = "svc_dns", IsServiceAccount = true, LastLogon = now.AddDays(-1), PasswordLastSet = now.AddDays(-700) }
                        }
                    }
                },
                PasswordSettings: new List<FinePasswordPolicyInfo>
                {
                    new()
                    {
                        Name = "PSO-Admins-Weak",
                        Precedence = 10,
                        MinimumPasswordLength = 10,
                        ComplexityEnabled = true,
                        PasswordHistory = 12,
                        MaximumPasswordAge = TimeSpan.FromDays(90),
                        AppliesTo = new[] { "Domain Admins" }
                    },
                    // an exception for a legacy application that also reaches a Domain Admin service account, with the same precedence
                    new()
                    {
                        Name = "PSO-LegacyApps",
                        Precedence = 10,
                        MinimumPasswordLength = 6,
                        ComplexityEnabled = false,
                        PasswordHistory = 0,
                        MaximumPasswordAge = TimeSpan.Zero,
                        AppliesTo = new[] { "svc_sql", "Legacy Apps" }
                    },
                    // the remnant of a protection that applies to nobody any more
                    new()
                    {
                        Name = "PSO-ServiceAccounts-Old",
                        Precedence = 30,
                        MinimumPasswordLength = 25,
                        ComplexityEnabled = true,
                        PasswordHistory = 24,
                        MaximumPasswordAge = TimeSpan.FromDays(365)
                    }
                },
                DirectoryAcls: directoryAcls,
                SysvolAcls: CreateSimulatedSysvolAcls(),
                PolicySettings: policySettings,
                GppCredentials: new GppScanResult
                {
                    HasData = true,
                    FilesScanned = 14,
                    Detail = "Simulated SYSVOL scan.",
                    Findings = new[]
                    {
                        new GppCredentialFinding
                        {
                            GpoId = Guid.Parse("aaaaaaaa-0000-0000-0000-000000000004"), GpoName = "Legacy Software Deployment",
                            File = @"Machine\Preferences\Groups\Groups.xml", ItemType = "User", ItemName = "Administrator (built-in)", UserName = "Administrator"
                        },
                        new GppCredentialFinding
                        {
                            GpoId = Guid.Parse("aaaaaaaa-0000-0000-0000-000000000004"), GpoName = "Legacy Software Deployment",
                            File = @"Machine\Preferences\Services\Services.xml", ItemType = "NTService", ItemName = "BackupAgent", UserName = "LAB\\svc_backup"
                        }
                    }
                },
                CertificateServices: CreateSimulatedCertificateServices(),
                Rodcs: CreateSimulatedRodcs(),
                CaCertificates: CreateSimulatedCaCertificates(now),
                TlsEndpoints: CreateSimulatedTlsEndpoints(now),
                CaHosts: CreateSimulatedCaHosts(),
                DomainControllerDetails: new List<DomainControllerInfo>
                {
                    new()
                    {
                        Name = "DC01", DnsHostName = "dc01.lab.local", OperatingSystem = "Windows Server 2008 R2 Enterprise", OperatingSystemVersion = "6.1 (7601)",
                        SiteName = "HQ", IsGlobalCatalog = true,
                        FsmoRoles = new[] { "PDC emulator", "RID master", "Infrastructure master", "Schema master", "Domain naming master" },
                        WhenCreated = now.AddDays(-3100), LastLogon = now.AddDays(-1), PasswordLastSet = now.AddDays(-10),
                        Owner = @"LAB\Domain Admins", OwnerSid = DomainSid + "-512", DistinguishedName = "CN=DC01,OU=Domain Controllers," + DomainDn
                    },
                    new()
                    {
                        Name = "DC02", DnsHostName = "dc02.lab.local", OperatingSystem = "Windows Server 2019 Standard", OperatingSystemVersion = "10.0 (17763)",
                        SiteName = "HQ", IsGlobalCatalog = true,
                        WhenCreated = now.AddDays(-1400), LastLogon = now.AddDays(-1), PasswordLastSet = now.AddDays(-12),
                        Owner = @"LAB\helpdesk.lead", OwnerSid = DomainSid + "-1124", DistinguishedName = "CN=DC02,OU=Domain Controllers," + DomainDn
                    },
                    new()
                    {
                        Name = "RODC01", DnsHostName = "rodc01.lab.local", OperatingSystem = "Windows Server 2019 Standard", OperatingSystemVersion = "10.0 (17763)",
                        SiteName = "Remote01", IsReadOnly = true,
                        WhenCreated = now.AddDays(-700), LastLogon = now.AddDays(-95), PasswordLastSet = now.AddDays(-120),
                        Owner = @"LAB\Domain Admins", OwnerSid = DomainSid + "-512", DistinguishedName = "CN=RODC01,OU=Domain Controllers," + DomainDn
                    }
                },
                WellKnownAccounts: new List<WellKnownAccountInfo>
                {
                    new()
                    {
                        Rid = 500, Role = "Built-in Administrator", SamAccountName = "Administrator", Enabled = true,
                        LastLogon = now.AddDays(-200), PasswordLastSet = now.AddDays(-900), WhenCreated = now.AddDays(-3100),
                        PasswordNeverExpires = true, DistinguishedName = "CN=Administrator,CN=Users," + DomainDn
                    },
                    new()
                    {
                        Rid = 501, Role = "Built-in Guest", SamAccountName = "Guest", Enabled = true,
                        LastLogon = null, PasswordLastSet = now.AddDays(-3100), WhenCreated = now.AddDays(-3100),
                        PasswordNeverExpires = true, DistinguishedName = "CN=Guest,CN=Users," + DomainDn
                    },
                    new()
                    {
                        Rid = 502, Role = "Key Distribution Center service account", SamAccountName = "krbtgt", Enabled = false,
                        LastLogon = null, PasswordLastSet = now.AddDays(-900), WhenCreated = now.AddDays(-3100),
                        DistinguishedName = "CN=krbtgt,CN=Users," + DomainDn
                    },
                    new()
                    {
                        Rid = 503, Role = "Built-in DefaultAccount", SamAccountName = "DefaultAccount", Enabled = false,
                        LastLogon = null, PasswordLastSet = null, WhenCreated = now.AddDays(-1400),
                        PasswordNeverExpires = true, DistinguishedName = "CN=DefaultAccount,CN=Users," + DomainDn
                    }
                },
                Extended: CreateSimulatedExtended(now),
                DomainServices: CreateSimulatedDomainServices(now),
                Maintenance: new List<DomainControllerMaintenance>
                {
                    new() { Name = "DC01", LastRestart = now.AddDays(-10), LastUpdate = DateOnly.FromDateTime(now.AddDays(-10).Date), Updates = new[] { "KB5000001", "KB5000002" } },
                    new() { Name = "DC02", LastRestart = now.AddDays(-142), LastUpdate = DateOnly.FromDateTime(now.AddDays(-143).Date), Updates = new[] { "KB5000000" } }
                },
                CertificateMappings: new List<CertificateMappingStatus>
                {
                    new() { DomainController = "dc01.lab.local", HasData = true, StrongCertificateBindingEnforcement = 2, SchannelMappingMethods = 0x18 },
                    new() { DomainController = "dc02.lab.local", HasData = true, StrongCertificateBindingEnforcement = 1, SchannelMappingMethods = 0x1F }
                },
                NetlogonEnforcement: new List<NetlogonEnforcementStatus>
                {
                    new() { DomainController = "dc01.lab.local", HasData = true, FullSecureChannelProtection = 1 },
                    new() { DomainController = "dc02.lab.local", HasData = true, FullSecureChannelProtection = null, VulnerableChannelAllowList = "O:BAG:BAD:(A;;RC;;;S-1-5-21-1-2-3-1105)" }
                }
            );

            return data with
            {
                Users = DecorateUsers(data.Users, now),
                Computers = DecorateComputers(data.Computers, now),
                PrivilegedGroups = DecorateGroups(data.PrivilegedGroups),
                // the schema objects whose GUID an access control entry carries; the dMSA class is missing because the schema is Windows Server 2019 (version 88)
                Domain = data.Domain with
                {
                    SchemaGuids = new Dictionary<string, Guid>
                    {
                        [SchemaObjects.LapsLegacyPassword] = LapsLegacyPasswordGuid,
                        [SchemaObjects.WindowsLapsPassword] = WindowsLapsPasswordGuid
                    }
                },
                ManagedAccounts = CreateSimulatedManagedAccounts(),
                GpoContent = CreateSimulatedGpoContent(),
                PrincipalKinds = new[] { 1105, 1121, 1150, 1160, 1170, 1190, 1301, 1310 }.ToDictionary(rid => $"{DomainSid}-{rid}", _ => PrincipalKind.Group)
                    .Append(new($"{DomainSid}-1177", PrincipalKind.User))   // svc_backup_sync
                    .ToDictionary(k => k.Key, k => k.Value),
                FilterMembership = new GpoFilterMembership
                {
                    HasData = true,
                    Detail = "Simulated security filter groups.",
                    ComputersByGroup = new Dictionary<string, IReadOnlyList<string>>
                    {
                        // File Server Management is filtered to the group File Servers; of the computers in OU=Servers only SRV-FILE01 belongs to it
                        [DomainSid + "-1310"] = new[] { "CN=SRV-FILE01,OU=Servers," + DomainDn }
                    }
                }
            };
        }

        private static List<UserAccountInfo> DecorateUsers(List<UserAccountInfo> users, DateTimeOffset now)
        {
            var result = new List<UserAccountInfo>();
            for (var i = 0; i < users.Count; i++)
            {
                var user = users[i] with
                {
                    WhenCreated = now.AddDays(-2400 + i * 100),   // the accounts were created one after the other, none of them in the future
                    DistinguishedName = $"CN={users[i].SamAccountName},CN=Users,{DomainDn}"
                };

                user = user.SamAccountName switch
                {
                    "bob" => user with { PrimaryGroupId = 512 },
                    "carol" => user with { IsLockedOut = true },
                    "legacyapp" => user with { UseDesKeyOnly = true },
                    "tier0-admin" => user with { SmartCardRequired = true },
                    // the daily account of an administrator who is also Domain Admin: mailbox and the same container as the staff
                    "shadowadmin" => user with { HasMailbox = true, Mail = "shadowadmin@lab.local" },
                    "svc_sql" => user with { PasswordHintAttributes = new[] { "description" } },   // "Initial password: ..." in the description
                    _ => user
                };
                result.Add(user);
            }

            return result;
        }

        private static List<ComputerAccountInfo> DecorateComputers(List<ComputerAccountInfo> computers, DateTimeOffset now)
        {
            var result = new List<ComputerAccountInfo>();
            for (var i = 0; i < computers.Count; i++)
            {
                var computer = computers[i];
                var cleanName = computer.Name.Split('\n')[0];
                var ou = computer.IsDomainController ? "OU=Domain Controllers" : "CN=Computers";
                computer = computer with
                {
                    WhenCreated = computer.WhenCreated ?? now.AddDays(-3000 + i * 190),
                    DistinguishedName = string.IsNullOrWhiteSpace(computer.DistinguishedName) ? $"CN={cleanName},{ou},{DomainDn}" : computer.DistinguishedName,
                    PrimaryGroupId = computer.PrimaryGroupId != 0 ? computer.PrimaryGroupId : computer.IsReadOnlyDomainController ? 521 : computer.IsDomainController ? 516 : 515
                };

                computer = computer.Name switch
                {
                    "SRV-OLD01" => computer with { PrimaryGroupId = 512, PasswordReversibleEncryption = true },
                    "DC01" => computer with { OperatingSystemVersion = "6.1 (7601)" },
                    "DC02" or "RODC01" => computer with { OperatingSystemVersion = "10.0 (17763)" },
                    _ => computer
                };
                result.Add(computer);
            }

            return result;
        }

        private static List<PrivilegedGroupInfo> DecorateGroups(List<PrivilegedGroupInfo> groups)
        {
            PrivilegedGroupMember Decorate(PrivilegedGroupMember m) => m.SamAccountName switch
            {
                "tier0-admin" => m with { SmartCardRequired = true, CanBeDelegated = false, IsProtectedUser = true },
                "Administrator" => m with { PasswordNeverExpires = true },
                "svc_sql" or "svc_backup" or "svc_dns" => m with { PasswordNeverExpires = true },
                _ => m
            };

            return groups
                .Select(g => g with
                {
                    EffectiveUsers = g.EffectiveUsers
                        .Select(m => Decorate(m) with { DistinguishedName = $"CN={m.SamAccountName},CN=Users,{DomainDn}" })
                        .ToList()
                })
                .ToList();
        }

        private static readonly Guid EnrollRight = Guid.Parse("0e10c968-78fb-11d2-90d4-00c04f79dc55");

        private static DirectoryObjectAcl TemplateAcl(string dn, params DirectoryAclEntry[] extra) => new()
        {
            DistinguishedName = dn,
            Kind = DirectoryAclKind.CertificateTemplate,
            OwnerSid = DomainSid + "-519",
            OwnerName = "LAB\\Enterprise Admins",
            Entries = new[]
            {
                Ace("LAB\\Enterprise Admins", DomainSid + "-519", DirectoryAccessRights.GenericAll),
                Ace("LAB\\Domain Admins", DomainSid + "-512", DirectoryAccessRights.GenericAll),
                Ace("NT AUTHORITY\\Authenticated Users", "S-1-5-11", DirectoryAccessRights.GenericRead)
            }.Concat(extra).ToArray()
        };

        private static DirectoryAclEntry Enroll(string principal, string sid) =>
            Ace(principal, sid, DirectoryAccessRights.ExtendedRight, EnrollRight);

        private static CertificateServicesInfo CreateSimulatedCertificateServices()
        {
            const string container = "CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration," + DomainDn;
            const string clientAuth = "1.3.6.1.5.5.7.3.2";
            const string serverAuth = "1.3.6.1.5.5.7.3.1";
            const string agent = "1.3.6.1.4.1.311.20.2.1";
            var ca = new[] { "LAB-CA01" };
            string Dn(string name) => $"CN={name},{container}";

            var templates = new List<CertificateTemplateInfo>
            {
                new()
                {
                    Name = "User", DisplayName = "User", DistinguishedName = Dn("User"), SchemaVersion = 1, MinimalKeySize = 2048, ValidityPeriod = TimeSpan.FromDays(365),
                    NameFlags = 0x42000002, ExtendedKeyUsages = new[] { clientAuth, "1.3.6.1.4.1.311.10.3.4", "1.3.6.1.5.5.7.3.4" }, PublishedOn = ca,
                    Acl = TemplateAcl(Dn("User"), Enroll("LAB\\Domain Users", DomainSid + "-513"))
                },
                new()
                {
                    Name = "Machine", DisplayName = "Computer", DistinguishedName = Dn("Machine"), SchemaVersion = 1, MinimalKeySize = 2048, ValidityPeriod = TimeSpan.FromDays(365),
                    NameFlags = 0x18000000, ExtendedKeyUsages = new[] { clientAuth, serverAuth }, PublishedOn = ca,
                    Acl = TemplateAcl(Dn("Machine"), Enroll("LAB\\Domain Computers", DomainSid + "-515"))
                },
                new()
                {
                    Name = "CorpWebServer", DisplayName = "Corporate Web Server", DistinguishedName = Dn("CorpWebServer"), SchemaVersion = 2, MinimalKeySize = 2048, ValidityPeriod = TimeSpan.FromDays(5 * 365),
                    NameFlags = 0x1, ExtendedKeyUsages = new[] { serverAuth }, PublishedOn = ca,
                    Acl = TemplateAcl(Dn("CorpWebServer"), Enroll("LAB\\Web Admins", DomainSid + "-1210"))
                },
                new()
                {
                    // ESC1: requester supplies the subject, client authentication, open to every domain user
                    Name = "CorpAuthentication", DisplayName = "Corporate Authentication", DistinguishedName = Dn("CorpAuthentication"), SchemaVersion = 2, MinimalKeySize = 2048, ValidityPeriod = TimeSpan.FromDays(365),
                    NameFlags = 0x1, ExtendedKeyUsages = new[] { clientAuth }, PublishedOn = ca,
                    Acl = TemplateAcl(Dn("CorpAuthentication"),
                        Enroll("LAB\\Domain Users", DomainSid + "-513"),
                        // ESC4: a helpdesk group may rewrite the template
                        Ace("LAB\\Helpdesk", DomainSid + "-1105", DirectoryAccessRights.WriteProperty))
                },
                new()
                {
                    // same settings as CorpAuthentication, but a manager has to sign the request
                    Name = "CorpAuthenticationApproved", DisplayName = "Corporate Authentication (approved)", DistinguishedName = Dn("CorpAuthenticationApproved"), SchemaVersion = 2, MinimalKeySize = 2048, ValidityPeriod = TimeSpan.FromDays(365),
                    NameFlags = 0x1, RaSignatureCount = 1, ExtendedKeyUsages = new[] { clientAuth }, PublishedOn = ca,
                    Acl = TemplateAcl(Dn("CorpAuthenticationApproved"), Enroll("LAB\\Domain Users", DomainSid + "-513"))
                },
                new()
                {
                    // ESC3: certificate request agent
                    Name = "EnrollmentAgentLegacy", DisplayName = "Enrollment Agent (legacy)", DistinguishedName = Dn("EnrollmentAgentLegacy"), SchemaVersion = 2, MinimalKeySize = 2048, ValidityPeriod = TimeSpan.FromDays(365),
                    ExtendedKeyUsages = new[] { agent }, PublishedOn = ca,
                    Acl = TemplateAcl(Dn("EnrollmentAgentLegacy"), Enroll("LAB\\Helpdesk", DomainSid + "-1105"))
                },
                new()
                {
                    // ESC2: no extended key usage restriction
                    Name = "InternalAnyPurpose", DisplayName = "Internal Any Purpose", DistinguishedName = Dn("InternalAnyPurpose"), SchemaVersion = 2, MinimalKeySize = 2048, ValidityPeriod = TimeSpan.FromDays(365),
                    ExtendedKeyUsages = Array.Empty<string>(), PublishedOn = ca,
                    Acl = TemplateAcl(Dn("InternalAnyPurpose"), Enroll("LAB\\IT-Staff", DomainSid + "-1189"))
                },
                new()
                {
                    // weak key size, no security extension, exportable private key
                    Name = "WorkstationAuth", DisplayName = "Workstation Authentication", DistinguishedName = Dn("WorkstationAuth"), SchemaVersion = 2, MinimalKeySize = 1024, ValidityPeriod = TimeSpan.FromDays(365),
                    EnrollmentFlags = 0x80000, PrivateKeyFlags = 0x10, NameFlags = 0x18000000, ExtendedKeyUsages = new[] { clientAuth }, PublishedOn = ca,
                    Acl = TemplateAcl(Dn("WorkstationAuth"), Enroll("LAB\\Domain Computers", DomainSid + "-515"))
                },
                new()
                {
                    // ESC15: schema version 1 template, requester supplies the subject, open to every domain user
                    Name = "LegacyWebV1", DisplayName = "Legacy Web Server (v1)", DistinguishedName = Dn("LegacyWebV1"), SchemaVersion = 1, MinimalKeySize = 2048, ValidityPeriod = TimeSpan.FromDays(365),
                    NameFlags = 0x1, ExtendedKeyUsages = new[] { serverAuth }, PublishedOn = ca,
                    Acl = TemplateAcl(Dn("LegacyWebV1"), Enroll("LAB\\Domain Users", DomainSid + "-513"))
                },
                new()
                {
                    // ESC13: the issuance policy is linked to the Domain Admins group
                    Name = "AdminAccessPolicy", DisplayName = "Admin Access (issuance policy)", DistinguishedName = Dn("AdminAccessPolicy"), SchemaVersion = 2, MinimalKeySize = 2048, ValidityPeriod = TimeSpan.FromDays(365),
                    ExtendedKeyUsages = new[] { clientAuth }, IssuancePolicies = new[] { "1.3.6.1.4.1.311.21.8.1234.1" }, PublishedOn = ca,
                    Acl = TemplateAcl(Dn("AdminAccessPolicy"), Enroll("LAB\\Domain Users", DomainSid + "-513"))
                },
                new()
                {
                    // unpublished template that nobody can use, but with the same ESC1 settings
                    Name = "OldVpnAuthentication", DisplayName = "Old VPN Authentication", DistinguishedName = Dn("OldVpnAuthentication"), SchemaVersion = 2, MinimalKeySize = 2048, ValidityPeriod = TimeSpan.FromDays(365),
                    NameFlags = 0x1, ExtendedKeyUsages = new[] { clientAuth }, PublishedOn = Array.Empty<string>(),
                    Acl = TemplateAcl(Dn("OldVpnAuthentication"), Enroll("LAB\\Domain Users", DomainSid + "-513"))
                }
            };

            const string pki = "CN=Public Key Services,CN=Services,CN=Configuration," + DomainDn;
            DirectoryObjectAcl PkiAcl(string dn) => new()
            {
                DistinguishedName = dn,
                Kind = DirectoryAclKind.PublicKeyInfrastructure,
                OwnerSid = DomainSid + "-519",
                OwnerName = "LAB\\Enterprise Admins",
                Entries = new[]
                {
                    Ace("LAB\\Enterprise Admins", DomainSid + "-519", DirectoryAccessRights.GenericAll),
                    Ace("BUILTIN\\Administrators", "S-1-5-32-544", DirectoryAccessRights.GenericAll),
                    Ace("LAB\\Cert Publishers", DomainSid + "-517", DirectoryAccessRights.GenericWrite),
                    Ace("NT AUTHORITY\\Authenticated Users", "S-1-5-11", DirectoryAccessRights.GenericRead)
                }
            };

            return new CertificateServicesInfo
            {
                HasData = true,
                Templates = templates,
                IssuancePolicies = new[]
                {
                    new IssuancePolicyInfo { Oid = "1.3.6.1.4.1.311.21.8.1234.1", DisplayName = "Admin Access", LinkedGroupDn = "CN=Domain Admins,CN=Users," + DomainDn },
                    new IssuancePolicyInfo { Oid = "1.3.6.1.4.1.311.21.8.1234.2", DisplayName = "High Assurance" }
                },
                Authorities = new[]
                {
                    new CertificationAuthorityInfo
                    {
                        Name = "LAB-CA01", DnsHostName = "ca01.lab.local", DistinguishedName = $"CN=LAB-CA01,CN=Enrollment Services,{pki}",
                        Templates = templates.Where(t => t.PublishedOn.Count > 0).Select(t => t.Name).ToArray(),
                        Acl = PkiAcl($"CN=LAB-CA01,CN=Enrollment Services,{pki}")
                    }
                },
                ContainerAcls = new[] { PkiAcl("CN=Configuration," + DomainDn), PkiAcl("CN=Services,CN=Configuration," + DomainDn), PkiAcl(pki), PkiAcl("CN=Certificate Templates," + pki), PkiAcl("CN=Enrollment Services," + pki), PkiAcl("CN=NTAuthCertificates," + pki) },
                Detail = "Simulated AD CS."
            };
        }

        private static List<CaCertificateInfo> CreateSimulatedCaCertificates(DateTimeOffset now) => new()
        {
            new CaCertificateInfo
            {
                Store = "Certification Authorities", Subject = "CN=LAB-ROOT-CA", Issuer = "CN=LAB-ROOT-CA", Thumbprint = "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678",
                NotBefore = now.AddYears(-9), NotAfter = now.AddDays(40), KeyAlgorithm = "RSA", KeySize = 2048, RsaExponent = 65537, SignatureHash = "sha1"
            },
            new CaCertificateInfo
            {
                Store = "AIA", Subject = "CN=LAB-CA01", Issuer = "CN=LAB-ROOT-CA", Thumbprint = "0F1E2D3C4B5A69788796A5B4C3D2E1F001122334",
                NotBefore = now.AddYears(-4), NotAfter = now.AddYears(4), KeyAlgorithm = "RSA", KeySize = 1024, RsaExponent = 65537, SignatureHash = "sha1"
            },
            new CaCertificateInfo
            {
                Store = "NTAuthCertificates", Subject = "CN=LAB-CA01", Issuer = "CN=LAB-ROOT-CA", Thumbprint = "0F1E2D3C4B5A69788796A5B4C3D2E1F001122334",
                NotBefore = now.AddYears(-4), NotAfter = now.AddYears(4), KeyAlgorithm = "RSA", KeySize = 1024, RsaExponent = 65537, SignatureHash = "sha1"
            }
        };

        private static TlsProtocolProbe[] Tls(bool tls10, bool tls11, bool tls12, bool tls13) => new[]
        {
            new TlsProtocolProbe("TLS 1.0", tls10 ? TlsProtocolResult.Accepted : TlsProtocolResult.NotAccepted),
            new TlsProtocolProbe("TLS 1.1", tls11 ? TlsProtocolResult.Accepted : TlsProtocolResult.NotAccepted),
            new TlsProtocolProbe("TLS 1.2", tls12 ? TlsProtocolResult.Accepted : TlsProtocolResult.NotAccepted),
            new TlsProtocolProbe("TLS 1.3", tls13 ? TlsProtocolResult.Accepted : TlsProtocolResult.NotAccepted)
        };

        private static List<TlsEndpointInfo> CreateSimulatedTlsEndpoints(DateTimeOffset now) => new()
        {
            new TlsEndpointInfo
            {
                Host = "dc01.lab.local", Port = 636, Role = "LDAPS", Reachable = true,
                Protocols = Tls(tls10: true, tls11: true, tls12: true, tls13: false),
                Certificate = new CaCertificateInfo
                {
                    Store = "TLS endpoint", Subject = "CN=dc01.lab.local", Issuer = "CN=dc01.lab.local", Thumbprint = "11AA22BB33CC44DD55EE66FF77889900AABBCCDD",
                    NotBefore = now.AddYears(-3), NotAfter = now.AddDays(-12), KeyAlgorithm = "RSA", KeySize = 2048, RsaExponent = 65537, SignatureHash = "sha1"
                },
                DnsNames = new[] { "dc01.lab.local" },
                ChainTrusted = false, ChainStatus = "A certificate chain processed, but terminated in a root certificate which is not trusted by the trust provider."
            },
            new TlsEndpointInfo
            {
                Host = "dc02.lab.local", Port = 636, Role = "LDAPS", Reachable = true,
                Protocols = Tls(tls10: false, tls11: false, tls12: true, tls13: true),
                Certificate = new CaCertificateInfo
                {
                    Store = "TLS endpoint", Subject = "CN=dc02.lab.local", Issuer = "CN=LAB-CA01", Thumbprint = "22BB33CC44DD55EE66FF77889900AABBCCDDEEFF",
                    NotBefore = now.AddMonths(-8), NotAfter = now.AddMonths(16), KeyAlgorithm = "RSA", KeySize = 3072, RsaExponent = 65537, SignatureHash = "sha256"
                },
                DnsNames = new[] { "dc02.lab.local", "lab.local" }
            },
            new TlsEndpointInfo
            {
                Host = "rodc01.lab.local", Port = 636, Role = "LDAPS", Reachable = false,
                Error = "No connection could be made because the target machine actively refused it."
            },
            new TlsEndpointInfo
            {
                Host = "ca01.lab.local", Port = 443, Role = "CA web enrollment", Reachable = true,
                Protocols = Tls(tls10: true, tls11: false, tls12: true, tls13: false),
                Certificate = new CaCertificateInfo
                {
                    Store = "TLS endpoint", Subject = "CN=ca01", Issuer = "CN=LAB-CA01", Thumbprint = "33CC44DD55EE66FF77889900AABBCCDDEEFF0011",
                    NotBefore = now.AddYears(-1), NotAfter = now.AddYears(1), KeyAlgorithm = "RSA", KeySize = 3072, RsaExponent = 65537, SignatureHash = "sha256"
                },
                DnsNames = new[] { "ca01" },
                HostNameMatches = false
            }
        };

        private static DomainServicesInfo CreateSimulatedDomainServices(DateTimeOffset now) => new()
        {
            UpnSuffixes = new[] { "example.com" },
            DhcpServers = new[] { new RegisteredServer { Name = "dc01.lab.local", WhenCreated = now.AddDays(-1650) }, new RegisteredServer { Name = "dc02.lab.local", WhenCreated = now.AddDays(-700) } },
            ExchangeOrganization = "LAB", ExchangeOrganizationCreated = now.AddDays(-1700), ExchangeOrganizationVersion = 16763, ExchangeSchemaVersion = 17003,
            ExchangeServers = new[] { new RegisteredServer { Name = "EX01", Version = "Version 15.2 (Build 31748.10)", WhenCreated = now.AddDays(-900) } },
            ConfigurationManagerSites = new[] { new RegisteredServer { Name = "SMS-Site-P01", SiteCode = "P01", WhenCreated = now.AddDays(-1200) } },
            ManagementPoints = new[] { new RegisteredServer { Name = "sccm01.lab.local", SiteCode = "P01", Version = "5.00.9128.1000", WhenCreated = now.AddDays(-1200) } },
            FederationFarms = new[] { new RegisteredServer { Name = "a1b2c3d4-0000-4000-8000-1234567890ab", WhenCreated = now.AddDays(-1400) } },
            EntraTenantName = "example.onmicrosoft.com", EntraTenantId = "00000000-0000-4000-8000-000000000001",
            EntraObjects = new[]
            {
                new EntraSyncObject
                {
                    Name = "MSOL_4f2a91c3", WhenCreated = now.AddDays(-1100),
                    Description = "Account created by Microsoft Azure Active Directory Connect with installation identifier '4f2a91c3' running on computer 'SRV-SYNC01' configured to synchronize to tenant 'example.onmicrosoft.com'."
                },
                new EntraSyncObject { Name = "AZUREADSSOACC$", WhenCreated = now.AddDays(-1100) }
            }
        };

        private static ExtendedDirectoryInfo CreateSimulatedExtended(DateTimeOffset now) => new()
        {
            HasData = true,
            OrganizationalUnits = new OrganizationalUnitInfo[]
            {
                new() { Name = "Domain Controllers", DistinguishedName = "OU=Domain Controllers," + DomainDn, LinkedGpoCount = 2, WhenCreated = now.AddDays(-3100) },
                new() { Name = "Servers", DistinguishedName = "OU=Servers," + DomainDn, LinkedGpoCount = 3, WhenCreated = now.AddDays(-2800) },
                new() { Name = "Workstations", DistinguishedName = "OU=Workstations," + DomainDn, LinkedGpoCount = 2, WhenCreated = now.AddDays(-2800) },
                new() { Name = "Laptops", DistinguishedName = "OU=Laptops," + DomainDn, LinkedGpoCount = 1, WhenCreated = now.AddDays(-400) },
                new() { Name = "Legacy", DistinguishedName = "OU=Legacy,OU=Servers," + DomainDn, LinkedGpoCount = 0, BlocksInheritance = true, WhenCreated = now.AddDays(-1900) },
                new() { Name = "Service Accounts", DistinguishedName = "OU=Service Accounts," + DomainDn, LinkedGpoCount = 0, WhenCreated = now.AddDays(-1500) },
                new() { Name = "Staging", DistinguishedName = "OU=Staging," + DomainDn, LinkedGpoCount = 0, WhenCreated = now.AddDays(-300) }
            },
            Groups = new DirectoryGroupInfo[]
            {
                new() { Name = "Domain Admins", Scope = "Global", MemberCount = 6, IsAdminCount = true, Sid = "S-1-5-21-1004336348-1177238915-682003330-512", DistinguishedName = "CN=Domain Admins,CN=Users," + DomainDn },
                new() { Name = "Domain Users", Scope = "Global", MemberCount = 0, Sid = "S-1-5-21-1004336348-1177238915-682003330-513", DistinguishedName = "CN=Domain Users,CN=Users," + DomainDn },
                new() { Name = "IT-Helpdesk", Scope = "Global", MemberCount = 14, DistinguishedName = "CN=IT-Helpdesk,OU=Groups," + DomainDn },
                new() { Name = "SQL-Admins", Scope = "Domain local", MemberCount = 3, DistinguishedName = "CN=SQL-Admins,OU=Groups," + DomainDn },
                new() { Name = "Project-Alpha (old)", Scope = "Universal", MemberCount = 0, DistinguishedName = "CN=Project-Alpha (old),OU=Groups," + DomainDn },
                new() { Name = "Sales-Mail", Scope = "Universal", IsSecurity = false, MemberCount = 40, DistinguishedName = "CN=Sales-Mail,OU=Groups," + DomainDn },
                new() { Name = "Legacy-Backup-Operators", Scope = "Global", MemberCount = 0, IsAdminCount = true, DistinguishedName = "CN=Legacy-Backup-Operators,OU=Groups," + DomainDn }
            },
            SchemaObjects = new SchemaObjectInfo[]
            {
                new() { Name = "user", ObjectClass = "classSchema", WhenCreated = now.AddDays(-3100), WhenChanged = now.AddDays(-1200) },
                new() { Name = "ms-Mcs-AdmPwd", ObjectClass = "attributeSchema", WhenCreated = now.AddDays(-2000), WhenChanged = now.AddDays(-2000) },
                new() { Name = "ms-Mcs-AdmPwdExpirationTime", ObjectClass = "attributeSchema", WhenCreated = now.AddDays(-2000), WhenChanged = now.AddDays(-2000) },
                new() { Name = "msExchMailboxGuid", ObjectClass = "attributeSchema", WhenCreated = now.AddDays(-1700), WhenChanged = now.AddDays(-1700) },
                new() { Name = "msLAPS-Password", ObjectClass = "attributeSchema", WhenCreated = now.AddDays(-400), WhenChanged = now.AddDays(-400) },
                new() { Name = "computer", ObjectClass = "classSchema", WhenCreated = now.AddDays(-3100), WhenChanged = now.AddDays(-400) }
            },
            DnsRecords = new DnsRecordInfo[]
            {
                new() { Zone = "lab.local", Name = "dc01", Type = "A", Data = "10.0.0.10" },
                new() { Zone = "lab.local", Name = "dc02", Type = "A", Data = "10.0.0.11" },
                new() { Zone = "lab.local", Name = "ca01", Type = "A", Data = "10.0.0.20" },
                new() { Zone = "lab.local", Name = "fileserver", Type = "A", Data = "10.0.1.5" },
                new() { Zone = "lab.local", Name = "wpad", Type = "A", Data = "10.0.9.9" },
                new() { Zone = "lab.local", Name = "oldapp", Type = "CNAME" },
                new() { Zone = "lab.local", Name = "_ldap._tcp", Type = "SRV" },
                new() { Zone = "lab.local", Name = "retired-host", Type = "A", Data = "10.0.1.99", Tombstoned = true },
                new() { Zone = "_msdcs.lab.local", Name = "@", Type = "NS" }
            },
            Printers = new PrinterInfo[]
            {
                new() { Name = "Floor1-HP", Server = "print01.lab.local", ShareName = "Floor1-HP", DriverName = "HP Universal Printing PCL 6", Location = "HQ/Floor 1" },
                new() { Name = "Accounting-Xerox", Server = "print01.lab.local", ShareName = "Acc-Xerox", DriverName = "Xerox Global Print Driver", Location = "HQ/Floor 2" }
            },
            SiteLinks = new SiteLinkInfo[]
            {
                new() { Name = "DEFAULTIPSITELINK", Cost = 100, IntervalMinutes = 180, Sites = new[] { "HQ", "Remote01" }, ChangeNotification = false },
                new() { Name = "HQ-Remote02", Cost = 500, IntervalMinutes = 1440, Sites = new[] { "HQ" } }
            },
            AuthenticationSilos = new AuthenticationSiloInfo[]
            {
                new() { Name = "Tier0-Silo", Enforced = false, Members = new[] { "CN=tier0-admin,OU=Admins," + DomainDn } }
            },
            AuthenticationPolicies = new AuthenticationPolicyInfo[]
            {
                new() { Name = "Tier0-Policy", Enforced = false, UserTgtLifetimeMinutes = 240 }
            },
            BitLockerKeys = new BitLockerRecoveryInfo[]
            {
                new() { ComputerName = "WKS-002", KeyCount = 1, LastBackup = now.AddDays(-60) },
                new() { ComputerName = "WKS-003", KeyCount = 2, LastBackup = now.AddDays(-20) }
            }
        };

        private static List<CaHostInfo> CreateSimulatedCaHosts() => new()
        {
            new CaHostInfo
            {
                Name = "LAB-CA01", Host = "ca01.lab.local", IsDomainController = false, HasRegistryData = true,
                EditFlags = 0x00140600, InterfaceFlags = 0x00000041, AuditFilter = 0, SignatureHash = "sha1",
                KeyProvider = "Microsoft Software Key Storage Provider",
                DisabledExtensions = new[] { "1.3.6.1.4.1.311.25.2" },
                Permissions = new CaAccessEntry[]
                {
                    new() { Principal = "BUILTIN\\Administrators", PrincipalSid = "S-1-5-32-544", Rights = CaAccessRights.ManageCa | CaAccessRights.ManageCertificates | CaAccessRights.Read | CaAccessRights.Enroll },
                    new() { Principal = "LAB\\Domain Admins", PrincipalSid = DomainSid + "-512", Rights = CaAccessRights.ManageCa | CaAccessRights.ManageCertificates | CaAccessRights.Read | CaAccessRights.Enroll },
                    new() { Principal = "LAB\\Enterprise Admins", PrincipalSid = DomainSid + "-519", Rights = CaAccessRights.ManageCa | CaAccessRights.ManageCertificates | CaAccessRights.Read | CaAccessRights.Enroll },
                    new() { Principal = "NT AUTHORITY\\Authenticated Users", PrincipalSid = "S-1-5-11", Rights = CaAccessRights.Read | CaAccessRights.Enroll },
                    new() { Principal = "LAB\\Helpdesk Tier2", PrincipalSid = DomainSid + "-1150", Rights = CaAccessRights.ManageCertificates }
                },
                WebEnrollment = new CaWebEnrollmentInfo
                {
                    HttpAvailable = true, HttpAuthSchemes = new[] { "NTLM", "Negotiate" },
                    HttpsAvailable = true, HttpsAuthSchemes = new[] { "NTLM", "Negotiate" }
                }
            }
        };

        private static List<RodcPolicyInfo> CreateSimulatedRodcs() => new()
        {
            new RodcPolicyInfo
            {
                Name = "RODC01",
                KrbtgtAccount = "krbtgt_4711",
                Allowed = new[]
                {
                    new RodcPrincipal { Name = "Allowed RODC Password Replication Group", Sid = DomainSid + "-571" },
                    new RodcPrincipal { Name = "Domain Users", Sid = DomainSid + "-513" }
                },
                Denied = new[] { new RodcPrincipal { Name = "Denied RODC Password Replication Group", Sid = DomainSid + "-572" } },
                RevealedAccounts = new[] { "jsmith", "helpdesk.lead", "RODC01$" }
            }
        };
    }
}
