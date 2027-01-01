using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Adapters;

/// <summary>
/// Passive mode: forwards every call to the real adapter except the collectors that would open a connection to an individual server
/// (remote registry, TLS and HTTP probes, replication RPC). Those return no data, so even code that is not a check (the domain
/// overview) cannot touch the servers. The directory (LDAP) and SYSVOL are read as usual.
/// </summary>
public sealed class PassiveActiveDirectoryAdapter : IActiveDirectoryAdapter
{
    private readonly IActiveDirectoryAdapter _inner;

    public PassiveActiveDirectoryAdapter(IActiveDirectoryAdapter inner) => _inner = inner;

    public IReadOnlyCollection<string> CollectionWarnings => _inner.CollectionWarnings;

    public Task<IReadOnlyCollection<DomainControllerReplicationStatus>> GetDomainControllerReplicationStatusAsync(CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyCollection<DomainControllerReplicationStatus>>(Array.Empty<DomainControllerReplicationStatus>());
    public Task<IReadOnlyCollection<UserAccountInfo>> GetUserAccountsAsync(CancellationToken cancellationToken = default) => _inner.GetUserAccountsAsync(cancellationToken);
    public Task<PasswordPolicyInfo> GetPasswordPolicyAsync(CancellationToken cancellationToken = default) => _inner.GetPasswordPolicyAsync(cancellationToken);
    public Task<LdapSecuritySettings> GetLdapSecuritySettingsAsync(CancellationToken cancellationToken = default) => _inner.GetLdapSecuritySettingsAsync(cancellationToken);
    public Task<InfrastructureProtocolSettings> GetInfrastructureProtocolsAsync(CancellationToken cancellationToken = default) => _inner.GetInfrastructureProtocolsAsync(cancellationToken);
    public Task<IReadOnlyCollection<GroupPolicyObject>> GetGroupPolicyObjectsAsync(CancellationToken cancellationToken = default) => _inner.GetGroupPolicyObjectsAsync(cancellationToken);
    public Task<AuditPolicyStatus> GetAuditPolicyStatusAsync(CancellationToken cancellationToken = default) => _inner.GetAuditPolicyStatusAsync(cancellationToken);
    public Task<RdpSecurityStatus> GetRdpSecurityStatusAsync(CancellationToken cancellationToken = default) => _inner.GetRdpSecurityStatusAsync(cancellationToken);
    public Task<UncHardeningStatus> GetUncHardeningStatusAsync(CancellationToken cancellationToken = default) => _inner.GetUncHardeningStatusAsync(cancellationToken);
    public Task<IReadOnlyCollection<DomainControllerBackupStatus>> GetDomainControllerBackupsAsync(CancellationToken cancellationToken = default) => _inner.GetDomainControllerBackupsAsync(cancellationToken);
    public Task<IReadOnlyCollection<ActiveDirectorySiteInfo>> GetActiveDirectorySitesAsync(CancellationToken cancellationToken = default) => _inner.GetActiveDirectorySitesAsync(cancellationToken);
    public Task<ScriptEnginePolicyStatus> GetScriptEnginePolicyStatusAsync(CancellationToken cancellationToken = default) => _inner.GetScriptEnginePolicyStatusAsync(cancellationToken);
    public Task<NameResolutionPolicyStatus> GetNameResolutionPolicyStatusAsync(CancellationToken cancellationToken = default) => _inner.GetNameResolutionPolicyStatusAsync(cancellationToken);
    public Task<IReadOnlyCollection<DomainControllerServiceStatus>> GetDomainControllerServiceStatusAsync(CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyCollection<DomainControllerServiceStatus>>(Array.Empty<DomainControllerServiceStatus>());
    public Task<DnsZoneSecurityStatus> GetDnsZoneSecurityStatusAsync(CancellationToken cancellationToken = default) => _inner.GetDnsZoneSecurityStatusAsync(cancellationToken);
    public Task<SmbSigningStatus> GetSmbSigningStatusAsync(CancellationToken cancellationToken = default) => _inner.GetSmbSigningStatusAsync(cancellationToken);
    public Task<SysvolReplicationStatus> GetSysvolReplicationStatusAsync(CancellationToken cancellationToken = default) => _inner.GetSysvolReplicationStatusAsync(cancellationToken);
    public Task<IReadOnlyCollection<DomainTrustInfo>> GetDomainTrustsAsync(CancellationToken cancellationToken = default) => _inner.GetDomainTrustsAsync(cancellationToken);
    public Task<LdapClientDiscoveryStatus> GetLdapClientDiscoveryStatusAsync(CancellationToken cancellationToken = default) => _inner.GetLdapClientDiscoveryStatusAsync(cancellationToken);
    public Task<DomainInfo> GetDomainInfoAsync(CancellationToken cancellationToken = default) => _inner.GetDomainInfoAsync(cancellationToken);
    public Task<IReadOnlyCollection<ComputerAccountInfo>> GetComputerAccountsAsync(CancellationToken cancellationToken = default) => _inner.GetComputerAccountsAsync(cancellationToken);
    public Task<IReadOnlyCollection<PrivilegedGroupInfo>> GetPrivilegedGroupsAsync(CancellationToken cancellationToken = default) => _inner.GetPrivilegedGroupsAsync(cancellationToken);
    public Task<IReadOnlyCollection<FinePasswordPolicyInfo>> GetFineGrainedPasswordPoliciesAsync(CancellationToken cancellationToken = default) => _inner.GetFineGrainedPasswordPoliciesAsync(cancellationToken);
    public Task<IReadOnlyCollection<DirectoryObjectAcl>> GetDirectoryAclsAsync(CancellationToken cancellationToken = default) => _inner.GetDirectoryAclsAsync(cancellationToken);
    public Task<IReadOnlyCollection<FileSystemAclInfo>> GetSysvolAclsAsync(CancellationToken cancellationToken = default) => _inner.GetSysvolAclsAsync(cancellationToken);
    public Task<PolicySettingsSnapshot> GetPolicySettingsAsync(CancellationToken cancellationToken = default) => _inner.GetPolicySettingsAsync(cancellationToken);
    public Task<GppScanResult> GetGppCredentialsAsync(CancellationToken cancellationToken = default) => _inner.GetGppCredentialsAsync(cancellationToken);
    public Task<IReadOnlyCollection<DomainControllerInfo>> GetDomainControllersAsync(CancellationToken cancellationToken = default) => _inner.GetDomainControllersAsync(cancellationToken);
    public Task<IReadOnlyCollection<WellKnownAccountInfo>> GetWellKnownAccountsAsync(CancellationToken cancellationToken = default) => _inner.GetWellKnownAccountsAsync(cancellationToken);
    public Task<CertificateServicesInfo> GetCertificateServicesAsync(CancellationToken cancellationToken = default) => _inner.GetCertificateServicesAsync(cancellationToken);
    public Task<IReadOnlyCollection<RodcPolicyInfo>> GetRodcPoliciesAsync(CancellationToken cancellationToken = default) => _inner.GetRodcPoliciesAsync(cancellationToken);
    public Task<IReadOnlyCollection<CaCertificateInfo>> GetCaCertificatesAsync(CancellationToken cancellationToken = default) => _inner.GetCaCertificatesAsync(cancellationToken);
    public Task<IReadOnlyCollection<TlsEndpointInfo>> GetTlsEndpointsAsync(CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyCollection<TlsEndpointInfo>>(Array.Empty<TlsEndpointInfo>());
    public Task<IReadOnlyCollection<CaHostInfo>> GetCaHostsAsync(CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyCollection<CaHostInfo>>(Array.Empty<CaHostInfo>());
    public Task<IReadOnlyCollection<CertificateMappingStatus>> GetCertificateMappingStatusAsync(CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyCollection<CertificateMappingStatus>>(Array.Empty<CertificateMappingStatus>());
    public Task<IReadOnlyCollection<NetlogonEnforcementStatus>> GetNetlogonEnforcementAsync(CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyCollection<NetlogonEnforcementStatus>>(Array.Empty<NetlogonEnforcementStatus>());
    public Task<ManagedServiceAccountScan> GetManagedServiceAccountsAsync(CancellationToken cancellationToken = default) => _inner.GetManagedServiceAccountsAsync(cancellationToken);
    public Task<GpoFilterMembership> GetGpoFilterMembershipAsync(CancellationToken cancellationToken = default) => _inner.GetGpoFilterMembershipAsync(cancellationToken);

    public Task<IReadOnlyDictionary<string, PrincipalKind>> GetPrincipalKindsAsync(IReadOnlyCollection<string> sids, CancellationToken cancellationToken = default) => _inner.GetPrincipalKindsAsync(sids, cancellationToken);
    public Task<GpoContentScanResult> GetGpoContentAsync(CancellationToken cancellationToken = default) => _inner.GetGpoContentAsync(cancellationToken);
    public Task<ExtendedDirectoryInfo> GetExtendedDirectoryInfoAsync(CancellationToken cancellationToken = default) => _inner.GetExtendedDirectoryInfoAsync(cancellationToken);
    public Task<DomainServicesInfo> GetDomainServicesAsync(CancellationToken cancellationToken = default) => _inner.GetDomainServicesAsync(cancellationToken);
    public Task<IReadOnlyCollection<DomainControllerMaintenance>> GetDomainControllerMaintenanceAsync(CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyCollection<DomainControllerMaintenance>>(Array.Empty<DomainControllerMaintenance>());
}
