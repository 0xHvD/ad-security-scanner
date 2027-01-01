using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Adapters;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Tests;

/// <summary>
/// Test adapter that forwards every call to the simulation data; tests override only what they need.
/// </summary>
internal class ForwardingAdapter : IActiveDirectoryAdapter
{
    private readonly SimulationActiveDirectoryAdapter _inner;

    public ForwardingAdapter() : this(null)
    {
    }

    /// <summary>Forwards to the simulation data of a seed file (the built-in data when <paramref name="seedPath"/> is <c>null</c>).</summary>
    public ForwardingAdapter(string? seedPath) => _inner = new(seedPath);

    public virtual Task<IReadOnlyCollection<DomainControllerReplicationStatus>> GetDomainControllerReplicationStatusAsync(CancellationToken cancellationToken = default) => _inner.GetDomainControllerReplicationStatusAsync(cancellationToken);
    public virtual Task<IReadOnlyCollection<UserAccountInfo>> GetUserAccountsAsync(CancellationToken cancellationToken = default) => _inner.GetUserAccountsAsync(cancellationToken);
    public virtual Task<PasswordPolicyInfo> GetPasswordPolicyAsync(CancellationToken cancellationToken = default) => _inner.GetPasswordPolicyAsync(cancellationToken);
    public virtual Task<LdapSecuritySettings> GetLdapSecuritySettingsAsync(CancellationToken cancellationToken = default) => _inner.GetLdapSecuritySettingsAsync(cancellationToken);
    public virtual Task<InfrastructureProtocolSettings> GetInfrastructureProtocolsAsync(CancellationToken cancellationToken = default) => _inner.GetInfrastructureProtocolsAsync(cancellationToken);
    public virtual Task<IReadOnlyCollection<GroupPolicyObject>> GetGroupPolicyObjectsAsync(CancellationToken cancellationToken = default) => _inner.GetGroupPolicyObjectsAsync(cancellationToken);
    public virtual Task<AuditPolicyStatus> GetAuditPolicyStatusAsync(CancellationToken cancellationToken = default) => _inner.GetAuditPolicyStatusAsync(cancellationToken);
    public virtual Task<RdpSecurityStatus> GetRdpSecurityStatusAsync(CancellationToken cancellationToken = default) => _inner.GetRdpSecurityStatusAsync(cancellationToken);
    public virtual Task<UncHardeningStatus> GetUncHardeningStatusAsync(CancellationToken cancellationToken = default) => _inner.GetUncHardeningStatusAsync(cancellationToken);
    public virtual Task<IReadOnlyCollection<DomainControllerBackupStatus>> GetDomainControllerBackupsAsync(CancellationToken cancellationToken = default) => _inner.GetDomainControllerBackupsAsync(cancellationToken);
    public virtual Task<IReadOnlyCollection<ActiveDirectorySiteInfo>> GetActiveDirectorySitesAsync(CancellationToken cancellationToken = default) => _inner.GetActiveDirectorySitesAsync(cancellationToken);
    public virtual Task<ScriptEnginePolicyStatus> GetScriptEnginePolicyStatusAsync(CancellationToken cancellationToken = default) => _inner.GetScriptEnginePolicyStatusAsync(cancellationToken);
    public virtual Task<NameResolutionPolicyStatus> GetNameResolutionPolicyStatusAsync(CancellationToken cancellationToken = default) => _inner.GetNameResolutionPolicyStatusAsync(cancellationToken);
    public virtual Task<IReadOnlyCollection<DomainControllerServiceStatus>> GetDomainControllerServiceStatusAsync(CancellationToken cancellationToken = default) => _inner.GetDomainControllerServiceStatusAsync(cancellationToken);
    public virtual Task<DnsZoneSecurityStatus> GetDnsZoneSecurityStatusAsync(CancellationToken cancellationToken = default) => _inner.GetDnsZoneSecurityStatusAsync(cancellationToken);
    public virtual Task<SmbSigningStatus> GetSmbSigningStatusAsync(CancellationToken cancellationToken = default) => _inner.GetSmbSigningStatusAsync(cancellationToken);
    public virtual Task<SysvolReplicationStatus> GetSysvolReplicationStatusAsync(CancellationToken cancellationToken = default) => _inner.GetSysvolReplicationStatusAsync(cancellationToken);
    public virtual Task<IReadOnlyCollection<DomainTrustInfo>> GetDomainTrustsAsync(CancellationToken cancellationToken = default) => _inner.GetDomainTrustsAsync(cancellationToken);
    public virtual Task<LdapClientDiscoveryStatus> GetLdapClientDiscoveryStatusAsync(CancellationToken cancellationToken = default) => _inner.GetLdapClientDiscoveryStatusAsync(cancellationToken);
    public virtual Task<DomainInfo> GetDomainInfoAsync(CancellationToken cancellationToken = default) => _inner.GetDomainInfoAsync(cancellationToken);
    public virtual Task<IReadOnlyCollection<ComputerAccountInfo>> GetComputerAccountsAsync(CancellationToken cancellationToken = default) => _inner.GetComputerAccountsAsync(cancellationToken);
    public virtual Task<IReadOnlyCollection<PrivilegedGroupInfo>> GetPrivilegedGroupsAsync(CancellationToken cancellationToken = default) => _inner.GetPrivilegedGroupsAsync(cancellationToken);
    public virtual Task<IReadOnlyCollection<FinePasswordPolicyInfo>> GetFineGrainedPasswordPoliciesAsync(CancellationToken cancellationToken = default) => _inner.GetFineGrainedPasswordPoliciesAsync(cancellationToken);
    public virtual Task<IReadOnlyCollection<DirectoryObjectAcl>> GetDirectoryAclsAsync(CancellationToken cancellationToken = default) => _inner.GetDirectoryAclsAsync(cancellationToken);
    public virtual Task<IReadOnlyCollection<FileSystemAclInfo>> GetSysvolAclsAsync(CancellationToken cancellationToken = default) => _inner.GetSysvolAclsAsync(cancellationToken);
    public virtual Task<PolicySettingsSnapshot> GetPolicySettingsAsync(CancellationToken cancellationToken = default) => _inner.GetPolicySettingsAsync(cancellationToken);
    public virtual Task<GppScanResult> GetGppCredentialsAsync(CancellationToken cancellationToken = default) => _inner.GetGppCredentialsAsync(cancellationToken);
    public virtual Task<IReadOnlyCollection<DomainControllerInfo>> GetDomainControllersAsync(CancellationToken cancellationToken = default) => _inner.GetDomainControllersAsync(cancellationToken);
    public virtual Task<IReadOnlyCollection<WellKnownAccountInfo>> GetWellKnownAccountsAsync(CancellationToken cancellationToken = default) => _inner.GetWellKnownAccountsAsync(cancellationToken);
    public virtual Task<CertificateServicesInfo> GetCertificateServicesAsync(CancellationToken cancellationToken = default) => _inner.GetCertificateServicesAsync(cancellationToken);
    public virtual Task<IReadOnlyCollection<RodcPolicyInfo>> GetRodcPoliciesAsync(CancellationToken cancellationToken = default) => _inner.GetRodcPoliciesAsync(cancellationToken);
    public virtual Task<IReadOnlyCollection<CaCertificateInfo>> GetCaCertificatesAsync(CancellationToken cancellationToken = default) => _inner.GetCaCertificatesAsync(cancellationToken);
    public virtual IReadOnlyCollection<string> CollectionWarnings => Array.Empty<string>();
    public virtual Task<IReadOnlyCollection<TlsEndpointInfo>> GetTlsEndpointsAsync(CancellationToken cancellationToken = default) => _inner.GetTlsEndpointsAsync(cancellationToken);
    public virtual Task<IReadOnlyCollection<CertificateMappingStatus>> GetCertificateMappingStatusAsync(CancellationToken cancellationToken = default) => _inner.GetCertificateMappingStatusAsync(cancellationToken);
    public virtual Task<IReadOnlyCollection<NetlogonEnforcementStatus>> GetNetlogonEnforcementAsync(CancellationToken cancellationToken = default) => _inner.GetNetlogonEnforcementAsync(cancellationToken);
    public virtual Task<ManagedServiceAccountScan> GetManagedServiceAccountsAsync(CancellationToken cancellationToken = default) => _inner.GetManagedServiceAccountsAsync(cancellationToken);
    public virtual Task<GpoFilterMembership> GetGpoFilterMembershipAsync(CancellationToken cancellationToken = default) => _inner.GetGpoFilterMembershipAsync(cancellationToken);

    public virtual Task<IReadOnlyDictionary<string, PrincipalKind>> GetPrincipalKindsAsync(IReadOnlyCollection<string> sids, CancellationToken cancellationToken = default) => _inner.GetPrincipalKindsAsync(sids, cancellationToken);
    public virtual Task<GpoContentScanResult> GetGpoContentAsync(CancellationToken cancellationToken = default) => _inner.GetGpoContentAsync(cancellationToken);
    public virtual Task<ExtendedDirectoryInfo> GetExtendedDirectoryInfoAsync(CancellationToken cancellationToken = default) => _inner.GetExtendedDirectoryInfoAsync(cancellationToken);
    public virtual Task<DomainServicesInfo> GetDomainServicesAsync(CancellationToken cancellationToken = default) => _inner.GetDomainServicesAsync(cancellationToken);
    public virtual Task<IReadOnlyCollection<DomainControllerMaintenance>> GetDomainControllerMaintenanceAsync(CancellationToken cancellationToken = default) => _inner.GetDomainControllerMaintenanceAsync(cancellationToken);
    public virtual Task<IReadOnlyCollection<CaHostInfo>> GetCaHostsAsync(CancellationToken cancellationToken = default) => _inner.GetCaHostsAsync(cancellationToken);
}

internal sealed class FixedAdapterFactory : IActiveDirectoryAdapterFactory
{
    private readonly IActiveDirectoryAdapter _adapter;

    public FixedAdapterFactory(IActiveDirectoryAdapter adapter) => _adapter = adapter;

    public IActiveDirectoryAdapter Create(AssessmentContext context) => _adapter;
}
