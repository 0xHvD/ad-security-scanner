using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Abstractions;

/// <summary>
/// Facade over the directory service to keep checks testable and decoupled from the transport layer.
/// </summary>
public interface IActiveDirectoryAdapter
{
    Task<IReadOnlyCollection<DomainControllerReplicationStatus>> GetDomainControllerReplicationStatusAsync(CancellationToken cancellationToken = default);

    Task<IReadOnlyCollection<UserAccountInfo>> GetUserAccountsAsync(CancellationToken cancellationToken = default);

    Task<PasswordPolicyInfo> GetPasswordPolicyAsync(CancellationToken cancellationToken = default);

    Task<LdapSecuritySettings> GetLdapSecuritySettingsAsync(CancellationToken cancellationToken = default);

    Task<InfrastructureProtocolSettings> GetInfrastructureProtocolsAsync(CancellationToken cancellationToken = default);

    Task<IReadOnlyCollection<GroupPolicyObject>> GetGroupPolicyObjectsAsync(CancellationToken cancellationToken = default);

    Task<AuditPolicyStatus> GetAuditPolicyStatusAsync(CancellationToken cancellationToken = default);

    Task<RdpSecurityStatus> GetRdpSecurityStatusAsync(CancellationToken cancellationToken = default);

    Task<UncHardeningStatus> GetUncHardeningStatusAsync(CancellationToken cancellationToken = default);

    Task<IReadOnlyCollection<DomainControllerBackupStatus>> GetDomainControllerBackupsAsync(CancellationToken cancellationToken = default);

    Task<IReadOnlyCollection<ActiveDirectorySiteInfo>> GetActiveDirectorySitesAsync(CancellationToken cancellationToken = default);

    Task<ScriptEnginePolicyStatus> GetScriptEnginePolicyStatusAsync(CancellationToken cancellationToken = default);

    Task<NameResolutionPolicyStatus> GetNameResolutionPolicyStatusAsync(CancellationToken cancellationToken = default);

    Task<IReadOnlyCollection<DomainControllerServiceStatus>> GetDomainControllerServiceStatusAsync(CancellationToken cancellationToken = default);

    Task<DnsZoneSecurityStatus> GetDnsZoneSecurityStatusAsync(CancellationToken cancellationToken = default);

    Task<SmbSigningStatus> GetSmbSigningStatusAsync(CancellationToken cancellationToken = default);

    Task<SysvolReplicationStatus> GetSysvolReplicationStatusAsync(CancellationToken cancellationToken = default);

    Task<IReadOnlyCollection<DomainTrustInfo>> GetDomainTrustsAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Domain- and forest-level facts (functional levels, KRBTGT age, Guest account, MachineAccountQuota, ...).
    /// </summary>
    Task<DomainInfo> GetDomainInfoAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Computer accounts including domain controllers (operating system, delegation, LAPS coverage).
    /// </summary>
    Task<IReadOnlyCollection<ComputerAccountInfo>> GetComputerAccountsAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Privileged and operator groups (Domain/Enterprise/Schema Admins, Administrators, operator groups, DnsAdmins, ...)
    /// with direct, nested and effective membership.
    /// </summary>
    Task<IReadOnlyCollection<PrivilegedGroupInfo>> GetPrivilegedGroupsAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Fine-grained password policies (password settings objects).
    /// </summary>
    Task<IReadOnlyCollection<FinePasswordPolicyInfo>> GetFineGrainedPasswordPoliciesAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Security descriptors of the objects that matter for privilege escalation: domain root, AdminSDHolder, the Domain
    /// Controllers OU, the Policies container, the privileged groups and the organizational units.
    /// </summary>
    Task<IReadOnlyCollection<DirectoryObjectAcl>> GetDirectoryAclsAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// NTFS permissions of the SYSVOL Policies and scripts folders and of NETLOGON.
    /// </summary>
    Task<IReadOnlyCollection<FileSystemAclInfo>> GetSysvolAclsAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Registry based settings of all GPOs (Security Options, Administrative Templates) and the GPO links, used to work
    /// out the effective NTLM, SMB, LSA, WinRM, Installer and Kerberos policy.
    /// </summary>
    Task<PolicySettingsSnapshot> GetPolicySettingsAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Group Policy Preferences items with stored passwords (cpassword) found in SYSVOL.
    /// </summary>
    Task<GppScanResult> GetGppCredentialsAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Domain controllers (writable and read-only) with site, FSMO roles, global catalog flag, owner and creation date.
    /// </summary>
    Task<IReadOnlyCollection<DomainControllerInfo>> GetDomainControllersAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// The accounts every domain creates by default (RID 500 Administrator, 501 Guest, 502 krbtgt, 503 DefaultAccount).
    /// </summary>
    Task<IReadOnlyCollection<WellKnownAccountInfo>> GetWellKnownAccountsAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Certificate templates, enterprise certification authorities and the ACLs of the Public Key Services objects (AD CS).
    /// </summary>
    Task<CertificateServicesInfo> GetCertificateServicesAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Read-only domain controllers with their password replication policy and the accounts they have cached.
    /// </summary>
    Task<IReadOnlyCollection<RodcPolicyInfo>> GetRodcPoliciesAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// CA certificates published in Active Directory: root certificates, intermediate certificates and the NTAuth store.
    /// </summary>
    Task<IReadOnlyCollection<CaCertificateInfo>> GetCaCertificatesAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// TLS endpoints as seen from the assessing host: LDAPS on every domain controller and the HTTPS site of the CA web enrollment.
    /// </summary>
    Task<IReadOnlyCollection<TlsEndpointInfo>> GetTlsEndpointsAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Configuration that lives on the CA hosts: policy and interface flags, key storage provider, CA permissions and
    /// the web enrollment site.
    /// </summary>
    Task<IReadOnlyCollection<CaHostInfo>> GetCaHostsAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Certificate mapping settings (KDC and Schannel registry values) of the domain controllers, needed for ESC10.
    /// </summary>
    Task<IReadOnlyCollection<CertificateMappingStatus>> GetCertificateMappingStatusAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Netlogon secure channel enforcement (Zerologon hardening) of the domain controllers.
    /// </summary>
    Task<IReadOnlyCollection<NetlogonEnforcementStatus>> GetNetlogonEnforcementAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Directory inventory for the "More domain information" tab: OUs, all groups, schema objects, DNS records, printers, BitLocker keys.
    /// </summary>
    Task<ExtendedDirectoryInfo> GetExtendedDirectoryInfoAsync(CancellationToken cancellationToken = default);

    /// <summary>Services that register themselves in the directory (DHCP, Exchange, Configuration Manager, AD FS, Entra Connect).</summary>
    Task<DomainServicesInfo> GetDomainServicesAsync(CancellationToken cancellationToken = default);

    /// <summary>Last restart and last updates, asked from every domain controller over WMI; empty in passive mode.</summary>
    Task<IReadOnlyCollection<DomainControllerMaintenance>> GetDomainControllerMaintenanceAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Group and delegated managed service accounts with the principals that may retrieve their passwords.
    /// </summary>
    Task<ManagedServiceAccountScan> GetManagedServiceAccountsAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// What the GPOs deliver (scripts, scheduled tasks, copied files, software packages) with the ACL of each target, and the state of the GPO
    /// folders in SYSVOL (versions, empty folders, orphaned folders, replication leftovers).
    /// </summary>
    Task<GpoContentScanResult> GetGpoContentAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// The computers that belong to the groups the GPOs are filtered to (security filtering), nested groups resolved.
    /// </summary>
    Task<GpoFilterMembership> GetGpoFilterMembershipAsync(CancellationToken cancellationToken = default);

    /// <summary>Whether the SIDs of permission entries are users, groups or computers; a SID that cannot be resolved is missing.</summary>
    Task<IReadOnlyDictionary<string, PrincipalKind>> GetPrincipalKindsAsync(IReadOnlyCollection<string> sids, CancellationToken cancellationToken = default);

    /// <summary>
    /// Problems of the data collection that do not fail a collector as a whole: items that could not be read, lists that were cut
    /// off, collections that fell back to defaults. They are shown in the report so that a reader knows which "no finding" results
    /// rest on incomplete data. Adapters that cannot lose data report none.
    /// </summary>
    IReadOnlyCollection<string> CollectionWarnings => Array.Empty<string>();

    /// <summary>
    /// How often a caller was given a list whose collection broke off. The engine compares it before and after each check: a check that
    /// read such a list cannot prove that there is no finding.
    /// </summary>
    int IncompleteReads => 0;
}
