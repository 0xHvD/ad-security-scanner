using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.AccountSecurity;
using ADSecurityScanner.Core.Checks.CertificateServices;
using ADSecurityScanner.Core.Checks.DomainConfiguration;
using ADSecurityScanner.Core.Checks.DomainController;
using ADSecurityScanner.Core.Checks.GroupPolicy;
using ADSecurityScanner.Core.Checks.Infrastructure;
using ADSecurityScanner.Core.Checks.Operations;
using ADSecurityScanner.Core.Checks.PrivilegedAccess;
using ADSecurityScanner.Core.Checks.Trusts;
using ADSecurityScanner.Core.Checks.Vulnerability;
using ADSecurityScanner.Core.Compliance;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Execution;

/// <summary>
/// Central place to register all available health checks.
/// </summary>
public static class CheckRegistry
{
    public static IReadOnlyCollection<IHealthCheck> CreateDefaultChecks()
    {
        return new IHealthCheck[]
        {
            new DcReplicationStatusCheck(),
            new InactiveUserAccountsCheck(),
            new PasswordNeverExpiresCheck(),
            new PasswordNotRequiredCheck(),
            new KerberoastingExposureCheck(),
            new AsRepRoastableAccountsCheck(),
            new WeakPasswordPolicyCheck(),
            new AccountLockoutPolicyCheck(),
            new UnconstrainedDelegationCheck(),
            new ConstrainedDelegationCheck(),
            new ShadowCredentialsCheck(),
            new GpoTamperingSurfaceCheck(),
            new LocalAdminAbuseViaGpoCheck(),
            new AuditLoggingBaselineCheck(),
            new RdpHardeningCheck(),
            new HardenedUncPathsCheck(),
            new LegacyCredentialStorageCheck(),
            new LlmnrNbnsHardeningCheck(),
            new DnsZoneSecurityCheck(),
            new SmbSigningCheck(),
            new SysvolReplicationModeCheck(),
            new DomainControllerBackupCheck(),
            new DomainControllerRedundancyCheck(),
            new ForestRecoveryPlanCheck(),
            new ScriptEngineInternetExposureCheck(),
            new PassTheCredentialSurfaceCheck(),
            new LdapSigningConfigurationCheck(),
            new DomainAdminsMembershipCheck(),
            new AdminSdHolderDriftCheck(),
            new TemporaryAdministratorUsageCheck(),
            new WeakProtocolUsageCheck(),

            // Domain configuration, trust and lifecycle checks
            new KrbtgtPasswordRotationCheck(),
            new GuestAccountCheck(),
            new MachineAccountQuotaCheck(),
            new RecycleBinCheck(),
            new PreWindows2000CompatibleAccessCheck(),
            new DsHeuristicsCheck(),
            new LapsCoverageCheck(),
            new ObsoleteDomainControllerCheck(),
            new FunctionalLevelCheck(),
            new ObsoleteOperatingSystemsCheck(),
            new SchemaAdminsCheck(),
            new ProtectedUsersCheck(),
            new SensitiveNotDelegatedCheck(),
            new SidHistoryCheck(),
            new WeakKerberosEncryptionCheck(),
            new TrustHardeningCheck(),
            new LegacyTrustCheck(),
            new SidHistorySameDomainCheck(),
            new AzureAdSeamlessSsoCheck(),

            // Privileged group and password baseline checks
            new OperatorGroupsMembershipCheck(),
            new BackupOperatorsMembershipCheck(),
            new DnsAdminsMembershipCheck(),
            new PrivilegedGroupNestingCheck(),
            new StalePrivilegedMembersCheck(),
            new ServiceAccountStaticPasswordCheck(),
            new ReversibleEncryptionCheck(),
            new PrivilegedPasswordBaselineCheck(),

            // ACL based checks
            new ReplicationRightsCheck(),
            new AdminSdHolderAclCheck(),
            new SensitiveObjectAclCheck(),
            new RodcPasswordReplicationCheck(),
            new OuDelegationCheck(),
            new SysvolWritePermissionsCheck(),

            // Registry / GPO policy checks
            new LmAuthenticationLevelCheck(),
            new NtlmRestrictionProgramCheck(),
            new AnonymousAccessPolicyCheck(),
            new LsassProtectionPolicyCheck(),
            new WinRmPolicyCheck(),
            new AlwaysInstallElevatedCheck(),
            new KerberosArmoringPolicyCheck(),
            new TimeSynchronizationPolicyCheck(),
            new GppPasswordsCheck(),
            new PasswordRetrievalExposureCheck(),
            new DuplicateSpnCheck(),
            new DuplicateComputerObjectsCheck(),

            // Update management and audit readiness
            new UpdateManagementCheck(),
            new AuditReadinessCheck(),

            // Policy checks: logging, Remote Desktop, Defender, secure channel, credentials, user rights
            new PowerShellLoggingPolicyCheck(),
            new RdpSessionPolicyCheck(),
            new DefenderAttackSurfacePolicyCheck(),
            new SecureChannelPolicyCheck(),
            new WeakCredentialOptionsCheck(),
            new DangerousUserRightsCheck(),
            new RestrictedGroupMembershipCheck(),
            new TierSeparationLogonPolicyCheck(),

            // Directory hygiene
            new StaleComputerAccountsCheck(),
            new DomainControllerAccountHygieneCheck(),
            new PrivilegedAccountPopulationCheck(),
            new PrivilegedSidHistoryCheck(),
            new BuiltinAdministratorUsageCheck(),
            new AdminSdHolderExemptionCheck(),
            new DefaultContainersCheck(),

            // Delegation, primary group, DC objects, deletion protection, smart cards, CA certificates, RODC krbtgt
            new ComputerDelegationCheck(),
            new PrimaryGroupMembershipCheck(),
            new DomainControllerObjectCheck(),
            new OuDeletionProtectionCheck(),
            new SmartCardPasswordRotationCheck(),
            new CaCertificateHygieneCheck(),
            new OrphanedRodcKrbtgtCheck(),

            // AD CS
            new CertificateEnrollmentAbuseCheck(1),
            new CertificateEnrollmentAbuseCheck(2),
            new CertificateEnrollmentAbuseCheck(3),
            new CertificateObjectControlCheck(4),
            new CertificateObjectControlCheck(5),
            new TemplateSecurityExtensionCheck(),
            new CertificateSignatureHashCheck(),
            new CertificateKeyLengthCheck(),
            new CertificateTemplateConfigurationCheck(),

            // CA host configuration, TLS endpoints, change auditing and hybrid identity
            new CaRequestHandlingCheck(6),
            new CaRequestHandlingCheck(11),
            new CaAuditingCheck(),
            new CaPermissionsCheck(),
            new CaWebEnrollmentCheck(),
            new CaKeyProtectionCheck(),
            new CertificateMappingEnforcementCheck(),
            new PrivilegedPasswordNeverExpiresCheck(),
            new KerberosTicketPolicyCheck(),
            new GpoRegistryBaselineCheck(),
            new GpoAccountPolicyBaselineCheck(),
            new GpoUserRightsBaselineCheck(),
            new GpoAuditPolicyBaselineCheck(),
            new GpoCisAuthenticationBaselineCheck(),
            new GpoCisFirewallBaselineCheck(),
            new GpoCisRemoteAccessBaselineCheck(),
            new GpoCisDefenderBaselineCheck(),
            new GpoCisWindowsComponentsBaselineCheck(),
            new GpoCisAccountPolicyBaselineCheck(),
            new GpoCisUserRightsBaselineCheck(),
            new GpoCisAuditPolicyBaselineCheck(),
            new GpoWin11AuthenticationBaselineCheck(),
            new GpoWin11FirewallBaselineCheck(),
            new GpoWin11RemoteAccessBaselineCheck(),
            new GpoWin11DefenderBaselineCheck(),
            new GpoWin11ComponentsBaselineCheck(),
            new GpoWin11AccountPolicyBaselineCheck(),
            new GpoWin11UserRightsBaselineCheck(),
            new GpoWin11AuditPolicyBaselineCheck(),
            new TombstoneLifetimeCheck(),
            new SiteLinkTopologyCheck(),
            new SiteLinkIntervalCheck(),
            new AuthenticationSiloCoverageCheck(),
            new ForeignPrincipalsInPrivilegedGroupsCheck(),
            new NetlogonEnforcementCheck(),
            new DcRestartCheck(),
            new DcUpdateCheck(),
            new EmptyAdminCountGroupsCheck(),
            new ComputersInDefaultContainerCheck(),
            new BitLockerKeyCoverageCheck(),
            new WpadIsatapDnsCheck(),
            new HsmKeyStorageCheck(),
            new IssuancePolicyGroupLinkCheck(),
            new WeakExplicitCertificateMappingCheck(),
            new VersionOneTemplateCheck(),
            new CaSecurityExtensionDisabledCheck(),
            new LdapsCertificateHealthCheck(),
            new TlsProtocolStrengthCheck(),
            new DirectoryChangeAuditingCheck(),
            new DnsChangeAuditingCheck(),
            new BreakGlassAccountCheck(),
            new EntraConnectAccountCheck(),
            new FederationKeyProtectionCheck(),
            new ConfigurationManagerContainerCheck(),
            new ConfigurationManagerServerCheck(),
            new PasswordReadRightsCheck(),
            new DelegatedManagedServiceAccountCheck(),
            new ExchangePermissionsCheck(),
            new PreCreatedComputerAccountCheck(),
            new PasswordInDescriptionCheck(),
            new ComputersInPrivilegedGroupsCheck(),
            new GpoPermissionsCheck(),
            new GpoHygieneCheck(),
            new GpoContentCheck(),
            new GpoCoverageCheck(),

            // fine-grained password policies, administrative account separation, attack paths
            new FineGrainedPasswordPolicyCheck(),
            new AdministrativeAccountSeparationCheck(),
            new AttackPathAnalysisCheck()
        };
    }
}
