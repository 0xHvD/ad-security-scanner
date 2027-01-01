using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.DomainController;
using ADSecurityScanner.Core.Checks.GroupPolicy;
using ADSecurityScanner.Core.Checks.Infrastructure;
using ADSecurityScanner.Core.Checks.Operations;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>
/// Pass / warning / fail logic of the replication, backup, LDAP and GPO permission checks.
/// </summary>
public class InfrastructureCheckTests
{
    private sealed class StubAdapter : ForwardingAdapter
    {
        public IReadOnlyCollection<DomainControllerReplicationStatus>? Replication { get; init; }
        public IReadOnlyCollection<DomainControllerBackupStatus>? Backups { get; init; }
        public IReadOnlyCollection<ActiveDirectorySiteInfo>? Sites { get; init; }
        public LdapSecuritySettings? Ldap { get; init; }
        public LdapClientDiscoveryStatus? Discovery { get; init; }
        public IReadOnlyCollection<GroupPolicyObject>? Gpos { get; init; }

        public override Task<IReadOnlyCollection<DomainControllerReplicationStatus>> GetDomainControllerReplicationStatusAsync(CancellationToken cancellationToken = default) =>
            Replication is null ? base.GetDomainControllerReplicationStatusAsync(cancellationToken) : Task.FromResult(Replication);

        public override Task<IReadOnlyCollection<DomainControllerBackupStatus>> GetDomainControllerBackupsAsync(CancellationToken cancellationToken = default) =>
            Backups is null ? base.GetDomainControllerBackupsAsync(cancellationToken) : Task.FromResult(Backups);

        public override Task<IReadOnlyCollection<ActiveDirectorySiteInfo>> GetActiveDirectorySitesAsync(CancellationToken cancellationToken = default) =>
            Sites is null ? base.GetActiveDirectorySitesAsync(cancellationToken) : Task.FromResult(Sites);

        public override Task<LdapSecuritySettings> GetLdapSecuritySettingsAsync(CancellationToken cancellationToken = default) =>
            Ldap is null ? base.GetLdapSecuritySettingsAsync(cancellationToken) : Task.FromResult(Ldap);

        public override Task<LdapClientDiscoveryStatus> GetLdapClientDiscoveryStatusAsync(CancellationToken cancellationToken = default) =>
            Discovery is null ? base.GetLdapClientDiscoveryStatusAsync(cancellationToken) : Task.FromResult(Discovery);

        public override Task<IReadOnlyCollection<GroupPolicyObject>> GetGroupPolicyObjectsAsync(CancellationToken cancellationToken = default) =>
            Gpos is null ? base.GetGroupPolicyObjectsAsync(cancellationToken) : Task.FromResult(Gpos);
    }

    private static Task<CheckResult> RunAsync(IHealthCheck check, StubAdapter adapter) =>
        check.ExecuteAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }), adapter);

    // ---- replication (AD-0603) ----

    [Fact]
    public async Task Replication_is_healthy_when_no_controller_reports_errors()
    {
        var result = await RunAsync(new DcReplicationStatusCheck(), new StubAdapter
        {
            Replication = new[] { new DomainControllerReplicationStatus("DC1", false, null), new DomainControllerReplicationStatus("DC2", false, null) }
        });

        Assert.Equal(CheckOutcome.Pass, result.Outcome);
    }

    [Fact]
    public async Task Replication_warns_for_some_failing_controllers_and_fails_when_all_fail()
    {
        var some = await RunAsync(new DcReplicationStatusCheck(), new StubAdapter
        {
            Replication = new[] { new DomainControllerReplicationStatus("DC1", false, null), new DomainControllerReplicationStatus("DC2", true, "lag") }
        });
        var all = await RunAsync(new DcReplicationStatusCheck(), new StubAdapter
        {
            Replication = new[] { new DomainControllerReplicationStatus("DC1", true, "x"), new DomainControllerReplicationStatus("DC2", true, "y") }
        });

        Assert.Equal(CheckOutcome.Warning, some.Outcome);
        Assert.Contains(some.FindingDetails, d => d.Contains("DC2"));
        Assert.Equal(CheckOutcome.Fail, all.Outcome);
    }

    [Fact]
    public async Task Replication_is_not_applicable_when_no_controller_is_returned()
    {
        var result = await RunAsync(new DcReplicationStatusCheck(), new StubAdapter { Replication = Array.Empty<DomainControllerReplicationStatus>() });

        Assert.Equal(CheckOutcome.NotApplicable, result.Outcome);
    }

    // ---- LDAP signing (AD-0604) ----

    private static LdapClientDiscoveryStatus NoClients() => new(true, Array.Empty<LdapDiscoveryIssue>(), Array.Empty<LdapDiscoveryIssue>());

    [Fact]
    public async Task Ldap_hardening_passes_when_signing_and_channel_binding_are_enforced_and_no_client_is_affected()
    {
        var result = await RunAsync(new LdapSigningConfigurationCheck(), new StubAdapter { Ldap = new LdapSecuritySettings(true, true, null), Discovery = NoClients() });

        Assert.Equal(CheckOutcome.Pass, result.Outcome);
    }

    [Theory]
    [InlineData(false, true, "signing is not enforced")]
    [InlineData(true, false, "channel binding")]
    public async Task Missing_signing_or_channel_binding_fails(bool signing, bool channelBinding, string expected)
    {
        var result = await RunAsync(new LdapSigningConfigurationCheck(), new StubAdapter { Ldap = new LdapSecuritySettings(signing, channelBinding, null), Discovery = NoClients() });

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails.Concat(new[] { result.Summary }), d => d.Contains(expected, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Clients_that_still_bind_without_signing_fail_even_with_enforced_settings_and_are_listed()
    {
        var discovery = new LdapClientDiscoveryStatus(true,
            new[] { new LdapDiscoveryIssue("10.0.0.5", "unsigned bind", "event 2889") }, Array.Empty<LdapDiscoveryIssue>());

        var result = await RunAsync(new LdapSigningConfigurationCheck(), new StubAdapter { Ldap = new LdapSecuritySettings(true, true, null), Discovery = discovery });

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.Contains("10.0.0.5"));
    }

    // ---- GPO write surface (AD-0901) ----

    private static GroupPolicyObject Gpo(AdministrativeTier tier, params GpoPermissionEntry[] directory) =>
        new(Guid.NewGuid(), "Policy", tier, new[] { "OU=Test" }, directory, Array.Empty<GpoPermissionEntry>(), Array.Empty<LocalGroupPolicyAction>());

    [Fact]
    public async Task Read_only_permissions_and_privileged_editors_are_not_a_write_surface()
    {
        var result = await RunAsync(new GpoTamperingSurfaceCheck(), new StubAdapter
        {
            Gpos = new[]
            {
                Gpo(AdministrativeTier.Tier0,
                    new GpoPermissionEntry("Authenticated Users", GpoPermissionType.Apply),
                    new GpoPermissionEntry("Domain Admins", GpoPermissionType.EditSecurity),
                    new GpoPermissionEntry("SYSTEM", GpoPermissionType.EditSettings))
            }
        });

        Assert.Equal(CheckOutcome.Pass, result.Outcome);
    }

    [Fact]
    public async Task A_non_privileged_editor_of_a_tier_zero_policy_fails()
    {
        var result = await RunAsync(new GpoTamperingSurfaceCheck(), new StubAdapter
        {
            Gpos = new[] { Gpo(AdministrativeTier.Tier0, new GpoPermissionEntry("CORP\\Helpdesk", GpoPermissionType.EditSettings)) }
        });

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.Contains("Helpdesk"));
    }

    [Fact]
    public async Task Broad_write_access_on_a_lower_tier_policy_warns_but_a_named_delegate_does_not()
    {
        var broad = await RunAsync(new GpoTamperingSurfaceCheck(), new StubAdapter
        {
            Gpos = new[] { Gpo(AdministrativeTier.Tier2, new GpoPermissionEntry("Domain Users", GpoPermissionType.EditSettings)) }
        });
        var delegated = await RunAsync(new GpoTamperingSurfaceCheck(), new StubAdapter
        {
            Gpos = new[] { Gpo(AdministrativeTier.Tier2, new GpoPermissionEntry("CORP\\Workstation Admins", GpoPermissionType.EditSettings)) }
        });

        Assert.Equal(CheckOutcome.Warning, broad.Outcome);
        Assert.Equal(CheckOutcome.Pass, delegated.Outcome);
    }

    [Fact]
    public async Task Sysvol_permissions_are_evaluated_like_directory_permissions()
    {
        var gpo = new GroupPolicyObject(Guid.NewGuid(), "Policy", AdministrativeTier.Tier1, new[] { "OU=Servers" },
            Array.Empty<GpoPermissionEntry>(), new[] { new GpoPermissionEntry("Everyone", GpoPermissionType.Custom) }, Array.Empty<LocalGroupPolicyAction>());

        var result = await RunAsync(new GpoTamperingSurfaceCheck(), new StubAdapter { Gpos = new[] { gpo } });

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.Contains("SYSVOL"));
    }

    [Fact]
    public async Task Missing_gpo_metadata_is_not_applicable()
    {
        var result = await RunAsync(new GpoTamperingSurfaceCheck(), new StubAdapter { Gpos = Array.Empty<GroupPolicyObject>() });

        Assert.Equal(CheckOutcome.NotApplicable, result.Outcome);
    }

    // ---- backups and site coverage (AD-1201) ----

    private static DomainControllerBackupStatus Backup(string name, bool recent, int? ageDays = 1, bool writable = true) =>
        new(name, recent, ageDays is null ? null : DateTimeOffset.UtcNow.AddDays(-ageDays.Value), writable, "Default-First-Site-Name");

    [Fact]
    public async Task Current_backups_on_two_controllers_pass()
    {
        var result = await RunAsync(new DomainControllerRedundancyCheck(), new StubAdapter
        {
            Backups = new[] { Backup("DC1", true), Backup("DC2", true) },
            Sites = Array.Empty<ActiveDirectorySiteInfo>()
        });

        Assert.Equal(CheckOutcome.Pass, result.Outcome);
    }

    [Fact]
    public async Task A_single_domain_controller_or_a_stale_writable_backup_fails()
    {
        var single = await RunAsync(new DomainControllerRedundancyCheck(), new StubAdapter
        {
            Backups = new[] { Backup("DC1", true) }, Sites = Array.Empty<ActiveDirectorySiteInfo>()
        });
        var stale = await RunAsync(new DomainControllerRedundancyCheck(), new StubAdapter
        {
            Backups = new[] { Backup("DC1", true), Backup("DC2", false, ageDays: 400) }, Sites = Array.Empty<ActiveDirectorySiteInfo>()
        });

        Assert.Equal(CheckOutcome.Fail, single.Outcome);
        Assert.Equal(CheckOutcome.Fail, stale.Outcome);
        Assert.Contains(stale.FindingDetails, d => d.StartsWith("DC2") && d.Contains("400"));
    }

    [Fact]
    public async Task A_stale_backup_of_a_read_only_controller_only_warns_while_a_critical_site_without_writable_dc_fails()
    {
        var readOnly = await RunAsync(new DomainControllerRedundancyCheck(), new StubAdapter
        {
            Backups = new[] { Backup("DC1", true), Backup("DC2", true), Backup("RODC1", false, ageDays: 400, writable: false) },
            Sites = Array.Empty<ActiveDirectorySiteInfo>()
        });
        // one writable DC plus an RODC is no write redundancy: the RODC cannot take over
        var singleWritable = await RunAsync(new DomainControllerRedundancyCheck(), new StubAdapter
        {
            Backups = new[] { Backup("DC1", true), Backup("RODC1", true, writable: false) },
            Sites = Array.Empty<ActiveDirectorySiteInfo>()
        });
        var site = await RunAsync(new DomainControllerRedundancyCheck(), new StubAdapter
        {
            Backups = new[] { Backup("DC1", true), Backup("DC2", true) },
            Sites = new[] { new ActiveDirectorySiteInfo("Branch", IsCritical: true, SubnetCount: 2, WritableDomainControllerCount: 0, ReadOnlyDomainControllerCount: 1) }
        });

        Assert.Equal(CheckOutcome.Warning, readOnly.Outcome);
        Assert.Equal(CheckOutcome.Fail, site.Outcome);
        Assert.Contains(site.FindingDetails, d => d.Contains("'Branch'") && d.Contains("no writable domain controller"));
        Assert.Equal(CheckOutcome.Fail, singleWritable.Outcome);
        Assert.Contains(singleWritable.FindingDetails, d => d.StartsWith("Fewer than two writable domain controllers"));
    }
}
