using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.GroupPolicy;
using ADSecurityScanner.Core.Checks.Operations;
using ADSecurityScanner.Core.Checks.PrivilegedAccess;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>
/// Expected behaviour of findings that were wrong in the first live run (see the analysis of logs/20261003-005422).
/// They were skipped until the checks were fixed and now guard against the false positives coming back.
/// </summary>
public class KnownIssueTests
{
    private sealed class StubAdapter : ForwardingAdapter
    {
        public IReadOnlyCollection<GroupPolicyObject>? Gpos { get; init; }
        public IReadOnlyCollection<DomainControllerBackupStatus>? Backups { get; init; }
        public IReadOnlyCollection<UserAccountInfo>? Users { get; init; }
        public IReadOnlyCollection<ActiveDirectorySiteInfo>? Sites { get; init; }

        public override Task<IReadOnlyCollection<GroupPolicyObject>> GetGroupPolicyObjectsAsync(CancellationToken cancellationToken = default) =>
            Gpos is null ? base.GetGroupPolicyObjectsAsync(cancellationToken) : Task.FromResult(Gpos);

        public override Task<IReadOnlyCollection<DomainControllerBackupStatus>> GetDomainControllerBackupsAsync(CancellationToken cancellationToken = default) =>
            Backups is null ? base.GetDomainControllerBackupsAsync(cancellationToken) : Task.FromResult(Backups);

        public override Task<IReadOnlyCollection<ActiveDirectorySiteInfo>> GetActiveDirectorySitesAsync(CancellationToken cancellationToken = default) =>
            Sites is null ? base.GetActiveDirectorySitesAsync(cancellationToken) : Task.FromResult(Sites);

        public override Task<IReadOnlyCollection<UserAccountInfo>> GetUserAccountsAsync(CancellationToken cancellationToken = default) =>
            Users is null ? base.GetUserAccountsAsync(cancellationToken) : Task.FromResult(Users);
    }

    private static Task<CheckResult> RunAsync(IHealthCheck check, StubAdapter adapter) =>
        check.ExecuteAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }), adapter);

    [Fact]
    public async Task Creator_owner_on_a_tier_zero_gpo_is_not_a_tampering_surface()
    {
        var gpo = new GroupPolicyObject(Guid.NewGuid(), "Default Domain Controllers Policy", AdministrativeTier.Tier0, new[] { "OU=Domain Controllers" },
            new[] { new GpoPermissionEntry("CREATOR OWNER", GpoPermissionType.EditSecurity) }, Array.Empty<GpoPermissionEntry>(), Array.Empty<LocalGroupPolicyAction>());

        var result = await RunAsync(new GpoTamperingSurfaceCheck(), new StubAdapter { Gpos = new[] { gpo } });

        Assert.Equal(CheckOutcome.Pass, result.Outcome);
    }

    [Fact]
    public async Task An_unknown_backup_state_is_not_reported_as_a_missing_backup()
    {
        var unknown = new[]
        {
            new DomainControllerBackupStatus("DC1", false, null, true, "Default-First-Site-Name") { IsKnown = false },
            new DomainControllerBackupStatus("DC2", false, null, true, "Default-First-Site-Name") { IsKnown = false }
        };
        var sites = new[] { new ActiveDirectorySiteInfo("Default-First-Site-Name", true, 1, 2, 0) };

        var result = await RunAsync(new DomainControllerRedundancyCheck(), new StubAdapter { Backups = unknown, Sites = sites });

        Assert.Equal(CheckOutcome.NotApplicable, result.Outcome);
    }

    [Fact]
    public async Task The_disabled_krbtgt_account_is_not_adminsdholder_drift()
    {
        var krbtgt = new UserAccountInfo("krbtgt", enabled: false, passwordNeverExpires: false, passwordNotRequired: false, isServiceAccount: false,
            lastLogon: null, isAdminCount: true, sensitiveAndNotDelegated: false);

        var result = await RunAsync(new AdminSdHolderDriftCheck(), new StubAdapter { Users = new[] { krbtgt } });

        Assert.Equal(CheckOutcome.Pass, result.Outcome);
    }
}
