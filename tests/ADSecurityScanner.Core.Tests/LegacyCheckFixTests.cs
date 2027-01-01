using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.AccountSecurity;
using ADSecurityScanner.Core.Checks.GroupPolicy;
using ADSecurityScanner.Core.Checks.Infrastructure;
using ADSecurityScanner.Core.Checks.Operations;
using ADSecurityScanner.Core.Checks.PrivilegedAccess;
using ADSecurityScanner.Core.Checks.Vulnerability;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>
/// The first-generation checks after the false positives of the first live run were removed: unknown data is "not applicable",
/// the status of settings that Group Policy cannot show is "not assessed", and AD-0318 compares adminCount with group membership.
/// </summary>
public class LegacyCheckFixTests
{
    private static DateTimeOffset Now => DateTimeOffset.UtcNow;   // read when used: a value fixed at class load drifts away from the clock of the check

    private sealed class StubAdapter : ForwardingAdapter
    {
        public IReadOnlyCollection<UserAccountInfo>? Users { get; init; }
        public IReadOnlyCollection<PrivilegedGroupInfo>? Groups { get; init; }
        public IReadOnlyCollection<DomainControllerBackupStatus>? Backups { get; init; }
        public IReadOnlyCollection<ActiveDirectorySiteInfo>? Sites { get; init; }
        public ScriptEnginePolicyStatus? Script { get; init; }
        public NameResolutionPolicyStatus? Names { get; init; }
        public AuditPolicyStatus? Audit { get; init; }
        public InfrastructureProtocolSettings? Protocols { get; init; }

        public override Task<IReadOnlyCollection<UserAccountInfo>> GetUserAccountsAsync(CancellationToken cancellationToken = default) =>
            Users is null ? base.GetUserAccountsAsync(cancellationToken) : Task.FromResult(Users);

        public override Task<IReadOnlyCollection<PrivilegedGroupInfo>> GetPrivilegedGroupsAsync(CancellationToken cancellationToken = default) =>
            Groups is null ? base.GetPrivilegedGroupsAsync(cancellationToken) : Task.FromResult(Groups);

        public override Task<IReadOnlyCollection<DomainControllerBackupStatus>> GetDomainControllerBackupsAsync(CancellationToken cancellationToken = default) =>
            Backups is null ? base.GetDomainControllerBackupsAsync(cancellationToken) : Task.FromResult(Backups);

        public override Task<IReadOnlyCollection<ActiveDirectorySiteInfo>> GetActiveDirectorySitesAsync(CancellationToken cancellationToken = default) =>
            Sites is null ? base.GetActiveDirectorySitesAsync(cancellationToken) : Task.FromResult(Sites);

        public override Task<ScriptEnginePolicyStatus> GetScriptEnginePolicyStatusAsync(CancellationToken cancellationToken = default) =>
            Script is null ? base.GetScriptEnginePolicyStatusAsync(cancellationToken) : Task.FromResult(Script);

        public override Task<NameResolutionPolicyStatus> GetNameResolutionPolicyStatusAsync(CancellationToken cancellationToken = default) =>
            Names is null ? base.GetNameResolutionPolicyStatusAsync(cancellationToken) : Task.FromResult(Names);

        public override Task<AuditPolicyStatus> GetAuditPolicyStatusAsync(CancellationToken cancellationToken = default) =>
            Audit is null ? base.GetAuditPolicyStatusAsync(cancellationToken) : Task.FromResult(Audit);

        public override Task<InfrastructureProtocolSettings> GetInfrastructureProtocolsAsync(CancellationToken cancellationToken = default) =>
            Protocols is null ? base.GetInfrastructureProtocolsAsync(cancellationToken) : Task.FromResult(Protocols);
    }

    private static Task<CheckResult> RunAsync(IHealthCheck check, StubAdapter adapter) =>
        check.ExecuteAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }), adapter);

    // ---- AD-0901 ----

    [Fact]
    public async Task Default_entries_on_a_tier_zero_gpo_are_expected_but_other_principals_are_still_flagged()
    {
        GroupPolicyObject Gpo(params GpoPermissionEntry[] entries) => new(Guid.NewGuid(), "Default Domain Controllers Policy", AdministrativeTier.Tier0,
            new[] { "OU=Domain Controllers" }, entries, Array.Empty<GpoPermissionEntry>(), Array.Empty<LocalGroupPolicyAction>());

        var defaults = Gpo(new GpoPermissionEntry("CREATOR OWNER", GpoPermissionType.EditSecurity), new GpoPermissionEntry("NT AUTHORITY\\ENTERPRISE DOMAIN CONTROLLERS", GpoPermissionType.EditSettings),
            new GpoPermissionEntry("NT AUTHORITY\\SYSTEM", GpoPermissionType.EditSettings));
        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new GpoTamperingSurfaceCheck(), Wrap(defaults))).Outcome);

        var risky = Gpo(new GpoPermissionEntry("CREATOR OWNER", GpoPermissionType.EditSecurity), new GpoPermissionEntry("X\\Helpdesk", GpoPermissionType.EditSettings));
        var result = await RunAsync(new GpoTamperingSurfaceCheck(), Wrap(risky));
        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Single(result.FindingDetails);
        Assert.Contains("Helpdesk", result.FindingDetails.Single());
    }

    private static StubAdapterWithGpos Wrap(params GroupPolicyObject[] gpos) => new() { Gpos = gpos };

    private sealed class StubAdapterWithGpos : ForwardingAdapter
    {
        public IReadOnlyCollection<GroupPolicyObject> Gpos { get; init; } = Array.Empty<GroupPolicyObject>();

        public override Task<IReadOnlyCollection<GroupPolicyObject>> GetGroupPolicyObjectsAsync(CancellationToken cancellationToken = default) => Task.FromResult(Gpos);
    }

    private static Task<CheckResult> RunAsync(IHealthCheck check, StubAdapterWithGpos adapter) =>
        check.ExecuteAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }), adapter);

    // ---- AD-1201 ----

    private static DomainControllerBackupStatus Dc(string name, bool known, bool recent = false, int? ageDays = null, bool writable = true) =>
        new(name, recent, ageDays is null ? null : Now.AddDays(-ageDays.Value), writable, "Site1") { IsKnown = known };

    private static readonly ActiveDirectorySiteInfo[] HealthySites = { new("Site1", true, 1, 2, 0) };

    [Fact]
    public async Task Known_stale_backups_still_fail_while_unknown_ones_are_left_out()
    {
        var result = await RunAsync(new DomainControllerRedundancyCheck(), new StubAdapter
        {
            Backups = new[] { Dc("DC1", known: true, recent: true, ageDays: 40), Dc("DC2", known: false) },
            Sites = HealthySites
        });

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("DC1") && d.Contains("40 days"));
        Assert.DoesNotContain(result.FindingDetails, d => d.StartsWith("DC2"));
    }

    [Fact]
    public async Task Unknown_backups_do_not_hide_a_missing_redundancy()
    {
        var result = await RunAsync(new DomainControllerRedundancyCheck(), new StubAdapter { Backups = new[] { Dc("DC1", known: false) }, Sites = HealthySites });

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.Contains("Fewer than two"));
    }

    [Fact]
    public async Task Current_known_backups_pass()
    {
        var result = await RunAsync(new DomainControllerRedundancyCheck(), new StubAdapter
        {
            Backups = new[] { Dc("DC1", true, true, 1), Dc("DC2", true, true, 2) },
            Sites = HealthySites
        });

        Assert.Equal(CheckOutcome.Pass, result.Outcome);
    }

    // ---- AD-0318 ----

    private static UserAccountInfo Account(string name, bool adminCount, bool enabled = true) =>
        new(name, enabled, false, false, false, Now, isAdminCount: adminCount);

    private static PrivilegedGroupInfo Group(string name, params string[] members) =>
        new() { Name = name, EffectiveUsers = members.Select(m => new PrivilegedGroupMember { SamAccountName = m }).ToArray() };

    [Fact]
    public async Task Adminsdholder_drift_finds_orphaned_admincount_and_unprocessed_members_but_not_krbtgt()
    {
        var users = new[]
        {
            Account("krbtgt", true, enabled: false),
            Account("alice", true),
            Account("former.admin", true),
            Account("disabled.admin", true, enabled: false),
            Account("new.admin", false),
            Account("bob", false)
        };
        var groups = new[] { Group("Domain Admins", "alice", "new.admin"), Group("Backup Operators", "alice") };

        var result = await RunAsync(new AdminSdHolderDriftCheck(), new StubAdapter { Users = users, Groups = groups });

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.Equal(3, result.AffectedCount);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("former.admin") && d.Contains("adminCount=1"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("disabled.admin") && d.Contains("(disabled)"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("new.admin") && d.Contains("Domain Admins") && d.Contains("not processed"));
        Assert.DoesNotContain(result.FindingDetails, d => d.StartsWith("krbtgt") || d.StartsWith("alice") || d.StartsWith("bob"));
    }

    [Fact]
    public async Task Adminsdholder_drift_passes_when_the_marker_matches_and_is_not_applicable_without_groups()
    {
        var users = new[] { Account("alice", true), Account("krbtgt_4711", true, enabled: false), Account("bob", false) };

        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new AdminSdHolderDriftCheck(), new StubAdapter { Users = users, Groups = new[] { Group("Domain Admins", "alice") } })).Outcome);
        Assert.Equal(CheckOutcome.NotApplicable, (await RunAsync(new AdminSdHolderDriftCheck(), new StubAdapter { Users = users, Groups = Array.Empty<PrivilegedGroupInfo>() })).Outcome);
    }

    // ---- stale accounts ----

    [Fact]
    public async Task A_recently_created_account_that_never_logged_on_is_not_inactive()
    {
        var fresh = new UserAccountInfo("new.hire", true, false, false, false, null) { WhenCreated = Now.AddDays(-10) };
        var old = new UserAccountInfo("never.used", true, false, false, false, null) { WhenCreated = Now.AddDays(-400) };
        var unknown = new UserAccountInfo("no.date", true, false, false, false, null);

        var result = await RunAsync(new InactiveUserAccountsCheck(), new StubAdapter { Users = new[] { fresh, old, unknown } });

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.DoesNotContain(result.FindingDetails, d => d.StartsWith("new.hire"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("never.used") && d.Contains("created"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("no.date") && d.Contains("never"));
    }

    // ---- settings that Group Policy cannot show ----

    [Fact]
    public async Task Script_engine_check_judges_only_what_group_policy_shows()
    {
        var unknown = new ScriptEnginePolicyStatus(true, null, null, null, true, true, Array.Empty<string>());
        var pass = await RunAsync(new ScriptEngineInternetExposureCheck(), new StubAdapter { Script = unknown });
        Assert.Equal(CheckOutcome.Pass, pass.Outcome);
        Assert.Contains(pass.FindingDetails, d => d.StartsWith("Not assessed") && d.Contains("application control"));

        var logging = new ScriptEnginePolicyStatus(true, null, null, null, false, true, Array.Empty<string>());
        var warn = await RunAsync(new ScriptEngineInternetExposureCheck(), new StubAdapter { Script = logging });
        Assert.Equal(CheckOutcome.Warning, warn.Outcome);

        var blocked = new ScriptEnginePolicyStatus(true, false, null, true, true, true, Array.Empty<string>());
        Assert.Equal(CheckOutcome.Fail, (await RunAsync(new ScriptEngineInternetExposureCheck(), new StubAdapter { Script = blocked })).Outcome);

        var none = new ScriptEnginePolicyStatus(false, null, null, null, false, false, Array.Empty<string>(), "unreadable");
        Assert.Equal(CheckOutcome.NotApplicable, (await RunAsync(new ScriptEngineInternetExposureCheck(), new StubAdapter { Script = none })).Outcome);
    }

    [Fact]
    public async Task Name_resolution_check_fails_for_llmnr_and_only_notes_what_it_cannot_see()
    {
        var off = new NameResolutionPolicyStatus(true, true, null, null, null);
        var pass = await RunAsync(new LlmnrNbnsHardeningCheck(), new StubAdapter { Names = off });
        Assert.Equal(CheckOutcome.Pass, pass.Outcome);
        Assert.Contains("could not be assessed", pass.Summary);
        Assert.Contains(pass.FindingDetails, d => d.StartsWith("Still to be checked:") && d.Contains("NetBIOS") && d.Contains("WPAD"));

        var on = new NameResolutionPolicyStatus(true, false, null, null, null);
        Assert.Equal(CheckOutcome.Fail, (await RunAsync(new LlmnrNbnsHardeningCheck(), new StubAdapter { Names = on })).Outcome);

        var netbios = new NameResolutionPolicyStatus(true, true, false, true, null);
        var result = await RunAsync(new LlmnrNbnsHardeningCheck(), new StubAdapter { Names = netbios });
        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.Contains("NetBIOS"));
    }

    [Fact]
    public async Task Audit_baseline_does_not_report_an_unreadable_sacl_as_missing()
    {
        AuditPolicyStatus Status(bool coverage, bool readable) => new(true, true, true, true, true, true, true, true, true, coverage, null) { SaclReadable = readable };

        var unreadable = await RunAsync(new AuditLoggingBaselineCheck(), new StubAdapter { Audit = Status(false, false) });
        Assert.Equal(CheckOutcome.Pass, unreadable.Outcome);

        var missing = await RunAsync(new AuditLoggingBaselineCheck(), new StubAdapter { Audit = Status(false, true) });
        Assert.Equal(CheckOutcome.Fail, missing.Outcome);
        Assert.Contains(missing.FindingDetails, d => d.Contains("SACL"));
    }

    [Fact]
    public async Task Weak_protocol_check_is_not_applicable_when_the_policy_could_not_be_read()
    {
        var none = new InfrastructureProtocolSettings(false, false, false, false, false, Array.Empty<string>()) { HasData = false };

        var result = await RunAsync(new WeakProtocolUsageCheck(), new StubAdapter { Protocols = none });

        Assert.Equal(CheckOutcome.NotApplicable, result.Outcome);
    }
}
