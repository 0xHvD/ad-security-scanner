using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.AccountSecurity;
using ADSecurityScanner.Core.Checks.DomainConfiguration;
using ADSecurityScanner.Core.Checks.GroupPolicy;
using ADSecurityScanner.Core.Checks.Infrastructure;
using ADSecurityScanner.Core.Checks.Operations;
using ADSecurityScanner.Core.Checks.PrivilegedAccess;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>
/// Boundaries and branches of checks whose behaviour was only pinned by the simulation snapshot: domain settings, password
/// policy, Group Policy and infrastructure status, privileged groups and account hygiene.
/// </summary>
public class CheckLogicTests
{
    private static DateTimeOffset Now => DateTimeOffset.UtcNow;   // read when used: a value fixed at class load drifts away from the clock of the check

    private sealed class StubAdapter : ForwardingAdapter
    {
        public DomainInfo? Domain { get; init; }
        public IReadOnlyCollection<UserAccountInfo>? Users { get; init; }
        public IReadOnlyCollection<ComputerAccountInfo>? Computers { get; init; }
        public IReadOnlyCollection<PrivilegedGroupInfo>? Groups { get; init; }
        public PasswordPolicyInfo? Policy { get; init; }
        public IReadOnlyCollection<FinePasswordPolicyInfo>? FinePolicies { get; init; }
        public IReadOnlyCollection<GroupPolicyObject>? Gpos { get; init; }
        public RdpSecurityStatus? Rdp { get; init; }
        public UncHardeningStatus? Unc { get; init; }
        public InfrastructureProtocolSettings? Protocols { get; init; }
        public SmbSigningStatus? Smb { get; init; }
        public PolicySettingsSnapshot? Settings { get; init; }
        public SysvolReplicationStatus? Sysvol { get; init; }
        public DnsZoneSecurityStatus? Dns { get; init; }
        public IReadOnlyCollection<DomainControllerServiceStatus>? Services { get; init; }

        public override Task<DomainInfo> GetDomainInfoAsync(CancellationToken cancellationToken = default) => Domain is null ? base.GetDomainInfoAsync(cancellationToken) : Task.FromResult(Domain);
        public override Task<IReadOnlyCollection<UserAccountInfo>> GetUserAccountsAsync(CancellationToken cancellationToken = default) => Users is null ? base.GetUserAccountsAsync(cancellationToken) : Task.FromResult(Users);
        public override Task<IReadOnlyCollection<ComputerAccountInfo>> GetComputerAccountsAsync(CancellationToken cancellationToken = default) => Computers is null ? base.GetComputerAccountsAsync(cancellationToken) : Task.FromResult(Computers);
        public override Task<IReadOnlyCollection<PrivilegedGroupInfo>> GetPrivilegedGroupsAsync(CancellationToken cancellationToken = default) => Groups is null ? base.GetPrivilegedGroupsAsync(cancellationToken) : Task.FromResult(Groups);
        public override Task<PasswordPolicyInfo> GetPasswordPolicyAsync(CancellationToken cancellationToken = default) => Policy is null ? base.GetPasswordPolicyAsync(cancellationToken) : Task.FromResult(Policy);
        public override Task<IReadOnlyCollection<FinePasswordPolicyInfo>> GetFineGrainedPasswordPoliciesAsync(CancellationToken cancellationToken = default) => FinePolicies is null ? base.GetFineGrainedPasswordPoliciesAsync(cancellationToken) : Task.FromResult(FinePolicies);
        public override Task<IReadOnlyCollection<GroupPolicyObject>> GetGroupPolicyObjectsAsync(CancellationToken cancellationToken = default) => Gpos is null ? base.GetGroupPolicyObjectsAsync(cancellationToken) : Task.FromResult(Gpos);
        public override Task<RdpSecurityStatus> GetRdpSecurityStatusAsync(CancellationToken cancellationToken = default) => Rdp is null ? base.GetRdpSecurityStatusAsync(cancellationToken) : Task.FromResult(Rdp);
        public override Task<UncHardeningStatus> GetUncHardeningStatusAsync(CancellationToken cancellationToken = default) => Unc is null ? base.GetUncHardeningStatusAsync(cancellationToken) : Task.FromResult(Unc);
        public override Task<InfrastructureProtocolSettings> GetInfrastructureProtocolsAsync(CancellationToken cancellationToken = default) => Protocols is null ? base.GetInfrastructureProtocolsAsync(cancellationToken) : Task.FromResult(Protocols);
        public override Task<PolicySettingsSnapshot> GetPolicySettingsAsync(CancellationToken cancellationToken = default) => Settings is null ? base.GetPolicySettingsAsync(cancellationToken) : Task.FromResult(Settings);
        public override Task<SmbSigningStatus> GetSmbSigningStatusAsync(CancellationToken cancellationToken = default) => Smb is null ? base.GetSmbSigningStatusAsync(cancellationToken) : Task.FromResult(Smb);
        public override Task<SysvolReplicationStatus> GetSysvolReplicationStatusAsync(CancellationToken cancellationToken = default) => Sysvol is null ? base.GetSysvolReplicationStatusAsync(cancellationToken) : Task.FromResult(Sysvol);
        public override Task<DnsZoneSecurityStatus> GetDnsZoneSecurityStatusAsync(CancellationToken cancellationToken = default) => Dns is null ? base.GetDnsZoneSecurityStatusAsync(cancellationToken) : Task.FromResult(Dns);
        public override Task<IReadOnlyCollection<DomainControllerServiceStatus>> GetDomainControllerServiceStatusAsync(CancellationToken cancellationToken = default) => Services is null ? base.GetDomainControllerServiceStatusAsync(cancellationToken) : Task.FromResult(Services);
    }

    private static Task<CheckResult> RunAsync(IHealthCheck check, StubAdapter adapter) =>
        check.ExecuteAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }), adapter);

    private static DomainInfo Domain(Func<DomainInfo, DomainInfo>? tweak = null)
    {
        var domain = new DomainInfo { HasData = true, DomainName = "x.y", DomainSid = "S-1-5-21-1-2-3", MachineAccountQuota = 0, RecycleBinEnabled = true };
        return tweak is null ? domain : tweak(domain);
    }

    private static UserAccountInfo User(string name, bool enabled = true, bool neverExpires = false, bool service = false, string[]? groups = null,
        bool protectedUser = false, bool notDelegated = false, int supportedTypes = 0, string[]? spns = null, string[]? sidHistory = null,
        bool reversible = false, int? passwordDays = 30, int? lastLogonDays = 1, bool adminCount = false) =>
        new(name, enabled, neverExpires, false, service, lastLogonDays is null ? null : Now.AddDays(-lastLogonDays.Value), groups,
            passwordReversibleEncryption: reversible, sensitiveAndNotDelegated: notDelegated, isProtectedUser: protectedUser,
            supportedEncryptionTypes: supportedTypes, servicePrincipalNames: spns, sidHistory: sidHistory, isAdminCount: adminCount,
            passwordLastSet: passwordDays is null ? null : Now.AddDays(-passwordDays.Value));

    private static PrivilegedGroupInfo Group(string name, string[]? nested = null, params PrivilegedGroupMember[] members) =>
        new() { Name = name, NestedGroups = nested ?? Array.Empty<string>(), EffectiveUsers = members, DirectMembers = members.Select(m => m.SamAccountName).ToArray() };

    private static PrivilegedGroupMember Member(string name, bool service = false, bool enabled = true, int? logonDays = 1) =>
        new() { SamAccountName = name, IsServiceAccount = service, Enabled = enabled, LastLogon = logonDays is null ? null : Now.AddDays(-logonDays.Value) };

    // ================= domain settings =================

    [Fact]
    public async Task Domain_checks_are_not_applicable_without_domain_data()
    {
        var none = new StubAdapter { Domain = new DomainInfo { HasData = false } };

        foreach (var check in new IHealthCheck[] { new GuestAccountCheck(), new DsHeuristicsCheck(), new MachineAccountQuotaCheck(), new PreWindows2000CompatibleAccessCheck(), new RecycleBinCheck(), new LapsCoverageCheck(), new SchemaAdminsCheck() })
        {
            Assert.Equal(CheckOutcome.NotApplicable, (await RunAsync(check, none)).Outcome);
        }
    }

    [Fact]
    public async Task The_guest_account_fails_only_when_enabled()
    {
        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new GuestAccountCheck(), new StubAdapter { Domain = Domain() })).Outcome);
        var enabled = await RunAsync(new GuestAccountCheck(), new StubAdapter { Domain = Domain(d => d with { GuestAccountEnabled = true }) });
        Assert.Equal(CheckOutcome.Fail, enabled.Outcome);
        Assert.Contains("x.y", enabled.FindingDetails.Single());
    }

    [Theory]
    [InlineData(null, CheckOutcome.Pass)]
    [InlineData("", CheckOutcome.Pass)]
    [InlineData("0000001", CheckOutcome.Pass)]           // character 7 is 1: anonymous operations still blocked
    [InlineData("0000002", CheckOutcome.Fail)]           // character 7 is 2
    [InlineData("00000000", CheckOutcome.Pass)]
    [InlineData("00000001", CheckOutcome.Fail)]          // character 8: anonymous NSPI
    [InlineData("000000000000000000000", CheckOutcome.Pass)]
    [InlineData("000000000000000000001", CheckOutcome.Fail)] // character 21: no uniqueness verification
    public async Task The_dsheuristics_flags_are_read_from_their_positions(string? value, CheckOutcome expected)
    {
        var result = await RunAsync(new DsHeuristicsCheck(), new StubAdapter { Domain = Domain(d => d with { DsHeuristics = value }) });

        Assert.Equal(expected, result.Outcome);
    }

    [Fact]
    public async Task Several_dsheuristics_flags_are_counted_and_the_value_is_quoted()
    {
        const string value = "000000210000000000001";   // 7th character 2, 8th character 1, 21st character 1
        Assert.Equal(21, value.Length);

        var result = await RunAsync(new DsHeuristicsCheck(), new StubAdapter { Domain = Domain(d => d with { DsHeuristics = value }) });

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Equal(3, result.AffectedCount);
        Assert.Contains(value, result.Summary);
    }

    [Theory]
    [InlineData(0, CheckOutcome.Pass)]
    [InlineData(-1, CheckOutcome.Pass)]
    [InlineData(1, CheckOutcome.Fail)]
    [InlineData(10, CheckOutcome.Fail)]
    public async Task Machine_account_quota_fails_for_any_positive_value(int quota, CheckOutcome expected)
    {
        var result = await RunAsync(new MachineAccountQuotaCheck(), new StubAdapter { Domain = Domain(d => d with { MachineAccountQuota = quota }) });

        Assert.Equal(expected, result.Outcome);
        if (expected == CheckOutcome.Fail)
        {
            Assert.Contains($"{quota}", result.Summary);
        }
    }

    [Fact]
    public async Task Pre_windows_2000_access_fails_for_anonymous_members_and_warns_for_unexpected_ones()
    {
        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new PreWindows2000CompatibleAccessCheck(), new StubAdapter { Domain = Domain() })).Outcome);

        var warn = await RunAsync(new PreWindows2000CompatibleAccessCheck(), new StubAdapter { Domain = Domain(d => d with { PreWindows2000NonDefaultMembers = new[] { "X\\Legacy" } }) });
        Assert.Equal(CheckOutcome.Warning, warn.Outcome);
        Assert.Contains(warn.FindingDetails, d => d.Contains("Unexpected member: X\\Legacy"));

        var fail = await RunAsync(new PreWindows2000CompatibleAccessCheck(), new StubAdapter { Domain = Domain(d => d with { PreWindows2000AnonymousAccess = true }) });
        Assert.Equal(CheckOutcome.Fail, fail.Outcome);
        Assert.Contains("Anonymous", fail.Summary);
    }

    [Fact]
    public async Task The_recycle_bin_warns_and_names_the_reason()
    {
        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new RecycleBinCheck(), new StubAdapter { Domain = Domain() })).Outcome);

        var level = await RunAsync(new RecycleBinCheck(), new StubAdapter { Domain = Domain(d => d with { RecycleBinEnabled = false, ForestFunctionalLevel = DomainInfo.FunctionalLevels.Windows2008 }) });
        Assert.Equal(CheckOutcome.Warning, level.Outcome);
        Assert.Contains("functional level", level.FindingDetails.Single());

        var off = await RunAsync(new RecycleBinCheck(), new StubAdapter { Domain = Domain(d => d with { RecycleBinEnabled = false, ForestFunctionalLevel = DomainInfo.FunctionalLevels.Windows2016 }) });
        Assert.Contains("not enabled", off.FindingDetails.Single());
    }

    [Fact]
    public async Task Schema_admins_must_be_empty()
    {
        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new SchemaAdminsCheck(), new StubAdapter { Domain = Domain() })).Outcome);

        var result = await RunAsync(new SchemaAdminsCheck(), new StubAdapter { Domain = Domain(d => d with { SchemaAdminMembers = new[] { "zed", "alice" } }) });

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Equal(new[] { "alice", "zed" }, result.FindingDetails);
    }

    [Theory]
    [InlineData(0, CheckOutcome.Pass)]
    [InlineData(365, CheckOutcome.Pass)]
    [InlineData(366, CheckOutcome.Warning)]
    [InlineData(730, CheckOutcome.Warning)]
    [InlineData(732, CheckOutcome.Fail)]
    public async Task The_krbtgt_password_age_decides_between_pass_warning_and_fail(int days, CheckOutcome expected)
    {
        var domain = Domain(d => d with { KrbtgtPasswordLastSet = Now.AddDays(-days).AddHours(-1) });

        var result = await RunAsync(new KrbtgtPasswordRotationCheck(), new StubAdapter { Domain = domain });

        Assert.Equal(expected, result.Outcome);
        Assert.Equal(expected == CheckOutcome.Pass ? null : 1, result.AffectedCount);   // one krbtgt account, not "N days affected"
    }

    [Fact]
    public async Task The_krbtgt_check_is_not_applicable_without_a_password_date()
    {
        var result = await RunAsync(new KrbtgtPasswordRotationCheck(), new StubAdapter { Domain = Domain() });

        Assert.Equal(CheckOutcome.NotApplicable, result.Outcome);
    }

    // ---- LAPS ----

    private static ComputerAccountInfo Computer(string name, bool laps = false, bool dc = false, bool enabled = true, int? logonDays = 1) =>
        new() { Name = name, Enabled = enabled, IsDomainController = dc, HasLapsPassword = laps, LastLogon = logonDays is null ? null : Now.AddDays(-logonDays.Value) };

    [Fact]
    public async Task Laps_fails_without_a_schema_extension()
    {
        var result = await RunAsync(new LapsCoverageCheck(), new StubAdapter { Domain = Domain(), Computers = new[] { Computer("PC1") } });

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains("not installed", result.Summary);
    }

    [Fact]
    public async Task Laps_coverage_counts_only_active_member_computers_and_grades_by_share()
    {
        var domain = Domain(d => d with { LapsSchemaInstalled = true });
        var computers = new[]
        {
            Computer("A", laps: true), Computer("B", laps: true), Computer("C", laps: true), Computer("D"),        // 75% of the active members
            Computer("DC1", dc: true), Computer("OFF", enabled: false), Computer("OLD", logonDays: 200), Computer("AZUREADSSOACC$")
        };

        var warning = await RunAsync(new LapsCoverageCheck(), new StubAdapter { Domain = domain, Computers = computers });
        Assert.Equal(CheckOutcome.Warning, warning.Outcome);
        Assert.Equal(new[] { "D: no LAPS password expiration time set" }, warning.FindingDetails);
        Assert.Contains("75%", warning.Summary);

        var fail = await RunAsync(new LapsCoverageCheck(), new StubAdapter { Domain = domain, Computers = new[] { Computer("A", laps: true), Computer("B"), Computer("C") } });
        Assert.Equal(CheckOutcome.Fail, fail.Outcome);
        Assert.Contains("33%", fail.Summary);

        var pass = await RunAsync(new LapsCoverageCheck(), new StubAdapter { Domain = domain, Computers = new[] { Computer("A", laps: true), Computer("DC1", dc: true) } });
        Assert.Equal(CheckOutcome.Pass, pass.Outcome);
    }

    [Theory]
    [InlineData(11, 20, CheckOutcome.Warning)]   // 55%
    [InlineData(10, 20, CheckOutcome.Warning)]   // exactly 50%
    [InlineData(9, 20, CheckOutcome.Fail)]       // 45%
    [InlineData(20, 20, CheckOutcome.Pass)]
    public async Task Laps_coverage_fails_below_half_of_the_active_member_computers(int managed, int total, CheckOutcome expected)
    {
        var computers = Enumerable.Range(0, total).Select(i => Computer($"PC{i}", laps: i < managed)).ToArray();

        var result = await RunAsync(new LapsCoverageCheck(), new StubAdapter { Domain = Domain(d => d with { LapsSchemaInstalled = true }), Computers = computers });

        Assert.Equal(expected, result.Outcome);
    }

    // ================= Kerberos encryption =================

    [Fact]
    public async Task Des_fails_missing_aes_on_service_accounts_warns_and_computers_count_too()
    {
        var users = new[]
        {
            User("des.svc", supportedTypes: 0x03 | 0x18, spns: new[] { "x/y" }),
            User("rc4.svc", supportedTypes: 0x04, spns: new[] { "x/z" }),
            User("aes.svc", supportedTypes: 0x18, spns: new[] { "x/a" }),
            User("plain.user"),
            User("off.svc", enabled: false, supportedTypes: 0x01, spns: new[] { "x/o" })
        };
        var computers = new[] { new ComputerAccountInfo { Name = "OLD1", SupportedEncryptionTypes = 0x02 } };

        var result = await RunAsync(new WeakKerberosEncryptionCheck(), new StubAdapter { Users = users, Computers = computers });

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains("des.svc: DES encryption types enabled", result.FindingDetails);
        Assert.Contains("OLD1$: DES encryption types enabled", result.FindingDetails);
        Assert.Contains("rc4.svc: service account without AES encryption types", result.FindingDetails);
        Assert.DoesNotContain(result.FindingDetails, d => d.StartsWith("aes.svc") || d.StartsWith("plain.user") || d.StartsWith("off.svc"));
    }

    [Fact]
    public async Task Missing_aes_without_des_is_only_a_warning_and_clean_accounts_pass()
    {
        var warn = await RunAsync(new WeakKerberosEncryptionCheck(), new StubAdapter { Users = new[] { User("rc4.svc", supportedTypes: 0, spns: new[] { "x/z" }) }, Computers = Array.Empty<ComputerAccountInfo>() });
        Assert.Equal(CheckOutcome.Warning, warn.Outcome);

        var pass = await RunAsync(new WeakKerberosEncryptionCheck(), new StubAdapter { Users = new[] { User("aes.svc", supportedTypes: 0x18, spns: new[] { "x/a" }) }, Computers = new[] { new ComputerAccountInfo { Name = "DC1" } } });
        Assert.Equal(CheckOutcome.Pass, pass.Outcome);

        var none = await RunAsync(new WeakKerberosEncryptionCheck(), new StubAdapter { Users = Array.Empty<UserAccountInfo>(), Computers = Array.Empty<ComputerAccountInfo>() });
        Assert.Equal(CheckOutcome.NotApplicable, none.Outcome);
    }

    // ================= password policies =================

    private static PasswordPolicyInfo GoodPolicy() => new(14, 24, TimeSpan.FromDays(60), TimeSpan.FromDays(1), true, false);

    [Fact]
    public async Task Reversible_encryption_is_reported_for_the_policy_fine_grained_policies_and_accounts()
    {
        var fine = new[] { new FinePasswordPolicyInfo { Name = "PSO-Svc", ReversibleEncryptionEnabled = true, AppliesTo = new[] { "Service Accounts" } }, new FinePasswordPolicyInfo { Name = "PSO-OK" } };
        var users = new[] { User("rev", reversible: true), User("off", enabled: false, reversible: true), User("fine") };

        var result = await RunAsync(new ReversibleEncryptionCheck(), new StubAdapter { Users = users, FinePolicies = fine, Policy = GoodPolicy() with { ReversibleEncryptionEnabled = true } });

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Equal(3, result.FindingDetails.Count);
        Assert.Contains(result.FindingDetails, d => d.Contains("domain password policy"));
        Assert.Contains(result.FindingDetails, d => d.Contains("PSO-Svc") && d.Contains("Service Accounts"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("rev:"));

        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new ReversibleEncryptionCheck(), new StubAdapter { Users = new[] { User("fine") }, FinePolicies = Array.Empty<FinePasswordPolicyInfo>(), Policy = GoodPolicy() })).Outcome);
    }

    [Fact]
    public async Task The_privileged_password_baseline_uses_the_fine_grained_policy_with_the_best_precedence()
    {
        var policies = new[]
        {
            new FinePasswordPolicyInfo { Name = "PSO-Weak", Precedence = 20, MinimumPasswordLength = 8, AppliesTo = new[] { "Domain Admins" } },
            new FinePasswordPolicyInfo { Name = "PSO-Strong", Precedence = 10, MinimumPasswordLength = 16, AppliesTo = new[] { "Domain Admins", "Enterprise Admins" } }
        };

        var pass = await RunAsync(new PrivilegedPasswordBaselineCheck(), new StubAdapter { Policy = GoodPolicy() with { MinimumPasswordLength = 8 }, FinePolicies = policies });
        Assert.Equal(CheckOutcome.Pass, pass.Outcome);
        Assert.Contains(pass.FindingDetails, d => d.StartsWith("Fine-grained password policy for Domain Admins: PSO-Strong"));

        var warn = await RunAsync(new PrivilegedPasswordBaselineCheck(), new StubAdapter { Policy = GoodPolicy() with { MinimumPasswordLength = 12 }, FinePolicies = Array.Empty<FinePasswordPolicyInfo>() });
        Assert.Equal(CheckOutcome.Warning, warn.Outcome);

        var fail = await RunAsync(new PrivilegedPasswordBaselineCheck(), new StubAdapter { Policy = GoodPolicy() with { MinimumPasswordLength = 8 }, FinePolicies = Array.Empty<FinePasswordPolicyInfo>() });
        Assert.Equal(CheckOutcome.Fail, fail.Outcome);
        Assert.Contains("Domain Admins and Enterprise Admins", fail.Summary);
    }

    // ================= Group Policy and infrastructure status =================

    private static GroupPolicyObject Gpo(string name, AdministrativeTier tier, params LocalGroupPolicyAction[] actions) =>
        new(Guid.NewGuid(), name, tier, new[] { "OU=X" }, Array.Empty<GpoPermissionEntry>(), Array.Empty<GpoPermissionEntry>(), actions);

    [Fact]
    public async Task Local_administrator_assignments_fail_for_tier_zero_and_tier_one_and_warn_for_broad_tier_two_groups()
    {
        var tier0 = Gpo("T0", AdministrativeTier.Tier0, new LocalGroupPolicyAction("Administrators", LocalGroupActionType.Add, new[] { "X\\Helpdesk" }, AdministrativeTier.Tier0, "DCs"));
        var tier1 = Gpo("T1", AdministrativeTier.Tier1, new LocalGroupPolicyAction("Administrators", LocalGroupActionType.Add, new[] { "X\\Tier2 Helpdesk" }, AdministrativeTier.Tier1, "Servers"));
        var tier2 = Gpo("T2", AdministrativeTier.Tier2, new LocalGroupPolicyAction("Administrators", LocalGroupActionType.Add, new[] { "Domain Users" }, AdministrativeTier.Tier2));
        var harmless = Gpo("OK", AdministrativeTier.Tier1, new LocalGroupPolicyAction("Administrators", LocalGroupActionType.Add, new[] { "X\\Server Admins" }, AdministrativeTier.Tier1),
            new LocalGroupPolicyAction("Backup Operators", LocalGroupActionType.Add, new[] { "Everyone" }, AdministrativeTier.Tier1));

        var zero = await RunAsync(new LocalAdminAbuseViaGpoCheck(), new StubAdapter { Gpos = new[] { tier0, harmless } });
        Assert.Equal(CheckOutcome.Fail, zero.Outcome);
        Assert.Contains(zero.FindingDetails, d => d.Contains("cross-tier assignment"));

        var one = await RunAsync(new LocalAdminAbuseViaGpoCheck(), new StubAdapter { Gpos = new[] { tier1, harmless } });
        Assert.Equal(CheckOutcome.Fail, one.Outcome);
        Assert.Contains("Tier 1", one.Summary);

        var two = await RunAsync(new LocalAdminAbuseViaGpoCheck(), new StubAdapter { Gpos = new[] { tier2, harmless } });
        Assert.Equal(CheckOutcome.Warning, two.Outcome);
        Assert.Contains(two.FindingDetails, d => d.Contains("broad principal") && d.Contains("unspecified scope"));

        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new LocalAdminAbuseViaGpoCheck(), new StubAdapter { Gpos = new[] { harmless } })).Outcome);
    }

    [Fact]
    public async Task Rdp_hardening_grades_tier_zero_violations_as_failures_and_other_gaps_as_warnings()
    {
        RdpSecurityStatus Status(bool rdp = false, bool nla0 = true, bool nlaAll = true, bool broad = false, bool rpc = true, bool prompt = true, bool guard = true, params string[] principals) =>
            new(true, rdp, broad, nla0, nlaAll, rpc, prompt, guard, principals);

        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new RdpHardeningCheck(), new StubAdapter { Rdp = Status() })).Outcome);

        var tier0 = await RunAsync(new RdpHardeningCheck(), new StubAdapter { Rdp = Status(rdp: true) });
        Assert.Equal(CheckOutcome.Fail, tier0.Outcome);
        Assert.Contains(tier0.FindingDetails, d => d.Contains("enabled on Tier 0"));

        var warn = await RunAsync(new RdpHardeningCheck(), new StubAdapter { Rdp = Status(nlaAll: false, guard: false) });
        Assert.Equal(CheckOutcome.Warning, warn.Outcome);
        Assert.Equal(2, warn.FindingDetails.Count);

        var broad = await RunAsync(new RdpHardeningCheck(), new StubAdapter { Rdp = Status(broad: true, principals: "Domain Users") });
        Assert.Equal(CheckOutcome.Fail, broad.Outcome);
        Assert.Contains(broad.FindingDetails, d => d.Contains("Broad RDP logon rights granted to: Domain Users"));

        var none = await RunAsync(new RdpHardeningCheck(), new StubAdapter { Rdp = new RdpSecurityStatus(false, false, false, false, false, false, false, false, Array.Empty<string>(), "no policy") });
        Assert.Equal(CheckOutcome.NotApplicable, none.Outcome);
    }

    [Fact]
    public async Task Hardened_unc_paths_fail_for_missing_hardening_or_server_signing_and_warn_for_client_signing()
    {
        UncHardeningStatus Status(bool sysvol = true, bool netlogon = true, bool client = true, bool server = true) => new(true, sysvol, netlogon, client, server);

        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new HardenedUncPathsCheck(), new StubAdapter { Unc = Status() })).Outcome);

        var client = await RunAsync(new HardenedUncPathsCheck(), new StubAdapter { Unc = Status(client: false) });
        Assert.Equal(CheckOutcome.Warning, client.Outcome);

        foreach (var status in new[] { Status(sysvol: false), Status(netlogon: false), Status(server: false) })
        {
            Assert.Equal(CheckOutcome.Fail, (await RunAsync(new HardenedUncPathsCheck(), new StubAdapter { Unc = status })).Outcome);
        }

        Assert.Equal(CheckOutcome.NotApplicable, (await RunAsync(new HardenedUncPathsCheck(), new StubAdapter { Unc = new UncHardeningStatus(false, false, false, false, false, "x") })).Outcome);
    }

    [Fact]
    public async Task Legacy_credential_storage_fails_for_lm_hashes_policy_and_accounts()
    {
        var clean = new InfrastructureProtocolSettings(false, false, false, false, false, Array.Empty<string>());

        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new LegacyCredentialStorageCheck(), new StubAdapter { Protocols = clean, Policy = GoodPolicy(), Users = new[] { User("a") } })).Outcome);

        var lm = await RunAsync(new LegacyCredentialStorageCheck(), new StubAdapter { Protocols = clean with { LmHashEnabled = true }, Policy = GoodPolicy(), Users = new[] { User("a") } });
        Assert.Equal(CheckOutcome.Fail, lm.Outcome);
        Assert.Contains(lm.FindingDetails, d => d.Contains("LM hash"));

        var accounts = await RunAsync(new LegacyCredentialStorageCheck(), new StubAdapter { Protocols = clean, Policy = GoodPolicy(), Users = new[] { User("rev", reversible: true) } });
        Assert.Equal(CheckOutcome.Fail, accounts.Outcome);
        Assert.Contains(accounts.FindingDetails, d => d.StartsWith("rev allows reversible password storage (last logon"));
    }

    [Fact]
    public async Task Smb_signing_and_sysvol_treat_unknown_parts_as_not_assessed_and_known_weaknesses_as_failures()
    {
        var good = new SmbSigningStatus(true, true, true);
        var dfsr = new SysvolReplicationStatus(true, true);
        var unknownSmb = new SmbSigningStatus(false, false, false);
        var unknownSysvol = new SysvolReplicationStatus(false, false);

        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new SmbSigningCheck(), new StubAdapter { Smb = good, Settings = new PolicySettingsSnapshot() })).Outcome);
        Assert.Equal(CheckOutcome.NotApplicable, (await RunAsync(new SmbSigningCheck(), new StubAdapter { Smb = unknownSmb })).Outcome);
        var unsigned = await RunAsync(new SmbSigningCheck(), new StubAdapter { Smb = new SmbSigningStatus(true, false, true) });
        Assert.Equal(CheckOutcome.Fail, unsigned.Outcome);
        Assert.Contains(unsigned.FindingDetails, d => d.Contains("client signing is not required"));

        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new SysvolReplicationModeCheck(), new StubAdapter { Sysvol = dfsr })).Outcome);
        Assert.Equal(CheckOutcome.NotApplicable, (await RunAsync(new SysvolReplicationModeCheck(), new StubAdapter { Sysvol = unknownSysvol })).Outcome);
        var frs = await RunAsync(new SysvolReplicationModeCheck(), new StubAdapter { Sysvol = new SysvolReplicationStatus(true, false) });
        Assert.Equal(CheckOutcome.Fail, frs.Outcome);
        Assert.Contains(frs.FindingDetails, d => d.Contains("FRS"));
    }

    [Fact]
    public async Task Dns_zones_fail_per_weakness_and_pass_when_all_are_hardened()
    {
        var zones = new[]
        {
            new DnsZoneSecurityInfo("ok.x.y", true, true, false, null),
            new DnsZoneSecurityInfo("open.x.y", false, false, true, "AD-integrated")
        };

        var fail = await RunAsync(new DnsZoneSecurityCheck(), new StubAdapter { Dns = new DnsZoneSecurityStatus(true, zones, null) });
        Assert.Equal(CheckOutcome.Fail, fail.Outcome);
        Assert.Equal("open.x.y: non-secure updates, open zone transfers, broad ACLs (AD-integrated)", fail.FindingDetails.Single());

        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new DnsZoneSecurityCheck(), new StubAdapter { Dns = new DnsZoneSecurityStatus(true, zones.Take(1).ToArray(), null) })).Outcome);
        Assert.Equal(CheckOutcome.NotApplicable, (await RunAsync(new DnsZoneSecurityCheck(), new StubAdapter { Dns = new DnsZoneSecurityStatus(false, Array.Empty<DnsZoneSecurityInfo>(), "not collected") })).Outcome);
    }

    [Fact]
    public async Task Spooler_and_webclient_on_domain_controllers_fail_and_count_each_controller_once()
    {
        var services = new[]
        {
            new DomainControllerServiceStatus("DC1", true, true),
            new DomainControllerServiceStatus("DC2", false, true),
            new DomainControllerServiceStatus("DC3", false, false)
        };

        var result = await RunAsync(new PassTheCredentialSurfaceCheck(), new StubAdapter { Services = services });

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Equal(2, result.AffectedCount);
        Assert.Contains("DC1: Print Spooler enabled", result.FindingDetails);
        Assert.Contains("DC2: WebClient enabled", result.FindingDetails);

        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new PassTheCredentialSurfaceCheck(), new StubAdapter { Services = services.Skip(2).ToArray() })).Outcome);
        Assert.Equal(CheckOutcome.NotApplicable, (await RunAsync(new PassTheCredentialSurfaceCheck(), new StubAdapter { Services = Array.Empty<DomainControllerServiceStatus>() })).Outcome);
    }

    [Fact]
    public async Task Only_webclient_enabled_still_counts_an_affected_controller()
    {
        var result = await RunAsync(new PassTheCredentialSurfaceCheck(), new StubAdapter { Services = new[] { new DomainControllerServiceStatus("DC1", false, true) } });

        Assert.Equal(1, result.AffectedCount);
    }

    // ================= obsolete domain controllers =================

    [Fact]
    public async Task Obsolete_domain_controllers_and_functional_levels_are_graded()
    {
        var domain = Domain(d => d with { DomainFunctionalLevel = DomainInfo.FunctionalLevels.Windows2016, ForestFunctionalLevel = DomainInfo.FunctionalLevels.Windows2016 });
        var current = new[] { new ComputerAccountInfo { Name = "DC1", IsDomainController = true, OperatingSystem = "Windows Server 2022 Standard" } };

        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new ObsoleteDomainControllerCheck(), new StubAdapter { Domain = domain, Computers = current })).Outcome);

        var old = await RunAsync(new ObsoleteDomainControllerCheck(), new StubAdapter
        {
            Domain = domain,
            Computers = new[] { new ComputerAccountInfo { Name = "DC0", IsDomainController = true, OperatingSystem = "Windows Server 2008 R2 Enterprise" } }
        });
        Assert.Equal(CheckOutcome.Fail, old.Outcome);
        Assert.Contains(old.FindingDetails, d => d.StartsWith("DC0: Windows Server 2008"));

        var level = await RunAsync(new FunctionalLevelCheck(), new StubAdapter { Domain = domain with { DomainFunctionalLevel = DomainInfo.FunctionalLevels.Windows2003 } });
        Assert.Equal(CheckOutcome.Fail, level.Outcome);
        Assert.Contains(level.FindingDetails, d => d.StartsWith("Domain functional level"));

        var aging = await RunAsync(new FunctionalLevelCheck(), new StubAdapter { Domain = domain with { ForestFunctionalLevel = DomainInfo.FunctionalLevels.Windows2012 } });
        Assert.Equal(CheckOutcome.Warning, aging.Outcome);

        var none = await RunAsync(new FunctionalLevelCheck(), new StubAdapter { Domain = new DomainInfo { HasData = false } });
        Assert.Equal(CheckOutcome.NotApplicable, none.Outcome);
        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new FunctionalLevelCheck(), new StubAdapter { Domain = domain })).Outcome);
        Assert.Equal(CheckOutcome.NotApplicable, (await RunAsync(new ObsoleteDomainControllerCheck(), new StubAdapter { Computers = Array.Empty<ComputerAccountInfo>() })).Outcome);
    }

    // ================= privileged accounts and groups =================

    [Fact]
    public async Task Delegation_protection_is_required_unless_the_account_is_a_protected_user()
    {
        var users = new[]
        {
            User("a", groups: new[] { "Domain Admins" }),
            User("b", groups: new[] { "Domain Admins" }, notDelegated: true),
            User("c", groups: new[] { "Enterprise Admins" }, protectedUser: true),
            User("d", enabled: false, groups: new[] { "Domain Admins" }),
            User("e")
        };

        var result = await RunAsync(new SensitiveNotDelegatedCheck(), new StubAdapter { Users = users });

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Equal(new[] { "a: not marked as sensitive and not in Protected Users" }, result.FindingDetails);
        Assert.Equal(new[] { "a", "User account", "Domain Admins", "No", "No" }, Assert.Single(result.Table!.Rows));
        Assert.StartsWith("1 of 3 privileged accounts is not marked as sensitive", result.Summary);
        Assert.EndsWith("1 more account is not marked, but protected as a member of Protected Users.", result.Summary);

        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new SensitiveNotDelegatedCheck(), new StubAdapter { Users = users.Skip(1).Take(2).ToArray() })).Outcome);
        Assert.Equal(CheckOutcome.NotApplicable, (await RunAsync(new SensitiveNotDelegatedCheck(), new StubAdapter { Users = new[] { User("e") } })).Outcome);
    }

    [Theory]
    [InlineData(1, 1, "1 von 2 privilegierten Konten ist nicht als vertraulich markiert", "1 weiteres Konto ist nicht markiert")]
    [InlineData(2, 2, "2 von 4 privilegierten Konten sind nicht als vertraulich markiert", "2 weitere Konten sind nicht markiert")]
    [InlineData(0, 1, "Alle privilegierten Konten sind gegen Delegierung", "1 weiteres Konto ist nicht markiert")]
    public async Task The_delegation_finding_is_german_with_its_note_on_protected_users(int open, int protectedOnly, string start, string note)
    {
        var users = Enumerable.Range(0, open).Select(n => User($"open{n}", groups: new[] { "Domain Admins" }))
            .Concat(Enumerable.Range(0, protectedOnly).Select(n => User($"prot{n}", groups: new[] { "Domain Admins" }, protectedUser: true))).ToArray();
        var result = await RunAsync(new SensitiveNotDelegatedCheck(), new StubAdapter { Users = users });

        using var german = ADSecurityScanner.Core.Localization.Loc.Use("de");
        var text = ADSecurityScanner.Core.Localization.Loc.T(result.Summary);
        Assert.StartsWith(start, text);
        Assert.Contains(note, text);
        Assert.Equal("Benutzerkonto", ADSecurityScanner.Core.Localization.Loc.T("User account"));
    }

    [Fact]
    public async Task Protected_users_membership_is_graded_by_the_unprotected_share_and_respects_the_schema_version()
    {
        UserAccountInfo Admin(string n, bool prot) => User(n, groups: new[] { "Domain Admins" }, protectedUser: prot);
        var domain = Domain(d => d with { SchemaVersion = DomainInfo.SchemaVersionProtectedUsers });

        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new ProtectedUsersCheck(), new StubAdapter { Domain = domain, Users = new[] { Admin("a", true), Admin("b", true) } })).Outcome);

        var warn = await RunAsync(new ProtectedUsersCheck(), new StubAdapter { Domain = domain, Users = new[] { Admin("a", true), Admin("b", true), Admin("c", false) } });
        Assert.Equal(CheckOutcome.Warning, warn.Outcome);
        Assert.Contains("1 of 3", warn.Summary);

        var fail = await RunAsync(new ProtectedUsersCheck(), new StubAdapter { Domain = domain, Users = new[] { Admin("a", true), Admin("b", false) } });
        Assert.Equal(CheckOutcome.Fail, fail.Outcome);
        Assert.Equal(new[] { "b", "User account", "Domain Admins", "No", "No" }, Assert.Single(fail.Table!.Rows));

        var old = await RunAsync(new ProtectedUsersCheck(), new StubAdapter { Domain = Domain(d => d with { SchemaVersion = 47 }), Users = new[] { Admin("a", false) } });
        Assert.Equal(CheckOutcome.NotApplicable, old.Outcome);
    }

    [Fact]
    public async Task Standing_tier_zero_accounts_match_group_names_exactly()
    {
        var users = new[]
        {
            User("real", groups: new[] { "CN=Domain Admins,CN=Users,DC=x,DC=y" }),
            User("hyperv", groups: new[] { "CN=Hyper-V Administrators,CN=Builtin,DC=x,DC=y" }),
            User("svc", service: true, groups: new[] { "Domain Admins" }),
            User("prot", protectedUser: true, groups: new[] { "Domain Admins" }),
            User("old", neverExpires: true, lastLogonDays: 200, groups: new[] { "Enterprise Admins" })
        };

        var result = await RunAsync(new TemporaryAdministratorUsageCheck(), new StubAdapter { Users = users });

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.Equal(2, result.FindingDetails.Count);
        var details = result.FindingDetails.ToList();
        Assert.StartsWith("old (groups: Enterprise Admins", details[0]);
        Assert.Contains("[password never expires]", details[0]);
        Assert.StartsWith("real (groups: Domain Admins", details[1]);
        Assert.DoesNotContain(result.FindingDetails, d => d.StartsWith("hyperv"));

        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new TemporaryAdministratorUsageCheck(), new StubAdapter { Users = new[] { users[1], users[2] } })).Outcome);
    }

    [Fact]
    public async Task Operator_groups_fail_for_any_member_and_pass_when_empty()
    {
        var groups = new[] { Group("Account Operators", null, Member("bob")), Group("Server Operators"), Group("Print Operators") };

        var result = await RunAsync(new OperatorGroupsMembershipCheck(), new StubAdapter { Groups = groups });
        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Equal(new[] { "Account Operators: bob" }, result.FindingDetails);

        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new OperatorGroupsMembershipCheck(), new StubAdapter { Groups = groups.Skip(1).ToArray() })).Outcome);
        Assert.Equal(CheckOutcome.NotApplicable, (await RunAsync(new OperatorGroupsMembershipCheck(), new StubAdapter { Groups = new[] { Group("Domain Admins") } })).Outcome);
    }

    [Fact]
    public async Task Dns_admins_membership_fails_for_nested_groups_or_more_than_three_members()
    {
        var one = await RunAsync(new DnsAdminsMembershipCheck(), new StubAdapter { Groups = new[] { Group("DnsAdmins", null, Member("dns1")) } });
        Assert.Equal(CheckOutcome.Warning, one.Outcome);

        var nested = await RunAsync(new DnsAdminsMembershipCheck(), new StubAdapter { Groups = new[] { Group("DnsAdmins", new[] { "Network Team" }, Member("dns1")) } });
        Assert.Equal(CheckOutcome.Fail, nested.Outcome);
        Assert.Contains("Nested group: Network Team", nested.FindingDetails);

        var many = await RunAsync(new DnsAdminsMembershipCheck(), new StubAdapter { Groups = new[] { Group("DnsAdmins", null, Member("a"), Member("b"), Member("c"), Member("d")) } });
        Assert.Equal(CheckOutcome.Fail, many.Outcome);

        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new DnsAdminsMembershipCheck(), new StubAdapter { Groups = new[] { Group("DnsAdmins") } })).Outcome);
        Assert.Equal(CheckOutcome.NotApplicable, (await RunAsync(new DnsAdminsMembershipCheck(), new StubAdapter { Groups = new[] { Group("Domain Admins") } })).Outcome);
    }

    [Fact]
    public async Task Backup_operators_fail_for_interactive_accounts_and_warn_for_a_few_service_accounts()
    {
        var services = await RunAsync(new BackupOperatorsMembershipCheck(), new StubAdapter { Groups = new[] { Group("Backup Operators", null, Member("svc_backup", service: true)) } });
        Assert.Equal(CheckOutcome.Warning, services.Outcome);

        var human = await RunAsync(new BackupOperatorsMembershipCheck(), new StubAdapter { Groups = new[] { Group("Backup Operators", null, Member("svc_backup", service: true), Member("bob")) } });
        Assert.Equal(CheckOutcome.Fail, human.Outcome);
        Assert.Contains("interactive user accounts among them: 1", human.Summary);

        var many = await RunAsync(new BackupOperatorsMembershipCheck(), new StubAdapter { Groups = new[] { Group("Backup Operators", null, Enumerable.Range(1, 4).Select(i => Member($"svc{i}", service: true)).ToArray()) } });
        Assert.Equal(CheckOutcome.Fail, many.Outcome);

        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new BackupOperatorsMembershipCheck(), new StubAdapter { Groups = new[] { Group("Backup Operators") } })).Outcome);
    }

    [Fact]
    public async Task Group_nesting_ignores_the_default_administrators_nesting_and_grades_tier_zero_groups_higher()
    {
        var defaults = new[] { Group("Administrators", new[] { "Domain Admins", "Enterprise Admins" }), Group("Domain Admins") };
        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new PrivilegedGroupNestingCheck(), new StubAdapter { Groups = defaults })).Outcome);

        var other = await RunAsync(new PrivilegedGroupNestingCheck(), new StubAdapter { Groups = new[] { Group("Account Operators", new[] { "Helpdesk" }) } });
        Assert.Equal(CheckOutcome.Warning, other.Outcome);

        var tier0 = await RunAsync(new PrivilegedGroupNestingCheck(), new StubAdapter { Groups = new[] { Group("Domain Admins", new[] { "Helpdesk" }), Group("Administrators", new[] { "Domain Admins", "Server Admins" }) } });
        Assert.Equal(CheckOutcome.Fail, tier0.Outcome);
        Assert.Equal(new[] { "Administrators contains group Server Admins", "Domain Admins contains group Helpdesk" }, tier0.FindingDetails);
    }

    [Theory]
    [InlineData(1, true, CheckOutcome.Pass)]
    [InlineData(89, true, CheckOutcome.Pass)]
    [InlineData(100, true, CheckOutcome.Warning)]
    [InlineData(200, true, CheckOutcome.Fail)]
    [InlineData(1, false, CheckOutcome.Fail)]
    [InlineData(null, true, CheckOutcome.Fail)]
    public async Task Stale_privileged_members_are_graded_by_inactivity_and_state(int? logonDays, bool enabled, CheckOutcome expected)
    {
        var result = await RunAsync(new StalePrivilegedMembersCheck(), new StubAdapter { Groups = new[] { Group("Domain Admins", null, Member("m", enabled: enabled, logonDays: logonDays)) } });

        Assert.Equal(expected, result.Outcome);
    }

    [Fact]
    public async Task Stale_privileged_members_summary_counts_disabled_and_inactive_accounts_separately()
    {
        var groups = new[]
        {
            Group("Domain Admins", null,
                Member("off", enabled: false, logonDays: 5),
                Member("old1", enabled: true, logonDays: 300),
                Member("old2", enabled: true, logonDays: 400),
                Member("rare", enabled: true, logonDays: 100))
        };

        var result = await RunAsync(new StalePrivilegedMembersCheck(), new StubAdapter { Groups = groups });

        Assert.Equal("4 privileged memberships are affected (1 disabled, 2 inactive, 1 rarely used).", result.Summary);
    }

    // ================= account hygiene =================

    [Fact]
    public async Task Sid_history_of_other_domains_is_grouped_and_privileged_accounts_fail()
    {
        var users = new[]
        {
            User("migrated1", sidHistory: new[] { "S-1-5-21-9-9-9-1105" }),
            User("migrated2", sidHistory: new[] { "S-1-5-21-9-9-9-1106" }),
            User("own", sidHistory: new[] { "S-1-5-21-1-2-3-1107" })
        };
        var computers = new[] { new ComputerAccountInfo { Name = "OLDPC", SidHistory = new[] { "S-1-5-21-8-8-8-2000" } } };

        var warn = await RunAsync(new SidHistoryCheck(), new StubAdapter { Domain = Domain(), Users = users, Computers = computers });
        Assert.Equal(CheckOutcome.Warning, warn.Outcome);
        Assert.Equal(3, warn.AffectedCount);
        Assert.Contains(warn.FindingDetails, d => d.StartsWith("S-1-5-21-9-9-9: 2 accounts, e.g. "));
        Assert.Contains(warn.FindingDetails, d => d == "S-1-5-21-8-8-8: 1 account (OLDPC$)");

        var privileged = users.Append(User("admin", groups: new[] { "Domain Admins" }, sidHistory: new[] { "S-1-5-21-9-9-9-512" })).ToArray();
        var fail = await RunAsync(new SidHistoryCheck(), new StubAdapter { Domain = Domain(), Users = privileged, Computers = computers });
        Assert.Equal(CheckOutcome.Fail, fail.Outcome);
        Assert.Contains("including privileged", fail.Summary);

        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new SidHistoryCheck(), new StubAdapter { Domain = Domain(), Users = new[] { users[2] }, Computers = new[] { new ComputerAccountInfo { Name = "DC1" } } })).Outcome);
    }

    [Fact]
    public async Task Service_accounts_with_static_passwords_need_an_spn_a_non_expiring_password_and_age_or_privilege()
    {
        var users = new[]
        {
            User("old.svc", neverExpires: true, spns: new[] { "x/y" }, passwordDays: 400),
            User("fresh.svc", neverExpires: true, spns: new[] { "x/z" }, passwordDays: 100),
            User("unknown.svc", neverExpires: true, spns: new[] { "x/u" }, passwordDays: null),
            User("rotating.svc", neverExpires: false, spns: new[] { "x/r" }, passwordDays: 900),
            User("nospn", neverExpires: true, passwordDays: 900),
            User("off.svc", enabled: false, neverExpires: true, spns: new[] { "x/o" }, passwordDays: 900)
        };

        var warn = await RunAsync(new ServiceAccountStaticPasswordCheck(), new StubAdapter { Users = users });
        Assert.Equal(CheckOutcome.Warning, warn.Outcome);
        Assert.Equal(new[] { "old.svc: password 400 days old, never expires", "unknown.svc: password age unknown, never expires" }, warn.FindingDetails);

        var fail = await RunAsync(new ServiceAccountStaticPasswordCheck(), new StubAdapter { Users = users.Append(User("priv.svc", neverExpires: true, spns: new[] { "x/p" }, passwordDays: 5, groups: new[] { "Domain Admins" })).ToArray() });
        Assert.Equal(CheckOutcome.Fail, fail.Outcome);
        Assert.Contains(fail.FindingDetails, d => d.StartsWith("priv.svc") && d.EndsWith("privileged"));
    }

    [Fact]
    public async Task Duplicate_spns_fail_and_duplicate_host_names_and_conflict_objects_warn()
    {
        var users = new[] { User("a", spns: new[] { "HTTP/web" }), User("b", spns: new[] { "http/WEB", "MSSQL/db" }) };
        var computers = new[]
        {
            new ComputerAccountInfo { Name = "PC1", DnsHostName = "pc1.x.y" },
            new ComputerAccountInfo { Name = "PC1b", DnsHostName = "PC1.x.y" },
            new ComputerAccountInfo { Name = "PC2\nCNF:1234", DnsHostName = "pc2.x.y", ServicePrincipalNames = new[] { "MSSQL/db" } }
        };

        var fail = await RunAsync(new DuplicateSpnCheck(), new StubAdapter { Users = users, Computers = computers });
        Assert.Equal(CheckOutcome.Fail, fail.Outcome);
        Assert.Contains(fail.FindingDetails, d => d.StartsWith("SPN HTTP/web is registered on a, b"));
        Assert.DoesNotContain(fail.FindingDetails, d => d.Contains("MSSQL/db"));           // the conflict object does not count as an owner
        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new DuplicateSpnCheck(), new StubAdapter { Users = users.Take(1).ToArray(), Computers = computers })).Outcome);

        var warn = await RunAsync(new DuplicateComputerObjectsCheck(), new StubAdapter { Computers = computers });
        Assert.Equal(CheckOutcome.Warning, warn.Outcome);
        Assert.Contains(warn.FindingDetails, d => d.StartsWith("DNS host name pc1.x.y is used by 2 computer objects"));
        Assert.Contains(warn.FindingDetails, d => d.StartsWith("Replication conflict object: PC2 CNF:1234"));
        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new DuplicateComputerObjectsCheck(), new StubAdapter { Computers = computers.Take(1).ToArray() })).Outcome);
    }
}
