using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.AccountSecurity;
using ADSecurityScanner.Core.Checks.DomainConfiguration;
using ADSecurityScanner.Core.Checks.Operations;
using ADSecurityScanner.Core.Checks.PrivilegedAccess;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>
/// Hygiene checks on computer accounts, domain controllers, privileged accounts, sIDHistory and domain level settings.
/// </summary>
public class DirectoryHygieneCheckTests
{
    private static DateTimeOffset Now => DateTimeOffset.UtcNow;   // read when used: a value fixed at class load drifts away from the clock of the check
    private const string DomainSid = "S-1-5-21-1-2-3";

    private sealed class StubAdapter : ForwardingAdapter
    {
        public IReadOnlyCollection<ComputerAccountInfo>? Computers { get; init; }
        public IReadOnlyCollection<UserAccountInfo>? Users { get; init; }
        public IReadOnlyCollection<PrivilegedGroupInfo>? Groups { get; init; }
        public DomainInfo? Domain { get; init; }

        public override Task<IReadOnlyCollection<ComputerAccountInfo>> GetComputerAccountsAsync(CancellationToken cancellationToken = default) =>
            Computers is null ? base.GetComputerAccountsAsync(cancellationToken) : Task.FromResult(Computers);

        public override Task<IReadOnlyCollection<UserAccountInfo>> GetUserAccountsAsync(CancellationToken cancellationToken = default) =>
            Users is null ? base.GetUserAccountsAsync(cancellationToken) : Task.FromResult(Users);

        public override Task<IReadOnlyCollection<PrivilegedGroupInfo>> GetPrivilegedGroupsAsync(CancellationToken cancellationToken = default) =>
            Groups is null ? base.GetPrivilegedGroupsAsync(cancellationToken) : Task.FromResult(Groups);

        public override Task<DomainInfo> GetDomainInfoAsync(CancellationToken cancellationToken = default) =>
            Domain is null ? base.GetDomainInfoAsync(cancellationToken) : Task.FromResult(Domain);
    }

    private static Task<CheckResult> RunAsync(IHealthCheck check, StubAdapter adapter) =>
        check.ExecuteAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }), adapter);

    private static ComputerAccountInfo Computer(string name, int logonDays, int passwordDays, bool dc = false, bool enabled = true) =>
        new() { Name = name, IsDomainController = dc, Enabled = enabled, LastLogon = Now.AddDays(-logonDays), PasswordLastSet = Now.AddDays(-passwordDays) };

    // ---- AD-0402 ----

    [Fact]
    public async Task Active_computers_with_fresh_passwords_pass()
    {
        var result = await RunAsync(new StaleComputerAccountsCheck(), new StubAdapter { Computers = new[] { Computer("A", 1, 10), Computer("B", 89, 89) } });

        Assert.Equal(CheckOutcome.Pass, result.Outcome);
    }

    [Fact]
    public async Task Inactive_computers_and_old_machine_passwords_are_listed_separately_and_domain_controllers_are_ignored()
    {
        var result = await RunAsync(new StaleComputerAccountsCheck(), new StubAdapter
        {
            Computers = new[]
            {
                Computer("ACTIVE", 1, 10), Computer("GONE", 200, 200), Computer("NOROTATE", 2, 150),
                Computer("DC1", 300, 300, dc: true), Computer("OFF", 500, 500, enabled: false)
            }
        });

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("GONE") && d.Contains("no logon"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("NOROTATE") && d.Contains("machine password"));
        Assert.DoesNotContain(result.FindingDetails, d => d.StartsWith("DC1") || d.StartsWith("OFF"));
        Assert.Equal(2, result.AffectedCount);
    }

    [Fact]
    public async Task A_computer_that_never_logged_on_counts_by_its_password_date_and_a_large_stale_share_fails()
    {
        var created = new ComputerAccountInfo { Name = "NEW", LastLogon = null, PasswordLastSet = Now.AddDays(-5) };
        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new StaleComputerAccountsCheck(), new StubAdapter { Computers = new[] { created } })).Outcome);

        var bulk = Enumerable.Range(1, 9).Select(i => Computer($"OLD{i}", 200, 200)).Concat(Enumerable.Range(1, 21).Select(i => Computer($"OK{i}", 1, 10))).ToArray();
        var result = await RunAsync(new StaleComputerAccountsCheck(), new StubAdapter { Computers = bulk });
        Assert.Equal(CheckOutcome.Warning, result.Outcome);   // 9 findings: a bulk failure needs ten findings and a quarter of all computers

        var many = Enumerable.Range(1, 12).Select(i => Computer($"OLD{i}", 200, 200)).Concat(Enumerable.Range(1, 12).Select(i => Computer($"OK{i}", 1, 10))).ToArray();
        Assert.Equal(CheckOutcome.Fail, (await RunAsync(new StaleComputerAccountsCheck(), new StubAdapter { Computers = many })).Outcome);
    }

    // ---- AD-0403 ----

    [Fact]
    public async Task Dormant_domain_controllers_fail_and_old_machine_passwords_warn()
    {
        var dormant = await RunAsync(new DomainControllerAccountHygieneCheck(), new StubAdapter { Computers = new[] { Computer("DC1", 1, 10, dc: true), Computer("DC2", 60, 10, dc: true) } });
        Assert.Equal(CheckOutcome.Fail, dormant.Outcome);
        Assert.Contains(dormant.FindingDetails, d => d.StartsWith("DC2") && d.Contains("60 days"));

        var oldPassword = await RunAsync(new DomainControllerAccountHygieneCheck(), new StubAdapter { Computers = new[] { Computer("DC1", 1, 120, dc: true) } });
        Assert.Equal(CheckOutcome.Warning, oldPassword.Outcome);

        var healthy = await RunAsync(new DomainControllerAccountHygieneCheck(), new StubAdapter { Computers = new[] { Computer("DC1", 3, 20, dc: true), Computer("WKS", 400, 400) } });
        Assert.Equal(CheckOutcome.Pass, healthy.Outcome);
    }

    [Fact]
    public async Task Domain_controller_hygiene_is_not_applicable_without_domain_controllers()
    {
        var result = await RunAsync(new DomainControllerAccountHygieneCheck(), new StubAdapter { Computers = new[] { Computer("WKS", 1, 1) } });

        Assert.Equal(CheckOutcome.NotApplicable, result.Outcome);
    }

    // ---- AD-0313 ----

    private static PrivilegedGroupInfo Group(string name, params PrivilegedGroupMember[] users) => new() { Name = name, EffectiveUsers = users };

    private static PrivilegedGroupMember Admin(string name, int passwordDays = 30, bool enabled = true, bool service = false) =>
        new() { SamAccountName = name, Enabled = enabled, IsServiceAccount = service, PasswordLastSet = Now.AddDays(-passwordDays) };

    [Fact]
    public async Task Up_to_five_privileged_accounts_with_fresh_passwords_pass()
    {
        var groups = new[] { Group("Domain Admins", Admin("a"), Admin("b"), Admin("c")), Group("Enterprise Admins", Admin("a")), Group("Administrators", Admin("a"), Admin("d"), Admin("e")) };

        var result = await RunAsync(new PrivilegedAccountPopulationCheck(), new StubAdapter { Groups = groups });

        Assert.Equal(CheckOutcome.Pass, result.Outcome);
    }

    [Fact]
    public async Task More_than_five_accounts_warn_more_than_ten_fail_and_accounts_are_counted_once_across_groups()
    {
        Assert.Equal(CheckOutcome.Warning, (await RunAsync(new PrivilegedAccountPopulationCheck(), new StubAdapter
        {
            Groups = new[] { Group("Domain Admins", Enumerable.Range(1, 6).Select(i => Admin($"u{i}")).ToArray()) }
        })).Outcome);

        Assert.Equal(CheckOutcome.Fail, (await RunAsync(new PrivilegedAccountPopulationCheck(), new StubAdapter
        {
            Groups = new[] { Group("Domain Admins", Enumerable.Range(1, 11).Select(i => Admin($"u{i}")).ToArray()) }
        })).Outcome);

        var overlapping = new[]
        {
            Group("Domain Admins", Enumerable.Range(1, 4).Select(i => Admin($"u{i}")).ToArray()),
            Group("Enterprise Admins", Enumerable.Range(1, 4).Select(i => Admin($"u{i}")).ToArray()),
            Group("Schema Admins", Admin("u1"))
        };
        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new PrivilegedAccountPopulationCheck(), new StubAdapter { Groups = overlapping })).Outcome);
    }

    [Fact]
    public async Task Old_administrator_passwords_warn_but_disabled_and_service_accounts_are_left_to_other_checks()
    {
        var groups = new[]
        {
            Group("Domain Admins", Admin("old", passwordDays: 500), Admin("fresh"), Admin("service", passwordDays: 900, service: true), Admin("gone", passwordDays: 900, enabled: false))
        };

        var result = await RunAsync(new PrivilegedAccountPopulationCheck(), new StubAdapter { Groups = groups });

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.Single(result.FindingDetails);
        Assert.Contains("old", result.FindingDetails.Single());
    }

    // ---- AD-0317 ----

    private static UserAccountInfo User(string name, params string[] sidHistory) =>
        new(name, true, false, false, false, Now, sidHistory: sidHistory);

    [Fact]
    public async Task Privileged_sids_in_the_sid_history_of_users_and_computers_fail()
    {
        var result = await RunAsync(new PrivilegedSidHistoryCheck(), new StubAdapter
        {
            Users = new[]
            {
                User("sneaky", "S-1-5-21-9-9-9-512"),
                User("builtin", "S-1-5-32-544"),
                User("migrated", "S-1-5-21-9-9-9-1105"),
                User("plain")
            },
            Computers = new[] { new ComputerAccountInfo { Name = "SRV", SidHistory = new[] { DomainSid + "-519" } } }
        });

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Equal(3, result.AffectedCount);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("sneaky") && d.Contains("Domain Admins"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("builtin") && d.Contains("Administrators"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("SRV (computer)") && d.Contains("Enterprise Admins"));
        Assert.DoesNotContain(result.FindingDetails, d => d.StartsWith("migrated"));
    }

    [Fact]
    public async Task Ordinary_sid_history_entries_pass()
    {
        var result = await RunAsync(new PrivilegedSidHistoryCheck(), new StubAdapter
        {
            Users = new[] { User("a", "S-1-5-21-9-9-9-1105", "S-1-5-21-9-9-9-513"), User("b") },
            Computers = new[] { new ComputerAccountInfo { Name = "DC1" } }
        });

        Assert.Equal(CheckOutcome.Pass, result.Outcome);
    }

    [Theory]
    [InlineData("S-1-5-21-1-2-3-500", true)]
    [InlineData("S-1-5-21-1-2-3-502", true)]
    [InlineData("S-1-5-21-1-2-3-518", true)]
    [InlineData("S-1-5-21-1-2-3-513", false)]
    [InlineData("S-1-5-21-1-2-3-1000", false)]
    [InlineData("S-1-5-32-544", true)]
    [InlineData("S-1-5-32-545", false)]
    [InlineData("S-1-1-0", false)]
    public void Privileged_sids_are_recognised(string sid, bool expected)
    {
        Assert.Equal(expected, PrivilegedSids.TryDescribe(sid, out _));
    }

    // ---- AD-0312 ----

    private static DomainInfo Domain(bool enabled = true, int? logonDays = null, int? passwordDays = null, string name = "Administrator") => new()
    {
        HasData = true,
        AdministratorName = name,
        AdministratorEnabled = enabled,
        AdministratorLastLogon = logonDays is null ? null : Now.AddDays(-logonDays.Value),
        AdministratorPasswordLastSet = passwordDays is null ? null : Now.AddDays(-passwordDays.Value)
    };

    [Fact]
    public async Task The_built_in_administrator_warns_when_used_recently_or_neglected_and_passes_otherwise()
    {
        var used = await RunAsync(new BuiltinAdministratorUsageCheck(), new StubAdapter { Domain = Domain(logonDays: 5, passwordDays: 30) });
        Assert.Equal(CheckOutcome.Warning, used.Outcome);
        Assert.Contains(used.FindingDetails, d => d.Contains("logged on 5 days ago"));

        var neglected = await RunAsync(new BuiltinAdministratorUsageCheck(), new StubAdapter { Domain = Domain(logonDays: 200, passwordDays: 800, name: "Renamed") });
        Assert.Equal(CheckOutcome.Warning, neglected.Outcome);
        Assert.Contains(neglected.FindingDetails, d => d.Contains("Renamed") && d.Contains("800"));

        var fine = await RunAsync(new BuiltinAdministratorUsageCheck(), new StubAdapter { Domain = Domain(logonDays: 200, passwordDays: 100) });
        Assert.Equal(CheckOutcome.Pass, fine.Outcome);

        var disabled = await RunAsync(new BuiltinAdministratorUsageCheck(), new StubAdapter { Domain = Domain(enabled: false, logonDays: 1, passwordDays: 2000) });
        Assert.Equal(CheckOutcome.Pass, disabled.Outcome);
    }

    [Fact]
    public async Task The_built_in_administrator_check_needs_the_account_to_be_readable()
    {
        var result = await RunAsync(new BuiltinAdministratorUsageCheck(), new StubAdapter { Domain = new DomainInfo { HasData = true } });

        Assert.Equal(CheckOutcome.NotApplicable, result.Outcome);
    }

    // ---- AD-0319 ----

    [Theory]
    [InlineData(null, CheckOutcome.Pass)]
    [InlineData("0000002", CheckOutcome.Pass)]
    [InlineData("0000000000000000", CheckOutcome.Pass)]
    [InlineData("0000000000000001", CheckOutcome.Fail)]
    [InlineData("000000000000000F", CheckOutcome.Fail)]
    [InlineData("0000000000000000x", CheckOutcome.Pass)]
    public async Task The_admin_sd_exemption_mask_is_read_from_the_sixteenth_character(string? heuristics, CheckOutcome expected)
    {
        var result = await RunAsync(new AdminSdHolderExemptionCheck(), new StubAdapter { Domain = new DomainInfo { HasData = true, DsHeuristics = heuristics } });

        Assert.Equal(expected, result.Outcome);
    }

    [Fact]
    public async Task Every_set_bit_names_an_exempt_operator_group()
    {
        var result = await RunAsync(new AdminSdHolderExemptionCheck(), new StubAdapter { Domain = new DomainInfo { HasData = true, DsHeuristics = "000000000000000A" } });

        Assert.Equal(2, result.AffectedCount);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("Server Operators"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("Backup Operators"));
        Assert.DoesNotContain(result.FindingDetails, d => d.StartsWith("Account Operators"));
    }

    // ---- AD-0113 ----

    [Fact]
    public async Task Default_containers_warn_per_container_and_redirected_containers_pass()
    {
        var both = await RunAsync(new DefaultContainersCheck(), new StubAdapter
        {
            Domain = new DomainInfo { HasData = true, DefaultComputersContainer = "CN=Computers,DC=x,DC=y", DefaultUsersContainer = "CN=Users,DC=x,DC=y" }
        });
        Assert.Equal(CheckOutcome.Warning, both.Outcome);
        Assert.Equal(2, both.AffectedCount);

        var computersOnly = await RunAsync(new DefaultContainersCheck(), new StubAdapter
        {
            Domain = new DomainInfo { HasData = true, DefaultComputersContainer = "CN=Computers,DC=x,DC=y", DefaultUsersContainer = "OU=Staff,DC=x,DC=y" }
        });
        Assert.Equal(1, computersOnly.AffectedCount);

        var redirected = await RunAsync(new DefaultContainersCheck(), new StubAdapter
        {
            Domain = new DomainInfo { HasData = true, DefaultComputersContainer = "OU=New,DC=x,DC=y", DefaultUsersContainer = "OU=Staff,DC=x,DC=y" }
        });
        Assert.Equal(CheckOutcome.Pass, redirected.Outcome);

        var unknown = await RunAsync(new DefaultContainersCheck(), new StubAdapter { Domain = new DomainInfo { HasData = true } });
        Assert.Equal(CheckOutcome.NotApplicable, unknown.Outcome);
    }

    // ---- simulation ----

    [Fact]
    public async Task The_simulated_domain_triggers_the_hygiene_checks()
    {
        var adapter = new StubAdapter();

        Assert.Contains((await RunAsync(new StaleComputerAccountsCheck(), adapter)).Outcome, new[] { CheckOutcome.Warning, CheckOutcome.Fail });
        Assert.Equal(CheckOutcome.Fail, (await RunAsync(new DomainControllerAccountHygieneCheck(), adapter)).Outcome);
        Assert.Contains((await RunAsync(new PrivilegedAccountPopulationCheck(), adapter)).Outcome, new[] { CheckOutcome.Warning, CheckOutcome.Fail });
        Assert.Equal(CheckOutcome.Fail, (await RunAsync(new PrivilegedSidHistoryCheck(), adapter)).Outcome);
        Assert.Equal(CheckOutcome.Warning, (await RunAsync(new BuiltinAdministratorUsageCheck(), adapter)).Outcome);
        Assert.Equal(CheckOutcome.Fail, (await RunAsync(new AdminSdHolderExemptionCheck(), adapter)).Outcome);
        Assert.Equal(CheckOutcome.Warning, (await RunAsync(new DefaultContainersCheck(), adapter)).Outcome);
    }
}
