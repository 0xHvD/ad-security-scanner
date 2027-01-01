using ADSecurityScanner.Core.Adapters;
using ADSecurityScanner.Core.Checks.GroupPolicy;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;
using ADSecurityScanner.Core.Reporting;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>Which GPOs reach which computers, in which order, and where policy is missing.</summary>
public class GpoCoverageTests
{
    private const string DomainDn = "DC=lab,DC=local";
    private const string Sid = "S-1-5-21-1-2-3";
    private static readonly string Clients = "OU=Clients," + DomainDn;
    private static readonly string Blocking = "OU=Legacy,OU=Clients," + DomainDn;
    private static readonly string DcOu = "OU=Domain Controllers," + DomainDn;

    private static Guid Id(int n) => new($"00000000-0000-0000-0000-{n:D12}");

    private static GroupPolicyObject Gpo(int n, params GpoPermissionEntry[] extra) =>
        new(Id(n), $"GPO{n}", AdministrativeTier.Unknown, Array.Empty<string>(),
            new[] { new GpoPermissionEntry("Domain Admins", GpoPermissionType.EditSettings) { PrincipalSid = Sid + "-512" } }.Concat(extra.Length > 0 ? extra : DefaultApply).ToArray(),
            Array.Empty<GpoPermissionEntry>(), Array.Empty<LocalGroupPolicyAction>());

    private static readonly GpoPermissionEntry[] DefaultApply =
    {
        new("Authenticated Users", GpoPermissionType.Read) { PrincipalSid = "S-1-5-11" },
        new("Authenticated Users", GpoPermissionType.Apply) { PrincipalSid = "S-1-5-11" }
    };

    private static GpoContainer Container(string dn, bool blocks = false, params GpoLink[] links) =>
        new() { DistinguishedName = dn, BlocksInheritance = blocks, Links = links };

    private static PolicySettingsSnapshot Policy(IEnumerable<GpoPolicySettings> gpos, params GpoContainer[] containers) => new()
    {
        HasData = true, DomainDn = DomainDn, DomainControllersOuDn = DcOu, Gpos = gpos.ToList(), Containers = containers
    };

    private static GpoPolicySettings Settings(int n, bool computerOn = true) => new() { Id = Id(n), Name = $"GPO{n}", ComputerConfigurationEnabled = computerOn };

    private static ComputerAccountInfo Pc(string name, string container, string os = "Windows Server 2022 Standard") => new()
    {
        Name = name, DistinguishedName = $"CN={name},{container}", OperatingSystem = os, LastLogon = DateTimeOffset.UtcNow.AddDays(-1), PrimaryGroupId = 515
    };

    private static readonly DomainInfo Domain = new() { HasData = true, DomainName = "lab.local" };

    private static GpoCoverage Build(IEnumerable<ComputerAccountInfo> computers, IEnumerable<GroupPolicyObject> gpos, PolicySettingsSnapshot policy, GpoFilterMembership? membership = null) =>
        GpoCoverageBuilder.Build(computers.ToList(), gpos.ToList(), policy, membership ?? new GpoFilterMembership { HasData = true }, Domain);

    private static IReadOnlyList<string> Applying(SystemGroup group) => group.Applying.Select(g => g.Name).ToList();

    [Fact]
    public void The_gpo_processed_last_wins_and_an_enforced_gpo_beats_every_non_enforced_one()
    {
        var policy = Policy(new[] { Settings(1), Settings(2), Settings(3), Settings(4) },
            Container(DomainDn, false, new GpoLink(Id(1)), new GpoLink(Id(4), Enforced: true)),
            Container(Clients, false, new GpoLink(Id(2)), new GpoLink(Id(3))));

        var group = Assert.Single(Build(new[] { Pc("WS1", Clients) }, new[] { Gpo(1), Gpo(2), Gpo(3), Gpo(4) }, policy).Groups);

        // domain (GPO1), OU in link order (GPO2, GPO3), the enforced domain GPO4 last: the last one processed wins
        Assert.Equal(new[] { "GPO4", "GPO3", "GPO2", "GPO1" }, Applying(group));
        Assert.Equal(new[] { 1, 2, 3, 4 }, group.Applying.Select(g => g.Precedence));
        Assert.True(group.Gpos[0].Enforced);
    }

    [Fact]
    public void An_ou_that_blocks_inheritance_drops_the_non_enforced_gpos_above_it_but_not_the_enforced_ones()
    {
        var policy = Policy(new[] { Settings(1), Settings(2), Settings(3) },
            Container(DomainDn, false, new GpoLink(Id(1)), new GpoLink(Id(2), Enforced: true)),
            Container(Clients, false, new GpoLink(Id(3))),
            Container(Blocking, blocks: true));

        var group = Assert.Single(Build(new[] { Pc("OLD1", Blocking) }, new[] { Gpo(1), Gpo(2), Gpo(3) }, policy).Groups);

        Assert.Equal(new[] { "GPO2" }, Applying(group));
        Assert.True(group.InheritanceBlocked);
        Assert.Equal(new[] { "GPO1", "GPO3" }, group.Gpos.Where(g => g.Reach == GpoReach.NotApplied).Select(g => g.Name).Order());
        Assert.All(group.Gpos.Where(g => g.Reach == GpoReach.NotApplied), g => Assert.StartsWith("inheritance is blocked at Clients/Legacy", g.Reason));
        Assert.Contains(group.Gaps, g => g.Code == "blocked" && g.Text.Contains("GPO1, GPO3"));
    }

    [Fact]
    public void A_disabled_link_a_missing_gpo_and_a_disabled_computer_configuration_do_not_apply_and_say_why()
    {
        var policy = Policy(new[] { Settings(1), Settings(2, computerOn: false), Settings(3) },
            Container(DomainDn, false, new GpoLink(Id(1)), new GpoLink(Id(2)), new GpoLink(Id(3), Enabled: false), new GpoLink(Id(9))));

        var group = Assert.Single(Build(new[] { Pc("WS1", Clients) }, new[] { Gpo(1), Gpo(2), Gpo(3) }, policy).Groups);

        Assert.Equal(new[] { "GPO1" }, Applying(group));
        string Reason(string name) => group.Gpos.Single(g => g.Name == name).Reason;
        Assert.Equal("its computer configuration is disabled", Reason("GPO2"));
        Assert.Equal("the link is disabled", Reason("GPO3"));
        Assert.Contains("broken link", group.Gpos.Single(g => g.GpoId == Id(9)).Reason);
        Assert.Contains(group.Gaps, g => g.Code == "broken-link");
        Assert.Contains(group.Gaps, g => g.Code == "computer-config-off");
    }

    [Fact]
    public void A_computer_in_the_default_container_gets_only_the_gpos_of_the_domain_and_a_system_without_any_gpo_is_critical()
    {
        var policy = Policy(new[] { Settings(1), Settings(2) },
            Container(DomainDn, false, new GpoLink(Id(1))),
            Container(Clients, false, new GpoLink(Id(2))));
        var coverage = Build(new[] { Pc("DEF1", "CN=Computers," + DomainDn), Pc("WS1", Clients) }, new[] { Gpo(1), Gpo(2) }, policy);

        var def = coverage.Groups.Single(g => g.DefaultContainer);
        Assert.Equal(new[] { "GPO1" }, Applying(def));
        Assert.Contains(def.Gaps, g => g.Code == "default-container" && g.Level == GpoIssueLevel.Warning);
        Assert.DoesNotContain(coverage.Groups.Single(g => !g.DefaultContainer).Gaps, g => g.Code is "default-container" or "no-ou-policy");

        var none = Build(new[] { Pc("LONELY", Clients) }, new[] { Gpo(1) }, Policy(new[] { Settings(1) }));
        Assert.Contains(Assert.Single(none.Groups).Gaps, g => g.Code == "no-gpo" && g.Level == GpoIssueLevel.Fail);
    }

    [Fact]
    public void A_system_below_the_domain_only_gets_a_gap_when_no_gpo_that_applies_is_linked_below_the_domain()
    {
        var policy = Policy(new[] { Settings(1) }, Container(DomainDn, false, new GpoLink(Id(1))));

        var group = Assert.Single(Build(new[] { Pc("WS1", Clients) }, new[] { Gpo(1) }, policy).Groups);

        Assert.Contains(group.Gaps, g => g.Code == "no-ou-policy");
    }

    private static GpoPermissionEntry Apply(string name, string sid) => new(name, GpoPermissionType.Apply) { PrincipalSid = sid };

    [Fact]
    public void Security_filtering_decides_per_computer_from_the_members_of_the_filter_group()
    {
        var filter = Sid + "-1300";
        var gpo = Gpo(1, new GpoPermissionEntry("Authenticated Users", GpoPermissionType.Read) { PrincipalSid = "S-1-5-11" }, Apply("Filter group", filter));
        var policy = Policy(new[] { Settings(1) }, Container(Clients, false, new GpoLink(Id(1))));
        var inGroup = Pc("IN", Clients);
        var outside = Pc("OUT", Clients);
        var membership = new GpoFilterMembership
        {
            HasData = true,
            ComputersByGroup = new Dictionary<string, IReadOnlyList<string>> { [filter] = new[] { inGroup.DistinguishedName! } }
        };

        var coverage = Build(new[] { inGroup, outside }, new[] { gpo }, policy, membership);

        Assert.Equal(2, coverage.Groups.Count);   // the same OU, two different results
        Assert.Equal(new[] { "GPO1" }, Applying(coverage.Groups.Single(g => g.Computers.Contains("IN"))));
        var filtered = coverage.Groups.Single(g => g.Computers.Contains("OUT"));
        Assert.Empty(Applying(filtered));
        Assert.Equal("security filter: the computer is not in Filter group", filtered.Gpos[0].Reason);
        Assert.Contains(filtered.Gaps, g => g.Code == "filtered-out");
        var row = coverage.Gpos.Single();
        Assert.Equal((1, 1), (row.Reached, row.NotReached));
    }

    [Fact]
    public void Without_group_membership_a_filtered_gpo_is_conditional_not_wrongly_missing()
    {
        var filter = Sid + "-1300";
        var gpo = Gpo(1, new GpoPermissionEntry("Authenticated Users", GpoPermissionType.Read) { PrincipalSid = "S-1-5-11" }, Apply("Filter group", filter));
        var policy = Policy(new[] { Settings(1) }, Container(Clients, false, new GpoLink(Id(1))));

        var coverage = Build(new[] { Pc("PC", Clients) }, new[] { gpo }, policy, new GpoFilterMembership { HasData = false });

        var entry = Assert.Single(Assert.Single(coverage.Groups).Gpos);
        Assert.Equal(GpoReach.Conditional, entry.Reach);
        Assert.Contains("could not be resolved", entry.Reason);
        Assert.False(coverage.FilterMembershipKnown);
        Assert.Equal(1, coverage.Gpos.Single().Conditional);
    }

    [Fact]
    public void A_filter_that_names_the_computer_the_primary_group_or_the_domain_controllers_applies_without_a_membership_query()
    {
        var policy = Policy(new[] { Settings(1), Settings(2), Settings(3) }, Container(Clients, false, new GpoLink(Id(1)), new GpoLink(Id(2)), new GpoLink(Id(3))));
        var self = Pc("SELF", Clients) with { Sid = Sid + "-2001" };
        var gpos = new[]
        {
            Gpo(1, Apply("SELF", Sid + "-2001")),                    // the computer itself
            Gpo(2, Apply("Domain Computers", Sid + "-515")),         // the primary group
            Gpo(3, Apply("Domain Controllers", Sid + "-516"))        // not this computer
        };

        var group = Assert.Single(Build(new[] { self }, gpos, policy).Groups);

        Assert.Equal(new[] { "GPO1", "GPO2" }.Order(), Applying(group).Order());
        Assert.Equal("security filter: the computer is not in Domain Controllers", group.Gpos.Single(g => g.Name == "GPO3").Reason);
    }

    [Fact]
    public void A_wmi_filter_makes_a_gpo_conditional_and_a_gpo_that_nobody_may_apply_reaches_nobody()
    {
        var withWmi = Gpo(1) with { WmiFilter = "Windows 11 only" };
        var nobody = Gpo(2, new GpoPermissionEntry("Authenticated Users", GpoPermissionType.Read) { PrincipalSid = "S-1-5-11" });
        var policy = Policy(new[] { Settings(1), Settings(2) }, Container(Clients, false, new GpoLink(Id(1)), new GpoLink(Id(2))));

        var group = Assert.Single(Build(new[] { Pc("PC", Clients) }, new[] { withWmi, nobody }, policy).Groups);

        var wmi = group.Gpos.Single(g => g.Name == "GPO1");
        Assert.Equal(GpoReach.Conditional, wmi.Reach);
        Assert.Contains("WMI filter \"Windows 11 only\"", wmi.Reason);
        Assert.Equal("no principal holds the right to apply it", group.Gpos.Single(g => g.Name == "GPO2").Reason);
    }

    [Fact]
    public void Computers_with_the_same_result_are_one_group_and_accounts_that_are_not_systems_are_left_out()
    {
        var policy = Policy(new[] { Settings(1) }, Container(Clients, false, new GpoLink(Id(1))));
        var computers = new[]
        {
            Pc("B", Clients), Pc("A", Clients),
            new ComputerAccountInfo { Name = "AZUREADSSOACC", DistinguishedName = "CN=AZUREADSSOACC,CN=Computers," + DomainDn },
            Pc("OFF", Clients) with { Enabled = false }
        };

        var coverage = Build(computers, new[] { Gpo(1) }, policy);

        Assert.Equal(2, coverage.ComputersAssessed);
        Assert.Equal(new[] { "AZUREADSSOACC" }, coverage.IgnoredAccounts);
        Assert.Equal(new[] { "A", "B" }, Assert.Single(coverage.Groups).Computers);
    }

    [Fact]
    public void The_baseline_coverage_counts_only_the_gpos_that_reach_the_group()
    {
        var baseline = new CompliantBaselinePolicy(BaselineCatalog.Cis);
        var servers = "OU=Servers," + DomainDn;
        var others = "OU=Others," + DomainDn;
        var seed = Policy(Array.Empty<GpoPolicySettings>(), Container(servers), Container(others));
        var policy = baseline.Apply(seed, "OU=Workstations," + DomainDn, servers);
        var members = new[] { Pc("COVERED", servers), Pc("BARE", others) };

        var coverage = Build(members, Array.Empty<GroupPolicyObject>(), policy);

        var covered = coverage.Groups.Single(g => g.Computers.Contains("COVERED"));
        var bare = coverage.Groups.Single(g => g.Computers.Contains("BARE"));
        Assert.Equal("Member servers", covered.Kind);
        Assert.True(covered.BaselineTotal > 300);
        Assert.True(covered.BaselineConfigured * 100 / covered.BaselineTotal >= 80, $"{covered.BaselineConfigured} of {covered.BaselineTotal}");
        Assert.DoesNotContain(covered.Gaps, g => g.Code.StartsWith("baseline", StringComparison.Ordinal));
        // the account policy of the domain reaches the other OU as well, but the baseline itself does not
        Assert.True(bare.BaselineConfigured * 100 / bare.BaselineTotal < 20);
        Assert.Contains(bare.Gaps, g => g.Code is "baseline-low" or "baseline-none");

        // the same baseline GPO, filtered to a group that the server is not in, configures nothing for it
        var filtered = new GroupPolicyObject(baseline_Id(), "Baseline: domain controllers", AdministrativeTier.Unknown, Array.Empty<string>(),
            new[] { new GpoPermissionEntry("Filter", GpoPermissionType.Apply) { PrincipalSid = Sid + "-1400" } },
            Array.Empty<GpoPermissionEntry>(), Array.Empty<LocalGroupPolicyAction>());
        var withFilter = Build(new[] { Pc("COVERED", servers) }, new[] { filtered }, policy, new GpoFilterMembership { HasData = true, ComputersByGroup = new Dictionary<string, IReadOnlyList<string>> { [Sid + "-1400"] = Array.Empty<string>() } });
        var group = Assert.Single(withFilter.Groups);
        Assert.True(group.BaselineConfigured * 100 / group.BaselineTotal < 20);
        Assert.Contains(group.Gaps, g => g.Code == "filtered-out");

        static Guid baseline_Id() => CompliantBaselinePolicy.DomainControllersGpoId;
    }

    [Fact]
    public void Domain_controllers_windows_11_and_other_clients_are_judged_against_their_own_baseline_or_none()
    {
        var policy = Policy(new[] { Settings(1) }, Container(DomainDn, false, new GpoLink(Id(1))), Container(DcOu));
        var computers = new[]
        {
            Pc("DC", DcOu) with { IsDomainController = true, PrimaryGroupId = 516 },
            Pc("W11", Clients, "Windows 11 Enterprise"),
            Pc("W7", Clients, "Windows 7 Professional")
        };

        var coverage = Build(computers, new[] { Gpo(1) }, policy);

        Assert.NotEmpty(coverage.Groups.Single(g => g.Kind == "Domain controllers").Baseline);
        Assert.Contains("Windows 11", coverage.Groups.Single(g => g.Kind == "Windows 11 computers").Baseline);
        var other = coverage.Groups.Single(g => g.Kind == "Other computers");
        Assert.Equal((string.Empty, 0), (other.Baseline, other.BaselineTotal));
        Assert.DoesNotContain(other.Gaps, g => g.Code.StartsWith("baseline", StringComparison.Ordinal));
    }

    [Fact]
    public void Links_that_cannot_be_read_give_no_coverage_instead_of_a_result_for_every_system()
    {
        var coverage = GpoCoverageBuilder.Build(new[] { Pc("PC", Clients) }, Array.Empty<GroupPolicyObject>(), new PolicySettingsSnapshot { HasData = false }, new GpoFilterMembership(), Domain);

        Assert.False(coverage.HasData);
        Assert.Empty(coverage.Groups);
    }

    // ---- the simulation, the check and the page ----

    private static async Task<AssessmentReport> RunAsync(params string[] args)
    {
        var context = AssessmentContext.FromCommandLine(new[] { "--simulate" }.Concat(args).ToArray());
        return await new AssessmentEngine(CheckRegistry.CreateDefaultChecks(), new ActiveDirectoryAdapterFactory()).RunAsync(context);
    }

    private sealed class NoPolicyAdapter : ForwardingAdapter
    {
        public override Task<PolicySettingsSnapshot> GetPolicySettingsAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(new PolicySettingsSnapshot { HasData = false });
    }
}
