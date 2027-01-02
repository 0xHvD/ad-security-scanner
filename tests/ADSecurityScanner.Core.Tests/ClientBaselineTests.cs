using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>The Windows 11 client baseline: build detection, the container chain of a computer and the merge over OUs.</summary>
public class ClientBaselineTests
{
    private const string DomainDn = "DC=x,DC=y";
    private const string Lsa = @"system\currentcontrolset\control\lsa";

    private static ComputerAccountInfo Computer(string name, string ou, string build, string os = "Windows 11 Enterprise") => new()
    {
        Name = name, DistinguishedName = $"CN={name},{ou}", OperatingSystem = os, OperatingSystemVersion = build is null ? null : $"10.0 ({build})"
    };

    private static PolicySettingsSnapshot Policy(params (string Ou, PolicyValue[] Values)[] gpos)
    {
        var settings = new List<GpoPolicySettings>();
        var containers = new List<GpoContainer>();
        foreach (var (ou, values) in gpos)
        {
            var id = Guid.NewGuid();
            settings.Add(new GpoPolicySettings { Id = id, Name = "GPO " + ou, Values = values });
            containers.Add(new GpoContainer { DistinguishedName = ou, Links = new[] { new GpoLink(id) } });
        }

        return new PolicySettingsSnapshot
        {
            HasData = true, DomainDn = DomainDn, DomainControllersOuDn = "OU=Domain Controllers," + DomainDn, Gpos = settings, Containers = containers
        };
    }

    private static PolicyValue Dword(string key, string name, long value) => new() { Key = key, Name = name.ToLowerInvariant(), Number = value };

    private static BaselineBenchmark LmLevelBenchmark() => new("t", "Test benchmark", "Test", new[]
    {
        new BaselineSetting { Id = "T-LM", Title = "NTLM level", Group = BaselineGroup.Registry, Key = Lsa, Name = "LmCompatibilityLevel", Operator = "eq", Expected = System.Text.Json.JsonDocument.Parse("5").RootElement.Clone() }
    }, BaselineCatalog.WorkstationScope);

    [Theory]
    [InlineData("10.0 (22631)", 22631)]
    [InlineData("10.0 (26100)", 26100)]
    [InlineData("6.1 (7601)", 7601)]
    [InlineData("", null)]
    [InlineData(null, null)]
    public void The_build_is_read_from_the_operating_system_version(string? version, int? expected)
    {
        Assert.Equal(expected, ClientBaselineBuilder.BuildOf(new ComputerAccountInfo { Name = "x", OperatingSystemVersion = version }));
    }

    [Fact]
    public void Windows_11_is_recognised_by_name_or_by_a_build_from_22000_and_servers_are_not()
    {
        Assert.True(ClientBaselineBuilder.IsWindows11(Computer("a", "OU=A," + DomainDn, "22631")));
        Assert.True(ClientBaselineBuilder.IsWindows11(Computer("b", "OU=A," + DomainDn, "26100", os: "Windows 10 Enterprise")));   // an old schema labels Windows 11 as Windows 10
        Assert.False(ClientBaselineBuilder.IsWindows11(Computer("c", "OU=A," + DomainDn, "19045", os: "Windows 10 Enterprise")));
        Assert.False(ClientBaselineBuilder.IsWindows11(Computer("d", "OU=A," + DomainDn, "26100", os: "Windows Server 2025 Standard")));
        Assert.False(ClientBaselineBuilder.IsWindows11(Computer("e", "OU=A," + DomainDn, "22631") with { Enabled = false }));
    }

    [Fact]
    public void The_container_chain_runs_from_the_domain_root_to_the_computer_ou()
    {
        var policy = Policy();

        Assert.Equal(new[] { DomainDn, "OU=B," + DomainDn, "OU=A,OU=B," + DomainDn }, policy.ChainTo("OU=A,OU=B," + DomainDn));
        Assert.Equal(new[] { DomainDn }, policy.ChainTo(DomainDn));
        Assert.Equal(new[] { DomainDn }, policy.ChainTo(string.Empty));
    }

    [Fact]
    public void Every_build_with_computers_gets_its_own_report_and_other_builds_get_none()
    {
        var computers = new[]
        {
            Computer("a", "OU=Clients," + DomainDn, "22621"), Computer("b", "OU=Clients," + DomainDn, "22631"), Computer("c", "OU=Clients," + DomainDn, "26100"),
            Computer("d", "OU=Clients," + DomainDn, "26200"), Computer("e", "OU=Clients," + DomainDn, "22000"), Computer("f", "OU=Clients," + DomainDn, "22631")
        };

        var reports = ClientBaselineBuilder.Build(LmLevelBenchmark(), Policy(), new DomainInfo(), computers);

        Assert.Equal(new[] { "Windows 11 25H2", "Windows 11 24H2", "Windows 11 23H2", "Windows 11 22H2" }, reports.Select(r => r.Label));
        Assert.Equal(2, reports.Single(r => r.Label.EndsWith("23H2")).Targets.Sum(t => t.ComputerCount));
        Assert.Equal(5, reports.Sum(r => r.Targets.Sum(t => t.ComputerCount)));   // not build 22000
    }

    [Fact]
    public void A_setting_is_only_compliant_when_it_is_compliant_in_every_ou()
    {
        var policy = Policy(("OU=Good," + DomainDn, new[] { Dword(Lsa, "LmCompatibilityLevel", 5) }), ("OU=Bad," + DomainDn, new[] { Dword(Lsa, "LmCompatibilityLevel", 2) }));
        var computers = new[] { Computer("a", "OU=Good," + DomainDn, "26100"), Computer("b", "OU=Bad," + DomainDn, "26100"), Computer("c", "OU=Bad," + DomainDn, "26100") };

        var report = Assert.Single(ClientBaselineBuilder.Build(LmLevelBenchmark(), policy, new DomainInfo(), computers));
        var result = Assert.Single(report.Results);

        Assert.Equal(BaselineStatus.Deviates, result.Status);
        Assert.Contains("1 of 2 OUs", result.Actual);
        Assert.Contains("Bad", result.Actual);
        Assert.Equal(2, report.Targets.Count);
        Assert.Equal(3, report.Targets.Sum(t => t.ComputerCount));
    }

    [Fact]
    public void A_policy_linked_to_the_ou_applies_to_its_computers_and_a_policy_of_another_ou_does_not()
    {
        var policy = Policy(("OU=Other," + DomainDn, new[] { Dword(Lsa, "LmCompatibilityLevel", 5) }));
        var computers = new[] { Computer("a", "OU=Clients," + DomainDn, "26100") };

        var result = Assert.Single(Assert.Single(ClientBaselineBuilder.Build(LmLevelBenchmark(), policy, new DomainInfo(), computers)).Results);

        Assert.Equal(BaselineStatus.NotConfigured, result.Status);
    }

    [Fact]
    public void The_windows_11_catalog_is_a_workstation_catalog_without_domain_controller_only_entries()
    {
        var catalog = BaselineCatalog.CisWindows11;

        Assert.Equal(BaselineCatalog.WorkstationScope, catalog.Scope);
        Assert.True(catalog.Settings.Count > 550);
        Assert.DoesNotContain(catalog.Settings, s => s.Applicable && s.Hive.Equals("User", StringComparison.OrdinalIgnoreCase));
        Assert.All(catalog.Settings, s => Assert.StartsWith("CISW11-", s.Id));
    }
}
