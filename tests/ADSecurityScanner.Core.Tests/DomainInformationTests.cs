using System.Text.Json;
using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Adapters;
using ADSecurityScanner.Core.Models;
using ADSecurityScanner.Core.Reporting;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

public sealed class DomainInformationTests
{
    private sealed class ServicesAdapter(DomainServicesInfo services) : ForwardingAdapter
    {
        public override Task<DomainServicesInfo> GetDomainServicesAsync(CancellationToken cancellationToken = default) => Task.FromResult(services);
    }

    private static async Task<JsonElement> Build(IActiveDirectoryAdapter adapter, bool anonymize = false)
    {
        using var scope = ADSecurityScanner.Core.Localization.Loc.Use("en");
        return JsonSerializer.SerializeToElement((await DomainInformation.BuildAsync(adapter)).ToFindings(anonymize));
    }

    private static JsonElement Tab(JsonElement information, string id) => information.GetProperty("tabs").EnumerateArray().Single(t => t.GetProperty("Id").GetString() == id);

    [Fact]
    public async Task Tabs_have_data_and_a_service_that_was_not_found_is_grey()
    {
        var information = await Build(new SimulationActiveDirectoryAdapter(null));
        foreach (var id in new[] { "domain", "forest", "trusts", "controllers", "backup", "dns", "dhcp", "adcs", "entra", "adfs", "exchange", "sccm", "wsus" })
        {
            Assert.True(Tab(information, id).GetProperty("Available").GetBoolean(), id);
        }

        Assert.False(Tab(information, "wef").GetProperty("Available").GetBoolean());
        Assert.Contains("SRV-SYNC01", Tab(information, "entra").GetRawText());
    }

    [Theory]
    [InlineData(null)]
    [InlineData("demo-seed.json")]
    public async Task Entra_accounts_match_the_accounts_that_the_checks_read(string? seed)
    {
        var adapter = new SimulationActiveDirectoryAdapter(seed is null ? null : TestData.Path(seed));
        var services = await adapter.GetDomainServicesAsync();
        var account = (await adapter.GetComputerAccountsAsync()).Single(c => c.Name == "AZUREADSSOACC");
        Assert.Equal(account.PasswordLastSet, services.EntraObjects.Single(o => o.Name == "AZUREADSSOACC$").PasswordLastSet);
        Assert.Equal((await adapter.GetUserAccountsAsync()).Count(u => u.SamAccountName.StartsWith("MSOL_")), services.EntraObjects.Count(o => o.Name.StartsWith("MSOL_")));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("demo-seed.json")]
    public async Task Every_server_on_the_page_has_a_computer_account(string? seed)
    {
        var adapter = new SimulationActiveDirectoryAdapter(seed is null ? null : TestData.Path(seed));
        var services = await adapter.GetDomainServicesAsync();
        var computers = (await adapter.GetComputerAccountsAsync()).Select(c => c.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var hosts = services.DhcpServers.Concat(services.ExchangeServers).Concat(services.ManagementPoints).Select(s => s.Name)
            .Concat((await adapter.GetCertificateServicesAsync()).Authorities.Select(a => a.DnsHostName!)).Append("SRV-SYNC01").ToList();

        Assert.True(hosts.Count >= 6);
        Assert.All(hosts, h => Assert.Contains(h.Split('.')[0], computers));
    }

    [Fact]
    public async Task Without_entra_accounts_the_tab_is_grey() =>
        Assert.False(Tab(await Build(new SimulationActiveDirectoryAdapter(TestData.TemplateSeed("clean-seed.json"))), "entra").GetProperty("Available").GetBoolean());

    [Fact]
    public async Task Not_found_and_not_readable_are_different()
    {
        var information = await Build(new ServicesAdapter(new DomainServicesInfo { Unreadable = new[] { DomainServicesInfo.DhcpPart } }));
        Assert.Equal("not readable", Tab(information, "dhcp").GetProperty("Note").GetString());
        Assert.Equal("not found", Tab(information, "exchange").GetProperty("Note").GetString());
    }

    [Fact]
    public async Task Anonymized_information_has_no_names()
    {
        var text = (await Build(new SimulationActiveDirectoryAdapter(null), anonymize: true)).GetRawText();
        foreach (var name in new[] { "lab.local", "LAB", "MSOL_", "EX01", "SRV-SYNC01", "onmicrosoft", "S-1-5-21", "DC01" })
        {
            Assert.DoesNotContain(name, text, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Passive_mode_does_not_ask_the_domain_controllers()
    {
        Assert.Contains("KB5000001", Tab(await Build(new SimulationActiveDirectoryAdapter(null)), "controllers").GetRawText());
        var passive = Tab(await Build(new PassiveActiveDirectoryAdapter(new SimulationActiveDirectoryAdapter(null))), "controllers").GetRawText();
        Assert.Contains("not queried", passive);
        Assert.DoesNotContain("KB5000001", passive);
    }

    [Fact]
    public void The_latest_day_with_all_its_updates_counts()
    {
        // 01DC4A6E8D5C0000 is a file time of 2025, older than the other entries
        var (day, ids) = DomainControllerMaintenance.LatestUpdates(new (string?, string?)[]
            { ("KB1", "9/10/2026"), ("KB3", "12/9/2026"), ("KB2", "12/9/2026"), ("KB4", "01DC4A6E8D5C0000"), ("KB5", ""), (null, "12/31/2026") });
        Assert.Equal(new DateOnly(2026, 12, 9), day);
        Assert.Equal(new[] { "KB2", "KB3" }, ids);
        Assert.Null(DomainControllerMaintenance.LatestUpdates(new (string?, string?)[] { ("KB5", null) }).Day);
    }

    [Theory]
    [InlineData("Version 15.2 (Build 31748.10)", "Exchange Server 2019", "15.2.1748.10")]
    [InlineData("Version 15.2 (Build 32562.17)", "Exchange Server SE", "15.2.2562.17")]
    [InlineData("Version 15.1 (Build 32507.6)", "Exchange Server 2016", "15.1.2507.6")]
    [InlineData(null, "–", "–")]
    public void Exchange_versions_are_named(string? serial, string product, string build) => Assert.Equal((product, build), DomainInformation.ExchangeProduct(serial));
}
