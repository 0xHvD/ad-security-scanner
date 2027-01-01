using System.Text.Json;
using ADSecurityScanner.Core.Adapters;
using ADSecurityScanner.Core.Cli;
using ADSecurityScanner.Core.Reporting;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>The lists of all user and computer accounts in the findings file and in the dashboard.</summary>
public class AccountInventoryTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "adss-accounts-" + Guid.NewGuid().ToString("N"));

    public AccountInventoryTests() => Directory.CreateDirectory(_folder);

    public void Dispose()
    {
        try { Directory.Delete(_folder, true); } catch (IOException) { }
    }

    private async Task<JsonElement> RunAsync(params string[] args)
    {
        await new ScanRunner().RunAsync(new[] { "--simulate", "--output", Path.Combine(_folder, "run.json") }.Concat(args).ToArray());
        return JsonDocument.Parse(File.ReadAllText(Path.Combine(_folder, "run.json"))).RootElement;
    }

    [Fact]
    public async Task Every_account_is_listed_and_only_enabled_accounts_have_risk_marks()
    {
        var adapter = new SimulationActiveDirectoryAdapter(null);
        var inventory = await AccountInventory.BuildAsync(adapter);

        Assert.Equal((await adapter.GetUserAccountsAsync()).Count, inventory.Users.Count);
        Assert.Equal((await adapter.GetComputerAccountsAsync()).Count, inventory.Computers.Count);
        Assert.True(inventory.UsersComplete && inventory.ComputersComplete);
        Assert.All(inventory.Users.Where(u => !u.Enabled), u => Assert.All(u.Flags, f => Assert.Contains(f, new[] { "disabled", "unconstrainedDelegationDisabled", "badPrimaryGroup", "accessDenied" })));
        Assert.DoesNotContain(inventory.Users.Concat(inventory.Computers), a => a.Enabled && a.Flags.Contains("disabled"));
    }

    [Fact]
    public async Task Every_account_is_enabled_disabled_or_not_readable_and_every_enabled_one_active_or_inactive()
    {
        var inventory = await AccountInventory.BuildAsync(new SimulationActiveDirectoryAdapter(null));
        var accounts = inventory.Users.Concat(inventory.Computers).ToList();

        Assert.All(accounts, c => Assert.Single(c.Flags, f => f is "enabled" or "disabled" or "accessDenied"));
        Assert.All(accounts.Where(c => c.Enabled), c => Assert.Single(c.Flags, f => f is "active" or "inactive"));
        Assert.DoesNotContain(accounts, c => !c.Enabled && (c.Flags.Contains("active") || c.Flags.Contains("inactive") || c.Flags.Contains("unconstrainedDelegation")));
    }

    [Fact]
    public async Task A_group_has_the_users_of_its_nested_groups_and_every_attribute_of_a_member()
    {
        var run = await RunAsync("--language", "en", "--no-report", "--data-seed", TestData.Path("demo-seed.json"));
        var groups = run.GetProperty("scannerData").GetProperty("accounts").GetProperty("privilegedGroups").GetProperty("groups").EnumerateArray().ToList();
        string[] Members(string group) => groups.Single(g => g.GetProperty("name").GetString() == group).GetProperty("members").EnumerateArray().Select(m => m.GetProperty("name").GetString()!).ToArray();

        Assert.Equal(new[] { "adm.weber", "Administrator", "svc_backup" }, Members("Domain Admins"));
        Assert.Equal(new[] { "adm.alice", "adm.weber", "Administrator", "svc_backup" }, Members("Administrators"));
        Assert.Empty(Members("Schema Admins"));

        var member = groups.Single(g => g.GetProperty("name").GetString() == "Domain Admins").GetProperty("members").EnumerateArray().Last();
        Assert.Equal(
            new[] { "name", "enabled", "active", "passwordNeverExpires", "lockedOut", "smartCardRequired", "serviceAccount", "cannotBeDelegated", "created", "lastLogon", "passwordLastSet", "protectedUser", "distinguishedName" },
            member.EnumerateObject().Select(p => p.Name));
        Assert.True(member.GetProperty("serviceAccount").GetBoolean() && member.GetProperty("passwordNeverExpires").GetBoolean());
    }

    [Fact]
    public async Task Service_accounts_are_recognized_by_kind_spn_and_name()
    {
        var run = await RunAsync("--language", "en", "--no-report", "--data-seed", TestData.Path("demo-seed.json"));
        var accounts = run.GetProperty("scannerData").GetProperty("accounts").GetProperty("serviceAccounts").GetProperty("accounts").EnumerateArray().ToList();

        Assert.Equal(new[] { "gmsa_web$: Managed service account", "MSOL_4f2a91c3: Name", "scan.copier: Name", "svc_app: SPN", "svc_backup: SPN", "svc_sql: SPN" },
            accounts.Select(a => $"{a.GetProperty("name").GetString()}: {a.GetProperty("recognizedBy").GetString()}"));
        var backup = accounts.Single(a => a.GetProperty("name").GetString() == "svc_backup");
        Assert.True(backup.GetProperty("privileged").GetBoolean());
        Assert.Contains("Domain Admins", backup.GetProperty("privilegedGroups").EnumerateArray().Select(g => g.GetString()));
    }

    [Theory]
    [InlineData("users", "inactive")]
    [InlineData("users", "passwordNotRequired")]
    [InlineData("users", "passwordHint")]
    [InlineData("users", "passwordNeverExpires")]
    [InlineData("users", "noPreAuthentication")]
    [InlineData("users", "unconstrainedDelegation")]
    [InlineData("computers", "passwordNotRequired")]
    [InlineData("computers", "unsupportedSystem")]
    public async Task A_mark_counts_what_its_finding_counts(string list, string key)
    {
        var run = await RunAsync("--language", "en", "--no-report");
        var mark = run.GetProperty("scannerData").GetProperty("accounts").GetProperty(list).GetProperty("flags").EnumerateArray().Single(f => f.GetProperty("key").GetString() == key);
        var item = run.GetProperty("items").EnumerateArray().Single(i => i.GetProperty("id").GetString() == mark.GetProperty("checkId").GetString());

        Assert.True(mark.GetProperty("count").GetInt32() > 0);
        Assert.Equal(item.GetProperty("check").GetProperty("affectedCount").GetInt32(), mark.GetProperty("count").GetInt32());
    }

    [Fact]
    public async Task The_dashboard_and_the_markdown_have_both_lists_in_the_language_of_the_file()
    {
        await RunAsync("--language", "de");

        var html = File.ReadAllText(Path.Combine(_folder, "run.html"));
        Assert.Contains("\"navUsers\":\"Benutzerkonten\"", html);
        Assert.Contains("\"label\":\"Kennwort möglicherweise leer\"", html);
        Assert.Contains("\n## accounts\n", File.ReadAllText(Path.Combine(_folder, "run.md")).ReplaceLineEndings("\n"));
    }

    [Fact]
    public async Task The_lists_hold_pseudonyms_in_an_anonymous_run_and_the_marks_stay()
    {
        var names = (await new SimulationActiveDirectoryAdapter(null).GetComputerAccountsAsync()).Where(c => !c.IsReplicationConflict).Select(c => c.Name).ToList();
        var accounts = (await RunAsync("--language", "en", "--no-report", "--anonymize")).GetProperty("scannerData").GetProperty("accounts");

        Assert.Empty(accounts.GetProperty("computers").GetProperty("accounts").EnumerateArray().Select(a => a.GetProperty("name").GetString()!).Intersect(names));
        foreach (var list in new[] { "users", "computers" })
        {
            var keys = accounts.GetProperty(list).GetProperty("flags").EnumerateArray().Select(f => f.GetProperty("key").GetString()).ToHashSet();
            Assert.All(accounts.GetProperty(list).GetProperty("accounts").EnumerateArray().SelectMany(a => a.GetProperty("flags").EnumerateArray()), f => Assert.Contains(f.GetString(), keys));
        }
    }
}
