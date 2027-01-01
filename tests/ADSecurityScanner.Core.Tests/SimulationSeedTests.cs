using ADSecurityScanner.Core.Adapters;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

public class SimulationSeedTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "adsecscan-seed-" + Guid.NewGuid().ToString("N"));

    public SimulationSeedTests() => Directory.CreateDirectory(_directory);

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private string Write(string content)
    {
        var path = Path.Combine(_directory, Guid.NewGuid().ToString("N") + ".json");
        File.WriteAllText(path, content);
        return path;
    }

    [Fact]
    public async Task Without_a_seed_the_built_in_data_is_used()
    {
        var adapter = new SimulationActiveDirectoryAdapter(null);

        var users = await adapter.GetUserAccountsAsync();

        Assert.NotEmpty(users);
        Assert.Contains(users, u => u.SamAccountName == "svc_sql");
    }

    [Fact]
    public void A_missing_seed_file_is_an_error_not_a_silent_fallback_to_the_built_in_data()
    {
        var ex = Assert.Throws<FileNotFoundException>(() => new SimulationActiveDirectoryAdapter(Path.Combine(_directory, "does-not-exist.json")));

        Assert.Contains("does-not-exist.json", ex.Message);
    }

    [Fact]
    public async Task A_seed_replaces_only_the_sections_it_contains()
    {
        var seed = Write("""
            {
              "Users": [
                { "SamAccountName": "only.user", "Enabled": true, "PasswordNeverExpires": true, "PasswordNotRequired": false, "IsServiceAccount": false }
              ]
            }
            """);
        var adapter = new SimulationActiveDirectoryAdapter(seed);

        var users = await adapter.GetUserAccountsAsync();
        var domain = await adapter.GetDomainInfoAsync();
        var acls = await adapter.GetDirectoryAclsAsync();

        Assert.Equal("only.user", Assert.Single(users).SamAccountName);
        Assert.True(domain.HasData);
        Assert.NotEmpty(acls);
    }

    [Fact]
    public async Task Enums_and_property_names_are_read_case_insensitively()
    {
        var seed = Write("""
            {
              "domaincontrollers": [ { "name": "DC9", "hasReplicationErrors": true, "detail": "lag" } ],
              "trusts": [],
              "directoryacls": [
                { "distinguishedname": "DC=x,DC=y", "kind": "domainroot", "ownersid": "S-1-5-32-544",
                  "entries": [ { "principal": "X\\a", "principalsid": "S-1-5-21-1-2-3-500", "rights": "writedacl, writeowner" } ] }
              ]
            }
            """);
        var adapter = new SimulationActiveDirectoryAdapter(seed);

        var controllers = await adapter.GetDomainControllerReplicationStatusAsync();
        var trusts = await adapter.GetDomainTrustsAsync();
        var acl = Assert.Single(await adapter.GetDirectoryAclsAsync());

        var controller = Assert.Single(controllers);
        Assert.Equal("DC9", controller.Name);
        Assert.True(controller.HasReplicationErrors);
        Assert.Empty(trusts);
        Assert.Equal(DirectoryAclKind.DomainRoot, acl.Kind);
        Assert.Equal(DirectoryAccessRights.WriteDacl | DirectoryAccessRights.WriteOwner, Assert.Single(acl.Entries).Rights);
    }

    [Fact]
    public void An_unknown_enum_value_is_reported_and_not_replaced_by_the_default()
    {
        var seed = Write("""{ "DirectoryAcls": [ { "DistinguishedName": "DC=x,DC=y", "Kind": "NoSuchKind" } ] }""");

        var ex = Assert.ThrowsAny<System.Text.Json.JsonException>(() => new SimulationActiveDirectoryAdapter(seed));

        Assert.Contains("DirectoryAcls", ex.Path ?? string.Empty);
    }

    [Fact]
    public async Task A_seed_with_an_empty_object_equals_the_defaults()
    {
        var seeded = new SimulationActiveDirectoryAdapter(Write("{}"));
        var builtIn = new SimulationActiveDirectoryAdapter(null);

        Assert.Equal((await builtIn.GetUserAccountsAsync()).Count, (await seeded.GetUserAccountsAsync()).Count);
        Assert.Equal((await builtIn.GetDirectoryAclsAsync()).Count, (await seeded.GetDirectoryAclsAsync()).Count);
    }

    [Fact]
    public void A_malformed_seed_is_reported_instead_of_silently_ignored()
    {
        var seed = Write("{ not json");

        Assert.IsAssignableFrom<System.Text.Json.JsonException>(Record.Exception(() => new SimulationActiveDirectoryAdapter(seed)));
    }

    [Fact]
    public async Task The_sample_seed_of_the_repository_loads_and_keeps_every_collector_populated()
    {
        var path = TestData.Path("sample-seed.json");
        Assert.NotNull(path);
        var adapter = new SimulationActiveDirectoryAdapter(path);

        Assert.NotEmpty(await adapter.GetUserAccountsAsync());
        Assert.NotEmpty(await adapter.GetComputerAccountsAsync());
        Assert.True((await adapter.GetDomainInfoAsync()).HasData);
        Assert.True((await adapter.GetPolicySettingsAsync()).HasData);
        Assert.True((await adapter.GetCertificateServicesAsync()).HasData);
    }
}
