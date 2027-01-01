using System.Text.Json;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Cli;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>All names of the affected objects when the details of a finding name only some of them.</summary>
public class ObjectGroupTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "adss-objects-" + Guid.NewGuid().ToString("N"));

    public ObjectGroupTests() => Directory.CreateDirectory(_folder);

    public void Dispose()
    {
        try { Directory.Delete(_folder, true); } catch (IOException) { }
    }

    [Fact]
    public async Task The_policy_coverage_names_every_computer_of_a_group()
    {
        await new ScanRunner().RunAsync(new[] { "--simulate", "--language", "de", "--data-seed", TestData.Path("demo-seed.json"), "--output", Path.Combine(_folder, "run.json") });

        using var run = JsonDocument.Parse(File.ReadAllText(Path.Combine(_folder, "run.json")));
        var check = run.RootElement.GetProperty("items").EnumerateArray().Single(i => i.GetProperty("id").GetString() == "AD-0920").GetProperty("check");
        var group = check.GetProperty("data").GetProperty("objectGroups").EnumerateArray().Single(g => g.GetProperty("label").GetString() == "Workstations");
        var count = group.GetProperty("names").GetArrayLength();

        Assert.True(count > 4);
        Assert.Equal("Windows-11-Computer", group.GetProperty("kind").GetString());
        Assert.Contains(check.GetProperty("details").EnumerateArray(), d => d.GetString()!.StartsWith($"Workstations (Windows-11-Computer, Systeme: {count}): ", StringComparison.Ordinal));
        Assert.Contains("\"objectGroups\":[{\"label\":", File.ReadAllText(Path.Combine(_folder, "run.html")));
    }

    [Fact]
    public void A_short_list_has_no_second_list()
    {
        var result = new CheckResult(new CheckDefinition("X", "x", "x", "x", CheckSeverity.Low));
        result.ListAllObjects(Enumerable.Range(1, 20).Select(n => $"user{n}"));
        Assert.False(result.Data.ContainsKey(CheckResult.ObjectGroupsKey));

        result.ListAllObjects(Enumerable.Range(1, 21).Select(n => $"user{n}"));
        Assert.Equal(21, ((IEnumerable<ObjectGroup>)result.Data[CheckResult.ObjectGroupsKey]).Single().Names.Count);
    }
}
