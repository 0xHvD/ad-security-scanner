using System.Text.Json;
using System.Text.Json.Nodes;
using ADSecurityScanner.Core.Cli;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Schema.Tests;

/// <summary>
/// Every findings file the scanner writes follows the schema of format 4.0 (<c>docs/schema/findings.schema.json</c>), checked in full by
/// <see cref="FindingsSchemaValidator"/>: the ad-security-scanner in German and
/// English, and with the switches that add parts to the file (passive mode, anonymization).
/// </summary>
public class ScannerOutputSchemaTests : IDisposable
{
    private static readonly Lazy<FindingsSchemaValidator> Format4 = new(() => FindingsSchemaValidator.Load(Path.Combine(AppContext.BaseDirectory, "schema", "findings.schema.json")));

    private readonly string _folder = Path.Combine(Path.GetTempPath(), "adsec-schema-" + Guid.NewGuid().ToString("N"));

    public ScannerOutputSchemaTests() => Directory.CreateDirectory(_folder);

    public void Dispose()
    {
        try { Directory.Delete(_folder, true); } catch (IOException) { }
    }

    [Theory]
    [InlineData("de")]
    [InlineData("en")]
    public async Task The_findings_file_of_the_ad_scanner_follows_the_schema(string language)
    {
        var exit = await new ScanRunner().RunAsync(new[] { "--simulate", "--language", language, "--output", Path.Combine(_folder, "run") });
        Assert.Equal(0, exit);
        AssertFollowsTheSchema("findings", "ad-security-scanner", language);
    }

    [Theory]
    [InlineData("de")]
    [InlineData("en")]
    public async Task A_passive_and_anonymized_run_of_the_ad_scanner_follows_the_schema(string language)
    {
        var exit = await new ScanRunner().RunAsync(
            new[] { "--simulate", "--passive", "--anonymize", "--language", language, "--output", Path.Combine(_folder, "run") });
        Assert.Equal(0, exit);
        var root = AssertFollowsTheSchema("findings", "ad-security-scanner", language);
        Assert.True(root.GetProperty("metadata").GetProperty("anonymized").GetBoolean());
        Assert.Contains(root.GetProperty("collection").GetProperty("limitations").EnumerateArray(), l => l.GetProperty("key").GetString() == "passiveMode");
    }

    [Theory]
    [InlineData("de")]
    [InlineData("en")]
    public async Task A_run_of_the_ad_scanner_with_an_accepted_risk_and_unreadable_checks_follows_the_schema(string language)
    {
        var exceptions = Write("exceptions.json", """{ "exceptions": [ { "id": "AD-0207", "reason": "Accepted for the test.", "owner": "Test team", "approvedBy": "CISO", "expires": "2099-12-31" } ] }""");
        var exit = await new ScanRunner().RunAsync(
            new[] { "--simulate", "--passive", "--exceptions", exceptions, "--language", language, "--output", Path.Combine(_folder, "run") });
        Assert.Equal(0, exit);
        var counts = AssertFollowsTheSchema("findings", "ad-security-scanner", language).GetProperty("rating").GetProperty("counts");
        Assert.Equal(1, counts.GetProperty("accepted").GetInt32());
        Assert.True(counts.GetProperty("notAssessable").GetInt32() > 0);
    }

    private string Write(string name, string content)
    {
        var path = Path.Combine(_folder, "input-" + name);
        File.WriteAllText(path, content);
        return path;
    }

    /// <summary>Checks the one findings file of the run against the schema and returns its content.</summary>
    private JsonElement AssertFollowsTheSchema(string documentKind, string tool, string language)
    {
        var file = Assert.Single(Directory.GetFiles(_folder, "run.json"));
        using var document = JsonDocument.Parse(File.ReadAllText(file));
        var root = document.RootElement.Clone();
        var metadata = root.GetProperty("metadata");
        Assert.Equal("4.0", metadata.GetProperty("schemaVersion").GetString());
        Assert.Equal(documentKind, metadata.GetProperty("documentKind").GetString());
        Assert.Equal(tool, metadata.GetProperty("tool").GetProperty("name").GetString());
        Assert.Equal(language, metadata.GetProperty("language").GetString());

        var violations = Format4.Value.Violations(root);
        Assert.True(violations.Count == 0, $"{Path.GetFileName(file)} departs from findings.schema.json:\n{string.Join("\n", violations.Take(30))}");
        return root;
    }
}
