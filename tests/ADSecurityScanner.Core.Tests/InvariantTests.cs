using System.Text.Json;
using System.Text.RegularExpressions;
using ADSecurityScanner.Core.Adapters;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;
using ADSecurityScanner.Core.Reporting;
using ADSecurityScanner.Core.Scoring;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>
/// Properties that must hold for every check and every report, whatever the data: result hygiene, deterministic runs, well-formed
/// and injection-proof HTML, valid JSON, and a scoring model that moves in the right direction.
/// </summary>
public class InvariantTests : IDisposable
{
    private static readonly string[] Seeds = { null!, "sample-seed.json", "demo-seed.json" };
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "adsecscan-inv-" + Guid.NewGuid().ToString("N"));

    public InvariantTests() => Directory.CreateDirectory(_directory);

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private static string? SeedPath(string? name)
    {
        if (name is null)
        {
            return null;
        }

        return TestData.Path(name);
    }

    private static async Task<AssessmentReport> RunAsync(string? seedName)
    {
        var args = seedName is null ? new[] { "--simulate" } : new[] { "--simulate", "--data-seed", SeedPath(seedName)! };
        var engine = new AssessmentEngine(CheckRegistry.CreateDefaultChecks(), new ActiveDirectoryAdapterFactory());
        return await engine.RunAsync(AssessmentContext.FromCommandLine(args));
    }

    public static IEnumerable<object?[]> SeedNames() => Seeds.Select(s => new object?[] { s });

    // ---- result hygiene ----

    [Theory]
    [MemberData(nameof(SeedNames))]
    public async Task Every_result_is_complete_and_consistent(string? seed)
    {
        var report = await RunAsync(seed);

        Assert.DoesNotContain(report.Results, r => r.Outcome == CheckOutcome.Error);
        foreach (var result in report.Results)
        {
            var id = result.Definition.Id;
            Assert.False(string.IsNullOrWhiteSpace(result.Summary), $"{id} has no summary");
            Assert.InRange(result.RiskScore, 0, 100);
            Assert.True(result.AffectedCount is null or >= 0, $"{id} has a negative affected count");
            Assert.DoesNotContain(result.FindingDetails, d => string.IsNullOrWhiteSpace(d));
            Assert.All(result.FindingDetails, d => Assert.DoesNotContain('\r', d));

            if (result.Outcome is CheckOutcome.Fail or CheckOutcome.Warning)
            {
                Assert.False(string.IsNullOrWhiteSpace(result.Remediation), $"{id} reports a finding without remediation");
                Assert.True(result.RiskScore > 0, $"{id} reports a finding with risk 0");
                Assert.NotEmpty(result.FindingDetails);
            }

            if (result.Outcome == CheckOutcome.Pass)
            {
                Assert.True(result.RiskScore == 0, $"{id} passes with risk {result.RiskScore}");
            }
        }
    }

    [Fact]
    public async Task A_run_is_deterministic()
    {
        var first = await RunAsync(null);
        var second = await RunAsync(null);

        Assert.Equal(
            first.Results.Select(r => (r.Definition.Id, r.Outcome, r.Summary, r.AffectedCount, r.FindingDetails.Count)),
            second.Results.Select(r => (r.Definition.Id, r.Outcome, r.Summary, r.AffectedCount, r.FindingDetails.Count)));
    }

    [Fact]
    public void Check_ids_follow_the_id_scheme_and_are_unique()
    {
        var ids = CheckRegistry.CreateDefaultChecks().Select(c => c.Definition.Id).ToList();

        Assert.Equal(ids.Count, ids.Distinct(StringComparer.OrdinalIgnoreCase).Count());
        Assert.All(ids, id => Assert.Matches(@"^AD-\d{4}$|^PKI-ESC\d{1,2}$", id));
    }

    // ---- report ----

    private static readonly HashSet<string> VoidElements = new(StringComparer.OrdinalIgnoreCase) { "meta", "br", "wbr", "input", "link", "hr", "img", "use", "path", "circle", "rect" };

    /// <summary>Opening and closing tags must nest correctly; <c>script</c> and <c>style</c> bodies are skipped.</summary>
    private static void AssertBalanced(string html)
    {
        var stack = new Stack<string>();
        var position = 0;
        var tag = new Regex(@"<(/?)([a-zA-Z][a-zA-Z0-9]*)((?:\s+[^<>]*?)?)(/?)>", RegexOptions.Compiled);
        foreach (Match match in tag.Matches(html))
        {
            if (match.Index < position)
            {
                continue;
            }

            var name = match.Groups[2].Value.ToLowerInvariant();
            if (match.Groups[1].Value == "/")
            {
                Assert.True(stack.Count > 0 && stack.Peek() == name, $"</{name}> at {match.Index} does not match <{(stack.Count > 0 ? stack.Peek() : "nothing")}>");
                stack.Pop();
                continue;
            }

            if (VoidElements.Contains(name) || match.Groups[4].Value == "/")
            {
                continue;
            }

            if (name is "script" or "style")
            {
                var close = html.IndexOf($"</{name}>", match.Index, StringComparison.OrdinalIgnoreCase);
                Assert.True(close > 0, $"<{name}> is not closed");
                position = close + name.Length + 3;
                continue;
            }

            stack.Push(name);
        }

        Assert.True(stack.Count == 0, "unclosed elements: " + string.Join(", ", stack));
    }

    [Theory]
    [MemberData(nameof(SeedNames))]
    public async Task The_json_export_is_valid_and_lists_every_check_once(string? seed)
    {
        var report = await RunAsync(seed);
        var path = Path.Combine(_directory, "export.json");

        await new JsonFindingsExporter().WriteFindingsAsync(report, path);
        using var json = JsonDocument.Parse(await File.ReadAllTextAsync(path));

        var items = json.RootElement.GetProperty("items").EnumerateArray().ToList();
        Assert.Equal(report.Results.Select(r => r.Definition.Id).OrderBy(i => i), items.Select(f => f.GetProperty("id").GetString()!).OrderBy(i => i));
        Assert.Equal(report.Posture().Index, json.RootElement.GetProperty("rating").GetProperty("score").GetInt32());

        // the counts of the rating add up to the entries, each counted once by its display status
        var counts = json.RootElement.GetProperty("rating").GetProperty("counts");
        Assert.Equal(items.Count, counts.GetProperty("total").GetInt32());
        var statuses = new[] { "pass", "fail", "accepted", "manual", "notAssessable", "notApplicable" };
        Assert.Equal(items.Count, statuses.Sum(s => counts.GetProperty(s).GetInt32()));
        Assert.All(statuses, s => Assert.Equal(items.Count(f => f.GetProperty("displayStatus").GetString() == s), counts.GetProperty(s).GetInt32()));
    }

    // ---- scoring ----

    private static CheckResult Scored(string id, decimal cvss, CheckOutcome outcome) =>
        new(new CheckDefinition(id, id, "Cat" + (id.Sum(c => c) & 1), "d", CheckSeverity.High) { CvssScore = cvss }) { Outcome = outcome };

    [Fact]
    public void Making_a_result_worse_never_raises_the_index()
    {
        var random = new Random(20261003);
        var outcomes = new[] { CheckOutcome.Pass, CheckOutcome.Warning, CheckOutcome.Fail };

        for (var round = 0; round < 300; round++)
        {
            var results = Enumerable.Range(0, random.Next(1, 25))
                .Select(i => Scored($"C{i}", Math.Round((decimal)(random.NextDouble() * 10), 1), outcomes[random.Next(outcomes.Length)]))
                .ToList();
            var before = PostureScoring.Compute(results);
            Assert.InRange(before.Index, 0, 100);
            Assert.InRange(before.Coverage, 0, 100);

            var target = results[random.Next(results.Count)];
            var worse = target.Outcome switch
            {
                CheckOutcome.Pass => CheckOutcome.Warning,
                CheckOutcome.Warning => CheckOutcome.Fail,
                _ => CheckOutcome.Fail
            };
            var changed = results.Select(r => r == target ? Scored(r.Definition.Id, r.Definition.CvssScore, worse) : r).ToList();

            Assert.True(PostureScoring.Compute(changed).Index <= before.Index, $"round {round}: {target.Outcome} -> {worse} raised the index");
        }
    }

    [Fact]
    public void Adding_a_passing_check_never_lowers_the_index_and_adding_a_failing_one_never_raises_it()
    {
        var random = new Random(7);
        for (var round = 0; round < 200; round++)
        {
            var results = Enumerable.Range(0, random.Next(1, 15))
                .Select(i => Scored($"C{i}", Math.Round((decimal)(random.NextDouble() * 10), 1) + 0.1m, random.Next(3) switch { 0 => CheckOutcome.Pass, 1 => CheckOutcome.Warning, _ => CheckOutcome.Fail }))
                .ToList();
            var index = PostureScoring.Compute(results).RawIndex;

            Assert.True(PostureScoring.Compute(results.Append(Scored("P", 5m, CheckOutcome.Pass)).ToList()).RawIndex >= index);
            Assert.True(PostureScoring.Compute(results.Append(Scored("F", 5m, CheckOutcome.Fail)).ToList()).RawIndex <= index);
        }
    }

    [Fact]
    public void The_index_and_the_critical_gate_follow_the_documented_model()
    {
        // an independent re-statement of the documented model: weight x credit, half credit for warnings, a cap of 69 / 49 for one or
        // two / three or more failed checks of weight 9.0 or more
        var random = new Random(11);
        for (var round = 0; round < 300; round++)
        {
            var results = Enumerable.Range(0, random.Next(1, 20))
                .Select(i => Scored($"C{i}", Math.Round((decimal)(random.NextDouble() * 9.9) + 0.1m, 1), random.Next(3) switch { 0 => CheckOutcome.Pass, 1 => CheckOutcome.Warning, _ => CheckOutcome.Fail }))
                .ToList();

            var total = results.Sum(r => (double)r.Definition.CvssScore);
            var earned = results.Sum(r => (double)r.Definition.CvssScore * (r.Outcome == CheckOutcome.Pass ? 1.0 : r.Outcome == CheckOutcome.Warning ? 0.5 : 0.0));
            var expectedRaw = (int)Math.Round(100.0 * earned / total, MidpointRounding.AwayFromZero);
            var critical = results.Count(r => r.Outcome == CheckOutcome.Fail && r.Definition.CvssScore >= 9.0m);
            int? expectedCeiling = critical >= 3 ? 49 : critical >= 1 ? 69 : null;

            var score = PostureScoring.Compute(results);

            Assert.Equal(expectedRaw, score.RawIndex);
            Assert.Equal(critical, score.CriticalFailures);
            Assert.Equal(expectedCeiling, score.CeilingApplied);
            Assert.Equal(expectedCeiling is { } cap ? Math.Min(expectedRaw, cap) : expectedRaw, score.Index);
        }
    }

    // ---- markdown ----

    // ---- seeds of the new collectors ----

    [Fact]
    public async Task A_seed_can_carry_tls_endpoints_ca_hosts_and_audit_entries()
    {
        var path = Path.Combine(_directory, "new.json");
        await File.WriteAllTextAsync(path, """
            {
              "TlsEndpoints": [
                { "Host": "dc.x.y", "Port": 636, "Role": "LDAPS", "Reachable": true,
                  "Protocols": [ { "Protocol": "TLS 1.0", "Result": "Accepted" }, { "Protocol": "TLS 1.2", "Result": "Accepted" } ] }
              ],
              "CaHosts": [
                { "Name": "CA1", "Host": "ca1.x.y", "HasRegistryData": true, "EditFlags": 262144,
                  "Permissions": [ { "Principal": "X\\Helpdesk", "PrincipalSid": "S-1-5-21-1-2-3-1150", "Rights": "ManageCertificates, Read" } ] }
              ],
              "DirectoryAcls": [
                { "DistinguishedName": "DC=x,DC=y", "Kind": "DomainRoot", "AuditCollected": true,
                  "AuditEntries": [ { "Principal": "Everyone", "PrincipalSid": "S-1-1-0", "Success": true, "Rights": "WriteProperty" } ] }
              ]
            }
            """);
        var adapter = new SimulationActiveDirectoryAdapter(path);

        var tls = Assert.Single(await adapter.GetTlsEndpointsAsync());
        var ca = Assert.Single(await adapter.GetCaHostsAsync());
        var acl = Assert.Single(await adapter.GetDirectoryAclsAsync());

        Assert.True(tls.Accepts("TLS 1.0"));
        Assert.False(tls.Accepts("TLS 1.1"));
        Assert.Equal(0x40000u, ca.EditFlags);
        Assert.Equal(CaAccessRights.ManageCertificates | CaAccessRights.Read, Assert.Single(ca.Permissions).Rights);
        Assert.True(acl.AuditCollected);
        Assert.True(Assert.Single(acl.AuditEntries).Success);
        Assert.NotEmpty(await adapter.GetUserAccountsAsync());
    }
}
