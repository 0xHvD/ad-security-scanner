using System.Text.Json;
using ADSecurityScanner.Core.Adapters;
using ADSecurityScanner.Core.Compliance;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Localization;
using ADSecurityScanner.Core.Models;
using ADSecurityScanner.Core.Reporting;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>The management summary and the title of the report are written by the scanner into the findings file; the report renderer only shows them.</summary>
public sealed class ManagementSummaryTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("adsecscan-summary-").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private static SummaryArea Area(string name, string status, int? index) => new(name, status, index);

    private static SummaryPath Path(string entry, string kind = "user") => new(entry, kind);

    private static SummaryInput Input(string grade, IReadOnlyList<SummaryArea>? areas = null, int critical = 0, IReadOnlyList<SummaryPath>? paths = null, int partial = 0, int notReadable = 0, int notPresent = 0) =>
        new(grade, areas ?? new[] { Area("Konten", "fail", 60), Area("Gruppenrichtlinien", "pass", 95) }, critical, paths ?? Array.Empty<SummaryPath>(), partial, notReadable, notPresent);

    private static string Text(SummaryInput input, string language)
    {
        using var scope = Loc.Use(language);
        var summary = ManagementSummary.Build(input);
        Assert.Equal(input.Grade, summary.Grade);
        return summary.Text;
    }

    // ---------------------------------------------------------------- graded by the rating

    [Theory]
    [InlineData("A", "sehr gut abgesichert", "very well protected")]
    [InlineData("B", "insgesamt gut abgesichert", "well protected overall")]
    [InlineData("C", "überwiegend abgesichert", "mostly protected")]
    [InlineData("D", "nur teilweise abgesichert", "only partly protected")]
    [InlineData("F", "unzureichend abgesichert", "insufficiently protected")]
    [InlineData("N/A", "zu wenige Prüfungen bewertet", "Too few checks could be assessed")]
    public void The_first_sentence_follows_the_grade(string grade, string german, string english)
    {
        Assert.Contains(german, Text(Input(grade), "de"));
        Assert.Contains(english, Text(Input(grade), "en"));
    }

    [Fact]
    public void Every_grade_has_its_own_wording()
    {
        var texts = new[] { "A", "B", "C", "D", "F", "N/A" }.Select(g => Text(Input(g), "de")).ToList();
        Assert.Equal(texts.Count, texts.Distinct().Count());
        // the urgency grows with the grade: routine operations (B), promptly (C), short term (D), immediately (F); nothing for A and for no grade
        Assert.DoesNotContain("Maßnahmenplan", Text(Input("A"), "de"));
        Assert.DoesNotContain("Maßnahmenplan", Text(Input("N/A"), "de"));
        Assert.Contains("im Regelbetrieb", Text(Input("B"), "de"));
        Assert.Contains("zeitnah", Text(Input("C"), "de"));
        Assert.Contains("kurzfristig", Text(Input("D"), "de"));
        Assert.Contains("umgehend", Text(Input("F"), "de"));
        Assert.Contains("closed in routine operations", Text(Input("B"), "en"));
        Assert.Contains("immediately", Text(Input("F"), "en"));
    }

    [Fact]
    public void Only_a_failing_grade_says_who_can_take_over_the_domain()
    {
        var paths = new[] { Path("Domain Users", "broad") };
        Assert.Contains("gewöhnlichen Benutzerkonto", Text(Input("F", paths: paths), "de"));
        Assert.DoesNotContain("gewöhnlichen Benutzerkonto", Text(Input("D", paths: paths), "de"));
        Assert.DoesNotContain("gewöhnlichen Benutzerkonto", Text(Input("C", paths: paths), "de"));
    }

    [Fact]
    public void The_weakest_areas_are_named_only_when_they_are_below_the_limit()
    {
        var text = Text(Input("C", new[] { Area("Konten", "fail", 60), Area("Gruppenrichtlinien", "pass", 95), Area("PKI", "fail", 72) }), "de");
        Assert.Contains("Am schwächsten bewertet: Konten (60) und PKI (72).", text);
        Assert.DoesNotContain("Am schwächsten", Text(Input("A", new[] { Area("Konten", "pass", 95), Area("PKI", "pass", 100) }), "de"));
        Assert.Contains("Weakest: Konten (60) and PKI (72).", Text(Input("C", new[] { Area("Konten", "fail", 60), Area("PKI", "fail", 72) }), "en"));
    }

    [Fact]
    public void The_areas_with_unmet_requirements_and_the_critical_ones_agree_in_number()
    {
        var areas = new[] { Area("A", "fail", 40), Area("B", "fail", 55), Area("C", "pass", 95), Area("D", "pass", 100) };
        Assert.Contains("2 von 4 Prüfgebieten enthalten nicht erfüllte Anforderungen; 1 Befund ist kritisch.", Text(Input("D", areas, critical: 1), "de"));
        Assert.Contains("2 of 4 audit areas contain unmet requirements; 1 finding is critical.", Text(Input("D", areas, critical: 1), "en"));
        Assert.Contains("; 3 Befunde sind kritisch.", Text(Input("F", areas, critical: 3), "de"));
        Assert.Contains(", keine davon ist kritisch.", Text(Input("D", areas), "de"));
        Assert.Contains("1 von 2 Prüfgebieten enthält nicht erfüllte Anforderungen", Text(Input("C", new[] { Area("A", "fail", 60), Area("B", "pass", 100) }), "de"));
        Assert.Contains("Kein Prüfgebiet enthält nicht erfüllte Anforderungen.", Text(Input("B", new[] { Area("A", "notAssessed", null), Area("B", "pass", 100) }), "de"));
    }

    [Fact]
    public void The_checks_that_could_not_be_fully_assessed_are_counted_in_the_right_number()
    {
        var text = Text(Input("C", partial: 1, notReadable: 3, notPresent: 1), "de");
        Assert.Contains("1 Check wurde nur teilweise bewertet.", text);
        Assert.Contains("3 Checks konnten nicht bewertet werden (Daten nicht lesbar oder nicht erfasst).", text);
        Assert.Contains("1 Check betrifft eine Komponente, die in der Umgebung nicht vorhanden ist.", text);
        var english = Text(Input("C", partial: 2, notReadable: 1, notPresent: 2), "en");
        Assert.Contains("2 checks were only partly assessed.", english);
        Assert.Contains("1 check could not be assessed (data not readable or not collected).", english);
        Assert.Contains("2 checks concern components that are not present in the environment.", english);
        var none = Text(Input("C"), "de");
        Assert.DoesNotContain("teilweise bewertet", none);
        Assert.DoesNotContain("nicht bewertet werden", none);
    }

    // ---------------------------------------------------------------- attack paths

    [Fact]
    public void A_path_open_to_every_account_names_the_ordinary_user()
    {
        var paths = new[] { Path("Domain Users", "broad"), Path("MSOL_abc") };
        Assert.Contains("ein Angreifer mit einem gewöhnlichen Benutzerkonto die Kontrolle über die Domäne erlangen kann", Text(Input("F", paths: paths), "de"));
        Assert.Contains("an attacker with an ordinary user account can gain control of the domain", Text(Input("F", paths: paths), "en"));
    }

    [Fact]
    public void An_entra_connect_entry_names_the_entra_connect_account_and_another_entry_the_entry_account()
    {
        var entra = Text(Input("F", paths: new[] { Path("MSOL_0123456789ab") }), "de");
        Assert.Contains("über die ein Angreifer, der das Entra-Connect-Konto oder ein privilegiertes Konto kontrolliert, die Domäne übernehmen kann.", entra);
        Assert.DoesNotContain("gewöhnlichen Benutzerkonto", entra);
        Assert.Contains("an attacker who controls the Entra Connect account or a privileged account can take over the domain.", Text(Input("F", paths: new[] { Path("MSOL_x") }), "en"));
        Assert.Contains("Entra-Connect-Konto", Text(Input("F", paths: new[] { Path("DEMO\\sync_srv01_1234") }), "de"));
        Assert.Contains("über die ein Angreifer, der das Einstiegskonto eines Angriffspfads oder ein privilegiertes Konto kontrolliert, die Domäne übernehmen kann.",
            Text(Input("F", paths: new[] { Path("svc-backup") }), "de"));
        Assert.Contains("an attacker who controls the entry account of an attack path or a privileged account can take over the domain.",
            Text(Input("F", paths: new[] { Path("svc-backup") }), "en"));
    }

    [Fact]
    public void Without_paths_the_wording_is_neutral()
    {
        var text = Text(Input("F"), "de");
        Assert.Contains("Es bestehen schwerwiegende Schwachstellen", text);
        Assert.DoesNotContain("gewöhnlichen Benutzerkonto", text);
        Assert.DoesNotContain("Angriffspfadanalyse", text);
        Assert.DoesNotContain("ordinary user", Text(Input("F"), "en"));
    }

    [Theory]
    [InlineData(1, 0, "Die Angriffspfadanalyse zeigt 1 Pfad zur Domänenübernahme. Dieser ist nicht für jedes Konto der Domäne erreichbar.", "The attack path analysis shows 1 path to domain takeover. It is not open to every account of the domain.")]
    [InlineData(1, 1, "Die Angriffspfadanalyse zeigt 1 Pfad zur Domänenübernahme. Er ist für jedes Konto der Domäne erreichbar.", "The attack path analysis shows 1 path to domain takeover. It is open to every account of the domain.")]
    [InlineData(3, 0, "Die Angriffspfadanalyse zeigt 3 Pfade zur Domänenübernahme, keiner davon ist für jedes Konto der Domäne erreichbar.", "The attack path analysis shows 3 paths to domain takeover, none of them open to every account of the domain.")]
    [InlineData(3, 1, "Die Angriffspfadanalyse zeigt 3 Pfade zur Domänenübernahme, 1 davon ist für jedes Konto der Domäne erreichbar.", "The attack path analysis shows 3 paths to domain takeover, 1 of them open to every account of the domain.")]
    [InlineData(3, 2, "Die Angriffspfadanalyse zeigt 3 Pfade zur Domänenübernahme, 2 davon sind für jedes Konto der Domäne erreichbar.", "The attack path analysis shows 3 paths to domain takeover, 2 of them open to every account of the domain.")]
    public void The_path_sentence_uses_the_right_number(int paths, int broad, string german, string english)
    {
        var list = Enumerable.Range(0, paths).Select(i => i < broad ? Path("Domain Users", "broad") : Path("user" + i)).ToList();
        Assert.Contains(german, Text(Input("D", paths: list), "de"));
        Assert.Contains(english, Text(Input("D", paths: list), "en"));
    }

    [Theory]
    [InlineData("MSOL_0a1b2c3d4e5f", true)]
    [InlineData("msol_1", true)]
    [InlineData("Sync_SRV01_abc", true)]
    [InlineData("DEMO\\MSOL_x", true)]
    [InlineData("MSOL_x@demo.local", true)]
    [InlineData("CN=MSOL_x,CN=Users,DC=demo", true)]
    [InlineData("Domain Users", false)]
    [InlineData("svc-msol", false)]
    [InlineData("AzureADSSOACC", false)]
    [InlineData("syncadmin", false)]
    public void Entra_connect_accounts_are_recognised(string name, bool expected) => Assert.Equal(expected, ManagementSummary.IsEntraConnectAccount(name));

    // ---------------------------------------------------------------- the findings file

    private async Task<JsonElement> RunAsync(string language)
    {
        var context = AssessmentContext.FromCommandLine(new[] { "--simulate" });
        var report = await new AssessmentEngine(CheckRegistry.CreateDefaultChecks(), new ActiveDirectoryAdapterFactory()).RunAsync(context);
        var path = System.IO.Path.Combine(_directory, $"{language}.json");
        await new JsonFindingsExporter().WriteFindingsAsync(report, path, language);
        return JsonDocument.Parse(await File.ReadAllTextAsync(path)).RootElement.Clone();
    }

    [Theory]
    [InlineData("de")]
    [InlineData("en")]
    public async Task An_area_whose_open_findings_are_only_warnings_is_not_met_everywhere_in_the_file(string language)
    {
        // the simulation with every open check of one area turned into a warning: the area, its counts, the summary and the plan treat it as not met
        var context = AssessmentContext.FromCommandLine(new[] { "--simulate" });
        var report = await new AssessmentEngine(CheckRegistry.CreateDefaultChecks(), new ActiveDirectoryAdapterFactory()).RunAsync(context);
        var area = AuditAreaCatalog.Areas
            .Select(a => (Area: a, Ids: a.AllChecks.ToHashSet(StringComparer.OrdinalIgnoreCase)))
            .OrderByDescending(a => report.Results.Count(r => a.Ids.Contains(r.Definition.Id) && DisplayStatus.Of(r) == DisplayStatus.Fail))
            .First();
        var warnings = report.Results.Where(r => area.Ids.Contains(r.Definition.Id) && DisplayStatus.Of(r) == DisplayStatus.Fail).ToList();
        Assert.True(warnings.Count >= 2);
        foreach (var result in warnings)
        {
            result.Outcome = CheckOutcome.Warning;
        }

        var path = System.IO.Path.Combine(_directory, $"warnings-only-{language}.json");
        await new JsonFindingsExporter().WriteFindingsAsync(report, path, language);
        var root = JsonDocument.Parse(await File.ReadAllTextAsync(path)).RootElement;
        var ids = warnings.Select(r => r.Definition.Id).Order(StringComparer.Ordinal).ToList();
        var items = root.GetProperty("items").EnumerateArray().Where(i => ids.Contains(i.GetProperty("id").GetString()!)).ToList();
        Assert.All(items, i => Assert.Equal("Warning", i.GetProperty("status").GetString()));
        Assert.All(items, i => Assert.Equal("fail", i.GetProperty("displayStatus").GetString()));

        var written = root.GetProperty("areas").EnumerateArray().Single(a => a.GetProperty("id").GetString() == area.Area.Id);
        Assert.Equal("fail", written.GetProperty("status").GetString());
        Assert.Equal(ids.Count, written.GetProperty("counts").GetProperty("fail").GetInt32());
        Assert.Equal(ids, written.GetProperty("openItemIds").EnumerateArray().Select(i => i.GetString()!).Order(StringComparer.Ordinal));

        var areas = root.GetProperty("areas").EnumerateArray().ToList();
        var failing = areas.Count(a => a.GetProperty("status").GetString() == "fail");
        var text = root.GetProperty("managementSummary").GetProperty("text").GetString()!;
        Assert.Contains(language == "de"
            ? $"{failing} von {areas.Count} Prüfgebieten {(failing == 1 ? "enthält" : "enthalten")} nicht erfüllte Anforderungen"
            : $"{failing} of {areas.Count} audit areas {(failing == 1 ? "contains" : "contain")} unmet requirements", text);

        // every warning is in exactly one work package, counted as open, and closing it raises the score
        var packages = root.GetProperty("actionPlan").GetProperty("phases").EnumerateArray().SelectMany(p => p.GetProperty("packages").EnumerateArray()).ToList();
        foreach (var id in ids)
        {
            var package = Assert.Single(packages, p => p.GetProperty("itemIds").EnumerateArray().Any(i => i.GetString() == id));
            Assert.True(package.GetProperty("fail").GetInt32() >= 1);
            Assert.True(package.GetProperty("scoreAfter").GetInt32() >= package.GetProperty("scoreBefore").GetInt32());
        }

        Assert.Equal(root.GetProperty("rating").GetProperty("counts").GetProperty("fail").GetInt32(), packages.Sum(p => p.GetProperty("fail").GetInt32()));
    }

    [Theory]
    [InlineData("en")]
    [InlineData("de")]
    public async Task The_findings_file_carries_the_title_and_the_summary_in_the_language_of_the_file(string language)
    {
        var root = await RunAsync(language);
        Assert.Equal("4.0", JsonFindingsExporter.SchemaVersion);
        Assert.Equal("AD Security Check", root.GetProperty("metadata").GetProperty("reportTitle").GetString());
        var summary = root.GetProperty("managementSummary");
        var grade = root.GetProperty("rating").GetProperty("grade").GetString();
        Assert.Equal(grade, summary.GetProperty("grade").GetString());
        var text = summary.GetProperty("text").GetString()!;
        Assert.False(string.IsNullOrWhiteSpace(text));
        if (language == "de")
        {
            Assert.Contains("Prüfgebiet", text);
            Assert.DoesNotContain("audit area", text);
        }
        else
        {
            Assert.Contains("audit area", text);
            Assert.DoesNotContain("Prüfgebiet", text);
        }
    }

    [Fact]
    public async Task The_summary_of_the_file_names_the_areas_and_counts_of_the_file()
    {
        var root = await RunAsync("en");
        var text = root.GetProperty("managementSummary").GetProperty("text").GetString()!;
        var areas = root.GetProperty("areas").EnumerateArray().ToList();
        Assert.All(areas, a => Assert.Contains(a.GetProperty("status").GetString(), new[] { "pass", "fail", "notAssessed" }));
        var failing = areas.Count(a => a.GetProperty("status").GetString() == "fail");
        // the critical findings are the checks not met with severity Critical, warnings and partly assessed failures included
        var findings = root.GetProperty("items").EnumerateArray().ToList();
        var critical = findings.Count(f => f.GetProperty("displayStatus").GetString() == "fail" && f.GetProperty("severity").GetString() == "Critical");
        Assert.Equal(critical, root.GetProperty("rating").GetProperty("failBySeverity").GetProperty("critical").GetInt32());
        if (failing == 0)
        {
            Assert.Contains("No audit area contains unmet requirements.", text);
        }
        else
        {
            Assert.Contains($"{failing} of {areas.Count} audit area", text);
            // every attack path counts as a finding of its own
            var paths = root.GetProperty("items").EnumerateArray().Single(i => i.GetProperty("id").GetString() == "AD-1301").GetProperty("check").GetProperty("data").GetProperty("attackPaths").GetArrayLength();
            Assert.Contains((critical + Math.Max(0, paths - 1)) switch { 0 => ", none of them critical.", 1 => "; 1 finding is critical.", var n => $"; {n} findings are critical." }, text);
        }

        var partial = findings.Count(f => f.GetProperty("check").GetProperty("assessment").GetString() == "partial");
        if (partial > 0)
        {
            Assert.Contains(partial == 1 ? "1 check was only partly assessed." : $"{partial} checks were only partly assessed.", text);
        }
        else
        {
            Assert.DoesNotContain("partly assessed", text);
        }
    }
}
