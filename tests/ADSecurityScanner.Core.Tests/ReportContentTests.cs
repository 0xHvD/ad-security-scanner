using System.Text.Json;
using ADSecurityScanner.Core.Adapters;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Localization;
using ADSecurityScanner.Core.Models;
using ADSecurityScanner.Core.Reporting;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>The scanner-specific texts of the report (cover, closing line, method chapter, collective notes, plan note) are written by the scanner into the findings file; the report renderer only shows them.</summary>
public sealed class ReportContentTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("adsecscan-content-").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private static ReportContentFinding F(string id, string outcome = "Pass", string assessment = "complete", string summary = "ok") => new(id, outcome, assessment, summary);

    private static ReportContentFinding NotReadable(string id, string summary) => F(id, "NotApplicable", "notReadable", summary);

    private static ReportContentInput Input(IReadOnlyList<ReportContentFinding>? findings = null, int areas = 3, bool passive = false, int warnings = 0, IReadOnlyList<ReportPlanPackage>? packages = null,
                                            bool simulation = false, int indexNow = 49) =>
        new(findings ?? new[] { F("AD-0501"), F("AD-0201") }, areas, passive, warnings, packages ?? Array.Empty<ReportPlanPackage>(), simulation, indexNow);

    private static ReportContentText Build(ReportContentInput input, string language)
    {
        using var scope = Loc.Use(language);
        return ReportContent.Build(input);
    }

    // ---------------------------------------------------------------- cover, closing line and method

    [Fact]
    public void The_cover_and_the_closing_line_follow_the_language()
    {
        var de = Build(Input(), "de");
        Assert.Equal("Active Directory Security", de.Subject);
        Assert.Equal("Wissen, wo Ihr Active Directory steht", de.Claim);
        Assert.Equal("Ihr Active Directory.", de.Closing);
        Assert.Equal("Durchführung des AD-Security-Checks", de.Method.Title);

        var en = Build(Input(), "en");
        Assert.Equal("Active Directory Security", en.Subject);
        Assert.Equal("Know where your Active Directory stands", en.Claim);
        Assert.Equal("Your directory.", en.Closing);
        Assert.Equal("How the AD security check is performed", en.Method.Title);
    }

    [Fact]
    public void The_method_has_five_steps_and_six_scale_lines_in_both_languages()
    {
        var de = Build(Input(), "de").Method;
        Assert.Equal(new[] { "Vorbereitung", "Datenerhebung", "Analyse", "Bewertung", "Bericht" }, de.Steps.Select(s => s.Title));
        Assert.Equal("Festlegung von Domäne und Prüfkonto; Abstimmung mit dem SOC", de.Steps[0].Text);
        Assert.Equal("Befunde, Maßnahmenplan und manuelle Prüfpunkte", de.Steps[4].Text);
        // one line per display status: a warning is not met and a partly assessed check is rated by its outcome, so neither has a line
        Assert.Equal(new[] { "pass", "fail", "accepted", "manual", "notAssessable", "notApplicable" }, de.Scale.Select(s => s.Status));
        Assert.Equal("Anforderung vollständig umgesetzt.", de.Scale[0].Text);
        Assert.Equal("Erfüllt", de.Scale[0].Label);
        Assert.Equal("Nicht erfüllt", de.Scale[1].Label);

        var en = Build(Input(), "en").Method;
        Assert.Equal(new[] { "Preparation", "Collection", "Analysis", "Rating", "Report" }, en.Steps.Select(s => s.Title));
        Assert.Equal("Read-only access to LDAP and SYSVOL, optionally the registry of DCs and CAs", en.Steps[1].Text);
        Assert.Equal(6, en.Scale.Count);
        Assert.Equal("The checked component is not present in the environment.", en.Scale[5].Text);
        Assert.Equal("Not applicable", en.Scale[5].Label);
    }

    [Fact]
    public void The_analysis_step_counts_the_checks_and_areas_with_singular_and_plural()
    {
        Assert.Equal("2 automatisierte Checks in 3 Prüfgebieten", Build(Input(), "de").Method.Steps[2].Text);
        Assert.Equal("2 automated checks in 3 audit areas", Build(Input(), "en").Method.Steps[2].Text);
        var one = Input(new[] { F("AD-0501") }, areas: 1);
        Assert.Equal("1 automatisierter Check in 1 Prüfgebiet", Build(one, "de").Method.Steps[2].Text);
        Assert.Equal("1 automated check in 1 audit area", Build(one, "en").Method.Steps[2].Text);
    }

    [Fact]
    public void The_attack_paths_are_named_only_when_the_run_has_the_attack_path_analysis()
    {
        Assert.Equal("CVSS-gewichteter Index je Prüfgebiet und gesamt", Build(Input(), "de").Method.Steps[3].Text);
        Assert.Equal("CVSS weighted index per audit area and overall", Build(Input(), "en").Method.Steps[3].Text);
        var advanced = Input(new[] { F("AD-0501"), F("ad-1301") });
        Assert.Equal("CVSS-gewichteter Index je Prüfgebiet und gesamt, Angriffspfade zu Tier 0", Build(advanced, "de").Method.Steps[3].Text);
        Assert.Equal("CVSS weighted index per audit area and overall, attack paths to Tier 0", Build(advanced, "en").Method.Steps[3].Text);
    }

    [Fact]
    public void The_notes_name_the_passive_mode_and_the_collection_warnings_only_when_they_apply()
    {
        var de = Build(Input(), "de").Method.Notes;
        Assert.Equal(4, de.Count);
        Assert.StartsWith("Der Index (0–100) ergibt sich", de[0]);
        Assert.Equal("Nicht bewertbare und nicht zutreffende Checks fließen nicht in den Index ein.", de[1]);
        Assert.DoesNotContain(de, n => n.Contains("vertraulich") || n.Contains("technischen Anhang"));

        var passive = Build(Input(passive: true, warnings: 1), "de").Method.Notes;
        Assert.Equal("Passiver Modus: Prüfungen, die eine Verbindung zu einzelnen Servern benötigen, wurden übersprungen.", passive[4]);
        Assert.Equal("1 Hinweis der Datenerhebung (z. B. ein nicht lesbarer Bereich) liegt in der Befund-JSON vor.", passive[5]);

        var en = Build(Input(warnings: 3), "en").Method.Notes;
        Assert.Equal(5, en.Count);
        Assert.Equal("3 collection warnings (for example unreadable parts) are listed in the findings JSON.", en[4]);
        Assert.Equal("1 collection warning (for example an unreadable part) is listed in the findings JSON.", Build(Input(warnings: 1), "en").Method.Notes[4]);
        Assert.Equal("Passive mode: checks that need a connection to individual servers were skipped.", Build(Input(passive: true), "en").Method.Notes[4]);
        Assert.Equal("3 Hinweise der Datenerhebung (z. B. nicht lesbare Bereiche) liegen in der Befund-JSON vor.", Build(Input(warnings: 3), "de").Method.Notes[4]);
    }

    // ---------------------------------------------------------------- identifiers

    [Fact]
    public void The_identifier_table_lists_only_the_families_of_the_run_in_their_order()
    {
        var ids = Build(Input(new[] { F("PKI-ESC10"), F("ad-0705"), F("AD-0929") }), "en").Method.Identifiers;
        Assert.Equal(new[] { "AD-aann", "AD-0623 to AD-0626, AD-0921 to AD-0936", "PKI-ESCn" }, ids.Select(i => i.Id));
        Assert.StartsWith("Checks of the scanner: aa is the audit area", ids[0].Meaning);

        // the comparisons with a baseline have a row of their own, the numbers next to them have not
        Assert.StartsWith("AD-0623", Assert.Single(Build(Input(new[] { F("AD-0623"), F("AD-0936") }), "de").Method.Identifiers).Id);
        Assert.Equal("AD-bbnn", Assert.Single(Build(Input(new[] { F("AD-0622"), F("AD-0920") }), "de").Method.Identifiers).Id);
    }

    [Fact]
    public void The_baseline_conflict_note_needs_both_baselines_of_the_domain_controllers()
    {
        Assert.Empty(Build(Input(new[] { F("AD-0623"), F("AD-0929") }), "de").Method.IdentifierNotes);
        Assert.Empty(Build(Input(new[] { F("AD-0921"), F("AD-0929") }), "en").Method.IdentifierNotes);
        var de = Build(Input(new[] { F("AD-0623"), F("ad-0922") }), "de").Method.IdentifierNotes;
        Assert.StartsWith("AD-0623 bis AD-0626 und AD-0921 bis AD-0928 vergleichen dieselben Gruppenrichtlinien", Assert.Single(de));
        var en = Build(Input(new[] { F("AD-0623"), F("AD-0922") }), "en").Method.IdentifierNotes;
        Assert.EndsWith("Which baseline is binding is for the organisation to decide.", Assert.Single(en));
    }

    // ---------------------------------------------------------------- collective notes

    [Fact]
    public void Three_consecutive_checks_with_the_same_reason_get_one_note_with_a_range()
    {
        var findings = new[]
        {
            NotReadable("AD-0931", "No Windows 11 GPO found. "),
            NotReadable("AD-0929", "No Windows 11 GPO found."),
            F("AD-0930", "Error", "complete", "No Windows 11 GPO found."),
        };
        var de = Assert.Single(Build(Input(findings), "de").CollectiveNotes);
        Assert.Equal(new[] { "AD-0929", "AD-0930", "AD-0931" }, de.Ids);
        Assert.Equal("Hinweis: Die Prüfungen AD-0929 bis AD-0931 (CIS Windows 11) konnten nicht bewertet werden: No Windows 11 GPO found.", de.Text);
        var en = Assert.Single(Build(Input(findings), "en").CollectiveNotes);
        Assert.Equal("Note: The checks AD-0929 to AD-0931 (CIS Windows 11) could not be assessed: No Windows 11 GPO found.", en.Text);
    }

    [Fact]
    public void Checks_that_are_not_consecutive_are_listed()
    {
        var findings = new[] { NotReadable("AD-0936", "x"), NotReadable("AD-0930", "x"), NotReadable("AD-0933", "x") };
        Assert.Equal("Hinweis: Die Prüfungen AD-0930, AD-0933 und AD-0936 (CIS Windows 11) konnten nicht bewertet werden: x.",
            Assert.Single(Build(Input(findings), "de").CollectiveNotes).Text);
        var two = new[] { NotReadable("AD-0930", "x"), NotReadable("AD-0929", "x") };
        Assert.Equal("Note: The checks AD-0929 and AD-0930 (CIS Windows 11) could not be assessed: x.",
            Assert.Single(Build(Input(two), "en").CollectiveNotes).Text);
    }

    [Fact]
    public void Only_groups_of_two_or_more_not_assessable_checks_of_the_family_get_a_note()
    {
        var findings = new[]
        {
            NotReadable("AD-0929", "alone"),                    // a group of one
            F("AD-0930", "Fail", "complete", "same"),           // rated
            F("AD-0931", "Fail", "notReadable", "same"),        // not readable wins over the outcome
            F("AD-0932", "NotApplicable", "notPresent", "same"),// not applicable, not "not assessable"
            F("AD-0933", "Warning", "partial", "same"),         // partly assessed
            NotReadable("AD-0623", "same"),                     // not a collective family
            NotReadable("AD-0934", "   "),                      // no summary
            NotReadable("AD-0935", "")
        };
        Assert.Empty(Build(Input(findings), "de").CollectiveNotes);
        Assert.Single(Build(Input(findings.Append(NotReadable("AD-0936", "same")).ToList()), "de").CollectiveNotes);
    }

    [Fact]
    public void The_notes_follow_the_first_appearance_of_their_group()
    {
        var findings = new[] { NotReadable("AD-0936", "b"), NotReadable("AD-0929", "a"), NotReadable("AD-0930", "a"), NotReadable("AD-0935", "b") };
        var notes = Build(Input(findings), "en").CollectiveNotes;
        Assert.Equal(2, notes.Count);
        Assert.Equal(new[] { "AD-0935", "AD-0936" }, notes[0].Ids);
        Assert.Equal(new[] { "AD-0929", "AD-0930" }, notes[1].Ids);
    }

    // ---------------------------------------------------------------- plan note

    [Fact]
    public void The_plan_note_names_the_first_package_without_a_change_of_the_index()
    {
        Assert.Equal(string.Empty, Build(Input(), "de").PlanNote);
        var packages = new[] { new ReportPlanPackage(40, 45), new ReportPlanPackage(49, 49), new ReportPlanPackage(50, 50) };
        Assert.Equal("Solange kritische Befunde offen sind, begrenzen sie den Gesamtindex (Deckelung). Der Gesamtindex steigt daher erst, wenn alle "
                     + "kritischen Befunde behoben sind; bis dahin können Arbeitspakete keine Veränderung des Index zeigen (z. B. „49 → 49“), obwohl sie Risiken beseitigen.",
            Build(Input(packages: packages), "de").PlanNote);
        Assert.Equal("As long as critical findings are open, they cap the overall index. The overall index therefore rises only when all critical findings are "
                     + "fixed; until then work packages can show no change of the index (for example \"49 → 49\") although they remove risks.",
            Build(Input(packages: packages), "en").PlanNote);
        var changing = new[] { new ReportPlanPackage(40, 45) };
        Assert.Contains("keine Veränderung des Index zeigen, obwohl", Build(Input(packages: changing), "de").PlanNote);
        Assert.Contains("no change of the index although", Build(Input(packages: changing), "en").PlanNote);
    }

    // ---------------------------------------------------------------- profile, mode, leads and attack paths

    [Fact]
    public void The_profile_badge_and_file_prefix_follow_the_profile()
    {
        var content = Build(Input(), "de");
        Assert.Equal("Active Directory", content.Profile);
        Assert.Equal("AD Security Check", content.Badge);
        Assert.Equal("ad-security-scanner", content.FilePrefix);
    }

    [Fact]
    public void The_mode_is_simulation_before_passive_before_live()
    {
        Assert.Equal("Simulation", Build(Input(simulation: true, passive: true), "de").Mode);
        Assert.Equal("Simulation", Build(Input(simulation: true), "en").Mode);
        Assert.Equal("Passiv (LDAP/SYSVOL)", Build(Input(passive: true), "de").Mode);
        Assert.Equal("Passive (LDAP/SYSVOL)", Build(Input(passive: true), "en").Mode);
        Assert.Equal("Live", Build(Input(), "de").Mode);
        Assert.Equal("Live", Build(Input(), "en").Mode);
    }

    [Fact]
    public void The_areas_lead_names_the_profile_and_counts_with_singular_and_plural()
    {
        Assert.Equal("Der Check bewertet 3 Prüfgebiete mit 2 automatisierten Checks. Der Index je Prüfgebiet reicht von 0 bis 100 und gewichtet jeden Check nach seiner Schwere (CVSS).",
            Build(Input(), "de").AreasLead);
        Assert.Equal("The check rates 3 audit areas with 2 automated checks. The index per audit area ranges from 0 to 100 and weights each check by its severity (CVSS).",
            Build(Input(), "en").AreasLead);
        var one = Input(new[] { F("AD-0501") }, areas: 1);
        Assert.StartsWith("Der Check bewertet 1 Prüfgebiet mit 1 automatisierten Check. ", Build(one, "de").AreasLead);
        Assert.StartsWith("The check rates 1 audit area with 1 automated check. ", Build(one, "en").AreasLead);
    }

    [Fact]
    public void The_plan_lead_names_the_index_of_today_and_the_manual_review_lead_is_one_sentence()
    {
        Assert.EndsWith("Der Index nach jedem Paket zeigt die Wirkung (heute 62).", Build(Input(indexNow: 62), "de").PlanLead);
        Assert.StartsWith("Die offenen Befunde sind zu Arbeitspaketen mit gemeinsamer Ursache zusammengefasst", Build(Input(), "de").PlanLead);
        Assert.Equal("The open findings are grouped into work packages with a common cause and ordered in three phases: first the paths to domain takeover, then the attack surface, "
                     + "finally hardening and operations. The index after each package shows the effect (today 49).", Build(Input(), "en").PlanLead);
        Assert.Equal("Konzepte, Prozesse und der installierte Patch-Stand sind im Verzeichnis nicht sichtbar.", Build(Input(), "de").ManualReviewLead);
        Assert.Equal("Concepts, processes and the installed patch level are not visible in the directory.", Build(Input(), "en").ManualReviewLead);
    }

    [Fact]
    public void The_attack_path_texts_are_written()
    {
        var de = Build(Input(), "de").AttackPaths;
        Assert.Equal("Angriffspfade zu Tier 0", de.Title);
        Assert.StartsWith("Kürzeste Wege von Konten und Gruppen außerhalb von Tier 0 zu Tier 0", de.Lead);
        Assert.Equal("Tier 0", de.Target);
        Assert.Equal("jedes Konto der Domäne", de.BroadEntry);
        Assert.Equal("Die Angriffspfadanalyse hat keinen Pfad zu Tier 0 gefunden.", de.None);
        Assert.Equal("Die Angriffspfadanalyse wurde nicht ausgeführt.", de.NotRun);
        var en = Build(Input(), "en").AttackPaths;
        Assert.Equal("Attack paths to Tier 0", en.Title);
        Assert.EndsWith("Each step is a permission or membership an attacker can abuse.", en.Lead);
        Assert.Equal("Tier 0", en.Target);
        Assert.Equal("every account of the domain", en.BroadEntry);
        Assert.Equal("The attack path analysis found no path to Tier 0.", en.None);
        Assert.Equal("The attack path analysis was not run.", en.NotRun);
    }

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
    [InlineData("en")]
    [InlineData("de")]
    public async Task The_findings_file_carries_the_report_content_built_from_the_file(string language)
    {
        var root = await RunAsync(language);
        Assert.Equal("4.0", root.GetProperty("metadata").GetProperty("schemaVersion").GetString());
        var content = root.GetProperty("reportContent");
        Assert.Equal("Active Directory Security", content.GetProperty("subject").GetString());
        Assert.Equal(language == "de" ? "Ihr Active Directory." : "Your directory.", content.GetProperty("closing").GetString());

        var findings = root.GetProperty("items").EnumerateArray().ToList();
        var areas = root.GetProperty("areas").GetArrayLength();
        var steps = content.GetProperty("method").GetProperty("steps").EnumerateArray().ToList();
        Assert.Equal(5, steps.Count);
        Assert.Equal(language == "de" ? $"{findings.Count} automatisierte Checks in {areas} Prüfgebieten" : $"{findings.Count} automated checks in {areas} audit areas",
            steps[2].GetProperty("text").GetString());
        Assert.Contains(findings, f => f.GetProperty("id").GetString() == "AD-1301");
        Assert.Contains("Tier 0", steps[3].GetProperty("text").GetString());

        // the collective notes (notes[], key "collective") quote the summaries as they are written to the file
        Assert.False(content.TryGetProperty("collectiveNotes", out _));
        var notes = root.GetProperty("notes").EnumerateArray().ToList();
        foreach (var note in notes)
        {
            Assert.Equal("collective", note.GetProperty("key").GetString());
            var ids = note.GetProperty("ids").EnumerateArray().Select(i => i.GetString()).ToList();
            Assert.True(ids.Count >= 2);
            var summary = findings.First(f => f.GetProperty("id").GetString() == ids[0]).GetProperty("summary").GetString()!.Trim().TrimEnd(' ', '.');
            Assert.EndsWith($": {summary}.", note.GetProperty("text").GetString());
        }

        var packages = root.GetProperty("actionPlan").GetProperty("phases").EnumerateArray().SelectMany(p => p.GetProperty("packages").EnumerateArray()).ToList();
        Assert.False(content.TryGetProperty("planNote", out _));
        Assert.Equal(packages.Count > 0, root.GetProperty("actionPlan").GetProperty("note").GetString()!.Length > 0);
        var scale = content.GetProperty("method").GetProperty("scale").EnumerateArray().ToList();
        Assert.Equal(new[] { "pass", "fail", "accepted", "manual", "notAssessable", "notApplicable" }, scale.Select(s => s.GetProperty("status").GetString()));
        Assert.All(scale, s => Assert.False(string.IsNullOrWhiteSpace(s.GetProperty("label").GetString())));
        Assert.All(scale, s => Assert.False(string.IsNullOrWhiteSpace(s.GetProperty("text").GetString())));

        Assert.Equal("Active Directory", content.GetProperty("profile").GetString());
        Assert.Equal("AD Security Check", content.GetProperty("badge").GetString());
        Assert.Equal("ad-security-scanner", content.GetProperty("filePrefix").GetString());
        Assert.Equal("Simulation", content.GetProperty("mode").GetString());
        Assert.StartsWith(language == "de" ? $"Der Check bewertet {areas} Prüfgebiete mit {findings.Count} automatisierten Checks." : $"The check rates {areas} audit areas with {findings.Count} automated checks.",
            content.GetProperty("areasLead").GetString());
        var indexNow = root.GetProperty("actionPlan").GetProperty("scoreNow").GetInt32();
        Assert.EndsWith(language == "de" ? $"(heute {indexNow})." : $"(today {indexNow}).", content.GetProperty("planLead").GetString());
        Assert.Equal(6, content.GetProperty("attackPaths").EnumerateObject().Count());
    }
}
