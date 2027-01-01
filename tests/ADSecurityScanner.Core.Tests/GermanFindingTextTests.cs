using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using ADSecurityScanner.Core.Adapters;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Localization;
using ADSecurityScanner.Core.Models;
using ADSecurityScanner.Core.Reporting;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>The German findings file has German findings: summary, affected objects, remediation and every section of every finding.</summary>
public class GermanFindingTextTests
{
    private static readonly HashSet<string> EnglishWords = new(StringComparer.Ordinal)
    {
        "the", "of", "to", "is", "are", "be", "for", "and", "or", "with", "that", "this", "which", "from", "by", "on", "as",
        "at", "not", "no", "it", "its", "can", "should", "may", "must", "only", "when", "where", "if", "than", "into", "have", "has", "been",
        "was", "were", "their", "there", "these", "those", "your", "you", "will", "all", "any", "each", "per", "also", "use", "used", "using"
    };

    private static readonly HashSet<string> GermanWords = new(StringComparer.Ordinal)
    {
        "der", "die", "das", "den", "dem", "des", "ein", "eine", "einer", "eines", "und", "oder", "mit", "von", "zu", "im", "ist", "sind",
        "für", "nicht", "kein", "keine", "auf", "als", "an", "bei", "auch", "wird", "werden", "wurde", "sollte", "können", "kann", "muss",
        "nur", "wenn", "wo", "aus", "nach", "über", "unter", "zum", "zur", "sich", "dass", "diese", "dieser", "dieses", "jede", "jeder",
        "haben", "hat", "sie", "es", "dann", "alle", "mehr", "bis", "noch", "wie", "während", "durch", "einem", "sensiblen", "großen"
    };

    private static bool LooksEnglish(string text)
    {
        if (Regex.IsMatch(text, @"^(\[Windows 11[^\]]*\] )?(GPB|CIS|CISW11|CISDEF)-") || text.StartsWith("http", StringComparison.OrdinalIgnoreCase) || Regex.IsMatch(text, @"\(T\d{4}") || Regex.IsMatch(text, @"\$_\.|^[A-Z][a-z]+-[A-Z][A-Za-z]+ "))
        {
            return false;   // the catalogs of the baselines keep the English names of the settings
        }

        var words = Regex.Matches(text.ToLowerInvariant(), @"[a-zäöüß]+").Select(m => m.Value).ToList();
        if (words.Count < 4)
        {
            return false;
        }

        var english = words.Count(EnglishWords.Contains);
        var german = words.Count(w => GermanWords.Contains(w) && !EnglishWords.Contains(w));
        return english >= 2 && german == 0 || english >= 4 && english > 2 * german;
    }

    private static string Plain(string html) => WebUtility.HtmlDecode(Regex.Replace(html, "<[^>]+>", " ")).Trim();

    private static async Task<JsonElement> GermanFindingsAsync()
    {
        var report = await new AssessmentEngine(CheckRegistry.CreateDefaultChecks(), new ActiveDirectoryAdapterFactory())
            .RunAsync(AssessmentContext.FromCommandLine(new[] { "--simulate", "--language", "de" }));
        var path = Path.Combine(Path.GetTempPath(), "adsecscan-de-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            await new JsonFindingsExporter().WriteFindingsAsync(report, path);
            return JsonDocument.Parse(await File.ReadAllTextAsync(path)).RootElement.Clone();
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>The lines of a Markdown narrative without fenced code blocks (commands and their comments are not translated).</summary>
    private static IEnumerable<string> ProseLines(string markdown)
    {
        var inCode = false;
        foreach (var line in markdown.Split('\n'))
        {
            if (line.TrimStart().StartsWith("```", StringComparison.Ordinal))
            {
                inCode = !inCode;
            }
            else if (!inCode)
            {
                yield return line;
            }
        }
    }

    // the texts of an entry: summary, recommendation and description in the core of the entry, the others under "check"
    private static readonly string[] TextFields =
    {
        "summary", "recommendation", "technicalBackground", "description", "extendedDescription", "detectionGuidance", "riskAndImpact", "validationSteps", "mitigationGuidance", "tierImpact"
    };

    /// <summary>A text of an entry of the findings file: from the core of the entry, else from its <c>check</c> part.</summary>
    private static string? Field(JsonElement item, string name) =>
        item.TryGetProperty(name, out var value) ? value.GetString() : item.GetProperty("check").GetProperty(name).GetString();

    [Fact]
    public async Task Every_finding_of_the_german_findings_file_is_written_in_german()
    {
        var root = await GermanFindingsAsync();
        var findings = root.GetProperty("items").EnumerateArray().ToList();
        Assert.True(findings.Count > 100);

        var english = new List<string>();
        foreach (var finding in findings)
        {
            var id = finding.GetProperty("id").GetString();
            var texts = new List<string> { finding.GetProperty("title").GetString()! };
            texts.AddRange(finding.GetProperty("check").GetProperty("details").EnumerateArray().Select(d => d.GetString()!));
            foreach (var field in TextFields)
            {
                if (Field(finding, field) is { Length: > 0 } text)
                {
                    // narratives are Markdown: judge each line on its own
                    texts.AddRange(ProseLines(text).Select(l => Plain(l.TrimStart('-', '*', ' ', '#', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '.'))));
                }
            }

            english.AddRange(texts.Where(t => !t.Contains("<pre", StringComparison.Ordinal) && LooksEnglish(t)).Distinct().Select(t => $"{id}: {t[..Math.Min(140, t.Length)]}"));
        }

        Assert.True(english.Count == 0, string.Join(Environment.NewLine, english.Take(25)));
    }

    [Fact]
    public async Task The_summary_and_affected_objects_of_a_finding_are_translated_with_the_names_kept()
    {
        var root = await GermanFindingsAsync();
        var finding = root.GetProperty("items").EnumerateArray().First(f => f.GetProperty("id").GetString() == "AD-0807");
        var check = finding.GetProperty("check");
        var card = finding.GetProperty("summary").GetString() + "\n" + string.Join("\n", check.GetProperty("details").EnumerateArray().Select(d => d.GetString())) + "\n" + finding.GetProperty("recommendation").GetString() + check.GetProperty("mitigationGuidance").GetString();

        Assert.Contains("AD-FS-Schlüssel und Dienstkonto: 2 Gefährdungen, 1 Warnungen.", card);
        Assert.Contains(@"LAB\Helpdesk Tier2 kann den AD-FS-Schlüssel lesen", card);   // the name of the account is not translated
        Assert.Contains("svc_adfs: statisches Dienstkontokennwort seit 640 Tagen unverändert", card);
        Assert.Contains("Den Lesezugriff auf die DKM-Schlüsselobjekte", card);
    }

    // ---------------------------------------------------------------- the sentence templates

    private static string T(string english)
    {
        using (Loc.Use("de"))
        {
            return Loc.T(english);
        }
    }

    [Fact]
    public void A_template_keeps_the_names_and_numbers_and_translates_the_sentence()
    {
        Assert.Equal("svc_sql: statisches Dienstkontokennwort seit 640 Tagen unverändert; ein gruppenverwaltetes Dienstkonto verwenden",
            T("svc_sql: static service account password unchanged for 640 days; use a group managed service account"));
    }

    [Fact]
    public void A_part_marked_for_translation_is_translated_and_a_name_is_not()
    {
        // {1:t}: the reason is an English phrase, the name in {0} is a name from the directory
        Assert.Equal("legacyapp: Kennwort 1500 Tage alt, läuft nie ab", T("legacyapp: password 1500 days old, never expires"));
    }

    [Fact]
    public void A_template_matches_when_a_part_is_empty()
    {
        Assert.Equal("svc_a: Kennwortalter unbekannt, läuft nie ab", T("svc_a: password age unknown, never expires"));
    }

    [Fact]
    public void A_phrase_that_a_check_appends_is_translated_after_the_line_it_belongs_to()
    {
        Assert.EndsWith("[Kennwort läuft nie ab]", T("Administrator (groups: Domain Admins; last logon 2026-03-24 17:50:29Z) [password never expires]"));
    }

    [Fact]
    public void Sentences_joined_with_a_semicolon_are_translated_one_by_one()
    {
        var translated = T("Hardened UNC path \\\\*\\SYSVOL is not configured by Group Policy; Hardened UNC path \\\\*\\NETLOGON is not configured by Group Policy");

        Assert.DoesNotContain("is not configured", translated);
        Assert.Contains("Gehärteter UNC-Pfad \\\\*\\SYSVOL ist nicht per Gruppenrichtlinie konfiguriert; Gehärteter UNC-Pfad \\\\*\\NETLOGON ist nicht per Gruppenrichtlinie konfiguriert", translated);
    }

    [Fact]
    public void An_unknown_text_stays_as_it_is()
    {
        Assert.Equal("Something nobody translated yet", T("Something nobody translated yet"));
    }

    [Fact]
    public void English_is_never_changed()
    {
        using (Loc.Use("en"))
        {
            Assert.Equal("No account carries a privileged SID in its sIDHistory.", Loc.T("No account carries a privileged SID in its sIDHistory."));
        }
    }

    [Fact]
    public void Every_template_uses_only_holes_that_the_english_text_has()
    {
        using var stream = typeof(Loc).Assembly.GetManifestResourceStream("templates-de.json");
        Assert.NotNull(stream);
        using var document = JsonDocument.Parse(stream!);
        var problems = new List<string>();
        foreach (var entry in document.RootElement.GetProperty("templates").EnumerateObject())
        {
            var english = Regex.Matches(entry.Name, @"\{(\d+)\}").Select(m => m.Groups[1].Value).ToHashSet();
            var german = Regex.Matches(entry.Value.GetString()!, @"\{(\d+)(?::[tT])?\}").Select(m => m.Groups[1].Value).ToHashSet();
            if (!german.IsSubsetOf(english))
            {
                problems.Add(entry.Name);
            }
        }

        Assert.True(problems.Count == 0, string.Join(Environment.NewLine, problems));
    }

}
