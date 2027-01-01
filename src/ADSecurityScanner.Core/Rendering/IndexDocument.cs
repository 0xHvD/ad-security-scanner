using System.Globalization;
using System.Text;
using System.Text.Json;
using ADSecurityScanner.Core.History;
using ADSecurityScanner.Core.Localization;
using ADSecurityScanner.Core.Models;
using ADSecurityScanner.Core.Reporting;
using ADSecurityScanner.Core.Scoring;
using static ADSecurityScanner.Core.Rendering.HtmlText;

namespace ADSecurityScanner.Core.Rendering;

/// <summary>
/// The index document: the measured index of all runs of a domain, as HTML, Markdown and JSON next to the findings file. The JSON, which the page
/// also holds, has the results of every run, so a later scan can continue the document without the older reports (docs/TIMELINE.md).
/// </summary>
internal sealed class IndexDocument
{
    /// <summary>Added to the name of the findings file.</summary>
    public const string Suffix = "-index";

    private readonly FindingsModel _doc;
    private readonly DocumentOptions _options;
    private readonly Timeline _timeline;
    private readonly IReadOnlyDictionary<string, Item> _items;

    public IndexDocument(FindingsModel document, DocumentOptions options, Timeline timeline)
    {
        _doc = document;
        _options = options;
        _timeline = timeline;
        _items = document.Items.DistinctBy(i => i.Id.ToUpperInvariant()).ToDictionary(i => i.Id, StringComparer.OrdinalIgnoreCase);
    }

    public static string StemOf(string findingsPath) =>
        Path.Combine(Path.GetDirectoryName(findingsPath) ?? string.Empty, ReportOutput.StemOf(findingsPath) + Suffix);

    /// <summary>Writes the three files. The findings file is already on the disk, so a failure is reported and gives <c>false</c>.</summary>
    public static async Task<bool> WriteAsync(string findingsPath, DocumentOptions options, Timeline timeline, TextWriter output, TextWriter error)
    {
        try
        {
            var document = new IndexDocument(new FindingsModel(await File.ReadAllTextAsync(findingsPath)), options, timeline);
            var stem = StemOf(findingsPath);
            await OutputProtection.WriteTextAsync(stem + ".json", document.Json());
            await OutputProtection.WriteTextAsync(stem + ".html", document.Render());
            await OutputProtection.WriteTextAsync(stem + ".md", document.RenderMarkdown());
            output.WriteLine(string.Format(Loc.T("Index dashboard written to {0} (.json and .md next to it)"), stem + ".html"));
            return true;
        }
        catch (Exception ex)
        {
            error.WriteLine($"[ERROR] The index dashboard of '{findingsPath}' could not be written: {ex.Message} The findings file is complete.");
            return false;
        }
    }

    private string L(string german, string english) => _doc.German ? german : english;

    private string Customer => Blank(_options.Customer) ? _doc.TargetName : _options.Customer!;

    private IReadOnlyList<TimelinePoint> Points => _timeline.Points;

    // ---------------------------------------------------------------- data

    private object Model() => new
    {
        metadata = new
        {
            documentKind = RunFile.IndexKind,
            formatVersion = 1,
            tool = new { name = ToolInfo.AdName, version = ToolInfo.Version() },
            domain = _timeline.Runs[^1].Domain,
            simulation = _timeline.Runs[^1].Simulation,
            completedAt = _timeline.Runs[^1].At,
            language = _doc.German ? "de" : "en"
        },
        runs = _timeline.Runs.Select((run, i) => new
        {
            at = run.At,
            source = run.Source,
            index = Points[i].Index,
            openFindings = Points[i].OpenFindings,
            criticalFailures = Points[i].CriticalFailures,
            assessed = Points[i].Assessed,
            recordedIndex = run.RecordedIndex,
            scoringModel = run.ScoringModel,
            findings = run.Findings.Select(f => new { id = f.Id, category = f.Category, severity = f.Severity.ToString(), outcome = f.Outcome.ToString(), postureWeight = f.Weight })
        })
    };

    public string Json() => JsonSerializer.Serialize(Model(), new JsonSerializerOptions { WriteIndented = true });

    private sealed record AreaRow(string Code, string Title, int? First, int? Previous, int? Now);

    private IEnumerable<AreaRow> AreaRows()
    {
        foreach (var area in _doc.Areas)
        {
            var ids = area.ItemIds.ToHashSet(StringComparer.OrdinalIgnoreCase);
            int? Index(RunSnapshot run)
            {
                var score = PostureScoring.Score(run.Findings.Where(f => ids.Contains(f.Id)).Select(f => (f.Weight, f.Outcome)));
                return score.Assessed == 0 ? null : score.Index;
            }

            yield return new AreaRow(area.Id, area.Title, Index(_timeline.Runs[0]), Index(_timeline.Runs[^2]), Index(_timeline.Runs[^1]));
        }
    }

    private sealed record FindingRow(string Id, string Title, string Severity, FindingTrend? Trend);

    private IEnumerable<(string Title, string Text, bool Open, IReadOnlyList<FindingRow> Rows)> Lists()
    {
        var change = _timeline.Change!;
        IReadOnlyList<FindingRow> Rows(IEnumerable<string> ids) => ids
            .Select(id => (Id: id, Item: _items.GetValueOrDefault(id)))
            .OrderByDescending(x => x.Item?.SeverityRank ?? 0).ThenBy(x => x.Id, StringComparer.Ordinal)
            .Select(x => new FindingRow(x.Id, x.Item?.Title ?? string.Empty, x.Item?.Severity ?? string.Empty, _timeline.TrendOf(x.Id))).ToList();

        yield return (L("Behoben", "Fixed"), L("Beim letzten Scan offen, jetzt erfüllt", "Open in the previous scan, met now"), false, Rows(change.Resolved));
        yield return (L("Neu", "New"), L("Beim letzten Scan erfüllt, jetzt offen", "Met in the previous scan, open now"), true, Rows(change.New));
        yield return (L("Wieder offen", "Back again"), L("War schon einmal behoben", "Had been fixed before"), true, Rows(change.Regressed));
        yield return (L("Erstmals geprüft", "Checked for the first time"), L("Jetzt offen; kein früherer Scan hat diese Checks bewertet", "Open now; no earlier scan assessed these checks"), true, Rows(change.NewChecks));
        yield return (L("Weiterhin offen", "Still open"), L("Beim letzten Scan und jetzt offen", "Open in the previous scan and now"), true, Rows(change.Persistent));
    }

    private string SeverityLabel(string severity) => severity.ToLowerInvariant() switch
    {
        "critical" => L("Kritisch", "Critical"),
        "high" => L("Hoch", "High"),
        "medium" => L("Mittel", "Medium"),
        "low" => L("Niedrig", "Low"),
        _ => "–"
    };

    private string OpenDays(FindingTrend? trend) => trend?.OpenSince is null ? "–" : (trend.SinceIsLowerBound ? "≥ " : string.Empty) + trend.DaysOpen;

    private static string Number(int? value) => value?.ToString(CultureInfo.InvariantCulture) ?? "–";

    private static string Signed(int? change) => change switch { null => "–", > 0 => $"+{change}", 0 => "±0", _ => $"−{-change}" };

    private string SourceOf(int i) => i == Points.Count - 1 ? L("dieser Scan", "this scan") : _timeline.Runs[i].Source;

    private string ChangeText() => _timeline.Change is { CommonChecks: > 0 } c
        ? L($"Über die {c.CommonChecks} Checks, die beide Scans bewertet haben: {c.IndexBefore} → {c.IndexNow}", $"Over the {c.CommonChecks} checks that both scans assessed: {c.IndexBefore} → {c.IndexNow}")
        : string.Empty;

    private IEnumerable<string> Notes()
    {
        using var language = Loc.Use(_doc.German ? "de" : "en");
        return _timeline.Notes.Select(n => Loc.T(n)).Select(n => n[(n.IndexOf(']') + 1)..].Trim()).ToList();
    }

    private (string Label, string Value, bool Critical)[] Kpis()
    {
        var change = _timeline.Change!;
        return new[]
        {
            (L("Scans", "Scans"), Number(Points.Count), false),
            (L("Seit dem ersten Scan", "Since the first scan"), Signed(Points[^1].Index - Points[0].Index), Points[^1].Index < Points[0].Index),
            (L("Seit dem letzten Scan", "Since the previous scan"), Signed(Points[^1].Index - Points[^2].Index), Points[^1].Index < Points[^2].Index),
            (L("Behoben", "Fixed"), Number(change.Resolved.Count), false),
            (L("Neu", "New"), Number(change.New.Count), change.New.Count > 0),
            (L("Wieder offen", "Back again"), Number(change.Regressed.Count), change.Regressed.Count > 0),
            (L("Überfällig", "Overdue"), Number(_timeline.Overdue), _timeline.Overdue > 0),
            (L("Median Tage bis Behebung", "Median days to fix"), Number(_timeline.MedianDaysToFix), false)
        };
    }

    private string[] RunHead => new[] { L("Scan", "Scan"), "Index", L("Änderung", "Change"), L("Nicht erfüllte Checks", "Checks not met"), L("Davon kritisch", "Of these critical"), L("Bewertete Checks", "Assessed checks"), L("Quelle", "Source") };

    private IEnumerable<string[]> RunRows() => Enumerable.Range(0, Points.Count).Reverse().Select(i => new[]
    {
        DateLong(Points[i].At, _doc.German), Number(Points[i].Index), i == 0 ? "–" : Signed(Points[i].Index - Points[i - 1].Index), Number(Points[i].OpenFindings),
        Number(_timeline.Runs[i].Findings.Count(f => f.IsOpen && f.Severity == CheckSeverity.Critical)), Number(Points[i].Assessed), SourceOf(i)
    });

    private string[] AreaHead => new[] { L("Prüfgebiet", "Audit area"), L("Erster Scan", "First scan"), L("Letzter Scan", "Previous scan"), L("Jetzt", "Now"), L("Änderung", "Change") };

    private IEnumerable<string[]> AreaCells() => AreaRows().Select(a => new[] { $"{a.Code} {a.Title}", Number(a.First), Number(a.Previous), Number(a.Now), Signed(a.Now - a.Previous) });

    private string[] FindingHead(bool open) => new[] { "ID", L("Befund", "Finding"), L("Schwere", "Severity") }.Concat(open ? new[] { L("Tage offen", "Days open") } : Array.Empty<string>()).ToArray();

    private IEnumerable<string[]> FindingCells(IEnumerable<FindingRow> rows, bool open) => rows.Select(r => new[] { r.Id, r.Title, SeverityLabel(r.Severity) }
        .Concat(open ? new[] { OpenDays(r.Trend) + (r.Trend?.Overdue == true ? L(" · überfällig", " · overdue") : string.Empty) } : Array.Empty<string>()).ToArray());

    // ---------------------------------------------------------------- page

    /// <summary>The page is plain HTML and SVG; it needs no script.</summary>
    public string Render()
    {
        var domain = _timeline.Runs[^1].Domain;
        var title = L("Index-Verlauf", "Index over time");
        var html = new StringBuilder();
        html.Append($"""<!doctype html><html lang="{(_doc.German ? "de" : "en")}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="light">""")
            .Append($"<title>{Esc($"{_doc.Title} · {title} · {Customer}")}</title><style>").Append(DocumentAssets.StyleSheet("dashboard.css")).Append('\n').Append(DocumentAssets.Text("dashboard-index.css"))
            .Append("""</style></head><body><div class="spectrum"></div><main class="main index-page"><header class="view-head"><div><div class="eyebrow">""").Append(Esc(_doc.Title))
            .Append(_doc.Simulation ? $"""<span class="sim-banner">{L("Simulation – Demodaten", "Simulation – demo data")}</span>""" : string.Empty)
            .Append($"""</div><h1>{title}</h1></div><div class="meta">{Esc(Customer)}<br>{L("Domäne", "Domain")}: {Esc(domain)}<br>{Esc(DateLong(Points[^1].At, _doc.German))}""")
            .Append(Blank(_options.Author) ? string.Empty : $"<br>{Esc(_options.Author)}").Append("""</div></header><div class="grid g-12">""");

        html.Append($"""<section class="panel span-12"><div class="hero"><div class="index-now"><b>{Points[^1].Index}</b><span>/ 100 · {PostureScoring.Grade(Points[^1].Index)}</span></div><div class="kpis">""");
        foreach (var (label, value, critical) in Kpis())
        {
            html.Append($"""<div class="kpi"><div class="k">{Esc(label)}</div><div class="v{(critical ? " crit" : string.Empty)}">{Esc(value)}</div></div>""");
        }

        html.Append("</div></div></section>");
        Panel(html, L("Gemessener Index je Scan", "Measured index of every scan"), ChangeText(), Chart());
        Panel(html, L("Alle Scans", "All scans"), L("Jeder Scan ist mit dem heutigen Bewertungsmodell neu gerechnet", "Every scan is scored again with the model of today"), Table(RunHead, RunRows(), 1, 5));
        Panel(html, L("Index je Prüfgebiet", "Index per audit area"), string.Empty, Table(AreaHead, AreaCells(), 1, 4));
        foreach (var list in Lists().Where(l => l.Rows.Count > 0))
        {
            Panel(html, $"{list.Title} ({list.Rows.Count})", list.Text, Table(FindingHead(list.Open), FindingCells(list.Rows, list.Open), 3, 3));
        }

        if (Notes().ToList() is { Count: > 0 } notes)
        {
            Panel(html, L("Nicht berücksichtigte Dateien", "Files that are not part of the index"), string.Empty, "<ul>" + string.Concat(notes.Select(n => $"<li>{Esc(n)}</li>")) + "</ul>");
        }

        return html.Append("""</div></main><script type="application/json" id="dashboard-data">""").Append(ScriptJson(Model())).Append("</script></body></html>").ToString();
    }

    private static void Panel(StringBuilder html, string title, string sub, string body) => html
        .Append($"""<section class="panel span-12"><div class="panel-head"><div><h3>{Esc(title)}</h3>""")
        .Append(sub.Length > 0 ? $"""<div class="sub">{Esc(sub)}</div>""" : string.Empty).Append("</div></div>").Append(body).Append("</section>");

    /// <summary>A table; the columns from <paramref name="firstNumber"/> to <paramref name="lastNumber"/> are numbers.</summary>
    private static string Table(string[] head, IEnumerable<string[]> rows, int firstNumber, int lastNumber)
    {
        string Cells(string tag, string[] cells) => "<tr>" + string.Concat(cells.Select((c, i) => $"<{tag}{(i >= firstNumber && i <= lastNumber ? " class=\"num\"" : string.Empty)}>{Esc(c)}</{tag}>")) + "</tr>";
        return $"""<div class="table-wrap"><table class="data-table"><thead>{Cells("th", head)}</thead><tbody>{string.Concat(rows.Select(r => Cells("td", r)))}</tbody></table></div>""";
    }

    /// <summary>The index of every scan at its date.</summary>
    private string Chart()
    {
        const double width = 1100, height = 260, left = 52, right = 30, top = 26, bottom = 30;
        var span = (Points[^1].At - Points[0].At).TotalSeconds;
        double X(int i) => left + (width - left - right) * (span > 0 ? (Points[i].At - Points[0].At).TotalSeconds / span : (double)i / (Points.Count - 1));
        double Y(double value) => top + (height - top - bottom) * (1 - value / 100);
        static string N(double value) => value.ToString("0.#", CultureInfo.InvariantCulture);

        var svg = new StringBuilder($"""<svg class="index-chart" viewBox="0 0 {N(width)} {N(height)}" role="img" aria-label="{Esc(string.Join(", ", Points.Select(p => $"{DateShort(p.At, _doc.German)}: {p.Index}")))}">""");
        foreach (var line in new[] { 0, 25, 50, 75, 100 })
        {
            svg.Append($"""<line x1="{N(left)}" x2="{N(width - right)}" y1="{N(Y(line))}" y2="{N(Y(line))}" stroke="#e8e6e1"/><text class="axis-label" x="{N(left - 8)}" y="{N(Y(line) + 4)}" text-anchor="end">{line}</text>""");
        }

        svg.Append($"""<polyline points="{string.Join(' ', Points.Select((p, i) => $"{N(X(i))},{N(Y(p.Index))}"))}" fill="none" stroke="#6e2dc8" stroke-width="2.5" stroke-linejoin="round"/>""");
        var labelled = double.NegativeInfinity;
        for (var i = 0; i < Points.Count; i++)
        {
            var last = i == Points.Count - 1;
            svg.Append($"""<circle cx="{N(X(i))}" cy="{N(Y(Points[i].Index))}" r="6" fill="{(last ? "#b40f82" : "#6e2dc8")}" stroke="#fff" stroke-width="2"><title>{Esc($"{DateLong(Points[i].At, _doc.German)}: {Points[i].Index}")}</title></circle>""");

            // scans close to each other: only the labels that have room; the last one always has its label
            if (last || (X(i) - labelled >= 80 && X(Points.Count - 1) - X(i) >= 80))
            {
                labelled = X(i);
                var anchor = i == 0 ? "start" : last ? "end" : "middle";
                svg.Append($"""<text class="index-value" x="{N(X(i))}" y="{N(Y(Points[i].Index) - 12)}" text-anchor="{anchor}">{Points[i].Index}</text><text class="axis-label" x="{N(X(i))}" y="{N(height - 8)}" text-anchor="{anchor}">{Esc(DateShort(Points[i].At, _doc.German))}</text>""");
            }
        }

        return svg.Append("</svg>").ToString();
    }

    // ---------------------------------------------------------------- Markdown

    public string RenderMarkdown()
    {
        static string Cell(string value) => value.Replace("&", "&amp;").Replace("<", "&lt;").Replace("\\", "\\\\").Replace("|", "\\|").ReplaceLineEndings(" ");
        var text = new StringBuilder();
        void Rows(string[] head, IEnumerable<string[]> rows)
        {
            foreach (var row in rows.Prepend(head.Select(_ => "---").ToArray()).Prepend(head))
            {
                text.Append("| ").AppendJoin(" | ", row.Select(Cell)).Append(" |\n");
            }
        }

        text.Append($"# {Cell(_doc.Title)}: {L("Index-Verlauf", "Index over time")}\n\n- {L("Kunde", "Customer")}: {Cell(Customer)}\n- {L("Domäne", "Domain")}: {Cell(_timeline.Runs[^1].Domain)}\n- Index: {Points[^1].Index}\n");
        foreach (var (label, value, _) in Kpis())
        {
            text.Append($"- {label}: {value}\n");
        }

        text.Append($"\n## {L("Alle Scans", "All scans")}\n\n");
        Rows(RunHead, RunRows());
        text.Append($"\n## {L("Index je Prüfgebiet", "Index per audit area")}\n\n");
        Rows(AreaHead, AreaCells());
        foreach (var list in Lists().Where(l => l.Rows.Count > 0))
        {
            text.Append($"\n## {list.Title}\n\n{list.Text}\n\n");
            Rows(FindingHead(list.Open), FindingCells(list.Rows, list.Open));
        }

        if (Notes().ToList() is { Count: > 0 } notes)
        {
            text.Append($"\n## {L("Nicht berücksichtigte Dateien", "Files that are not part of the index")}\n\n").AppendJoin('\n', notes.Select(n => "- " + Cell(n))).Append('\n');
        }

        return text.ToString();
    }
}
