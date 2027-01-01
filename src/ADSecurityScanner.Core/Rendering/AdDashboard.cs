using System.Globalization;
using System.Text.Json;
using ADSecurityScanner.Core.Reporting;
using static ADSecurityScanner.Core.Rendering.HtmlText;

namespace ADSecurityScanner.Core.Rendering;

/// <summary>The part of the dashboard that only the ad-security-scanner has: the audit areas, the details of a finding and the attack paths.</summary>
internal sealed class AdDashboard : DashboardRenderer
{
    /// <summary>Most affected objects listed per finding; the findings file has all of them.</summary>
    private const int MaxDetails = 250;

    /// <summary>The check whose findings are attack paths; they have a page of their own.</summary>
    private const string AttackPathCheckId = "AD-1301";

    public AdDashboard(FindingsModel document, DocumentOptions options) : base(document, options)
    {
    }

    protected override string ModuleCss => DocumentAssets.Text("dashboard-ad.css");

    protected override string ModuleScript => DocumentAssets.Text("dashboard-graph.js") + "\n" + DocumentAssets.Text("dashboard-ad.js");

    protected override string ItemsRoute => "findings";

    protected override string AreaChart => "radar";

    protected override IReadOnlyList<string> AlwaysShown { get; } = new[] { DisplayStatus.Fail, DisplayStatus.Pass, DisplayStatus.Accepted, DisplayStatus.NotAssessable };

    protected override bool ListAreaCodes => true;

    protected override IReadOnlyList<string> Severities { get; } = new[] { "critical", "high", "medium", "low" };

    private int AffectedObjects => Doc.Items.Sum(i => i.Data.Int("affectedCount") ?? 0);

    protected override string Domain() => Or(Doc.TargetDomain, Doc.TargetName);

    protected override string Context() => Domain();

    protected override string ContextLine() => $"{L("Domäne", "Domain")}: {Domain()}";

    protected override void AddPosture(Dictionary<string, object?> posture) => posture["objects"] = AffectedObjects;

    protected override string AreaCode(Area area) => area.Id;

    protected override void AddArea(Dictionary<string, object?> model, Area area)
    {
        model["basic"] = Doc.Profile.Equals("advanced", StringComparison.OrdinalIgnoreCase) && area.Json.Strings("profiles").Contains("basic");
        model["keepOrder"] = ListedByTechnique(area);
    }

    /// <summary>The certificate services are listed by technique: ESC1 to ESC16, DETECT, then the cryptography and the keys.</summary>
    private static bool ListedByTechnique(Area area) => area.Id == "PG10";

    private HashSet<string>? _accountNames;

    /// <summary>The names of all accounts in the file; empty for a file without the lists of accounts.</summary>
    private HashSet<string> AccountNames => _accountNames ??= new[] { "users", "computers" }
        .SelectMany(list => Doc.ScannerData.Obj("accounts").Obj(list).Objs("accounts").Select(a => a.Text("name")).SelectMany(n => list == "users" ? new[] { n } : new[] { n, n + "$" }))
        .ToHashSet(StringComparer.Ordinal);

    /// <summary>The columns and rows of the affected objects; <c>null</c> without columns. Every row is cut or padded to the columns.</summary>
    private static (List<string> Columns, List<List<string>> Rows)? Table(JsonElement check)
    {
        var table = check.Obj("table");
        var columns = table.Items("columns").Select(c => c.Cell()).ToList();
        if (columns.Count == 0)
        {
            return null;
        }

        var rows = table.Items("rows").Where(r => r.IsArray())
            .Select(r => r.EnumerateArray().Select(c => c.Cell()).Concat(Enumerable.Repeat(string.Empty, columns.Count)).Take(columns.Count).ToList())
            .ToList();
        return (columns, rows);
    }

    /// <summary>
    /// The text of the risk section: riskAndImpact; when it is blank, the technical background for a check without a collection note, else the extended
    /// description (the technical background is methodology there and lives in the collection note).
    /// </summary>
    private static string RiskText(JsonElement check) =>
        !Blank(check.Str("riskAndImpact")) ? check.Str("riskAndImpact")
        : Blank(check.Str("collectionNote")) ? check.Str("technicalBackground")
        : check.Str("extendedDescription");

    protected override IEnumerable<object> Kpis()
    {
        var counts = Doc.Rating.Counts;
        var critical = Doc.Rating.FailBySeverity["critical"];
        yield return Kpi(L("Prüfgebiete", "Audit areas"), Doc.Areas.Count, "#/areas");
        yield return Kpi("Checks", counts.Total, ItemsHref());
        yield return Kpi(L("Bewertet", "Assessed"), Assessed(counts), ItemsHref("status=fail,accepted,pass"));
        yield return Kpi(L("Befunde", "Findings"), counts[DisplayStatus.Fail], ItemsHref("status=fail"));
        yield return Kpi(L("Kritische Befunde", "Critical findings"), critical, ItemsHref("status=fail&sev=critical"), critical > 0);
        yield return Kpi(L("Betroffene Objekte", "Affected objects"), AffectedObjects, ItemsHref("status=fail"));
    }

    protected override IEnumerable<(string Key, string? Value)> RunInfo()
    {
        yield return (L("Kunde", "Customer"), Customer);
        yield return (L("Domäne", "Domain"), Domain());
        yield return (L("Datum", "Date"), DateLong(Doc.CompletedAt, Doc.German));
        yield return (L("Profil", "Profile"), Doc.ProfileTitle);
        yield return ("Checks", $"{Doc.Rating.Counts.Total}");
        yield return (L("Autor", "Author"), Author);
        yield return (L("Modus", "Mode"), Content["mode"]);
        yield return (L("Produkt", "Product"), Doc.Product);
        yield return ("Version", Doc.ToolLabel);
    }

    protected override void AddItem(Dictionary<string, object?> model, Item item)
    {
        var check = item.Data;
        var isPathCheck = item.Id == AttackPathCheckId;
        var details = check.Strings("details");
        // the recommendation: for findings, accepted risks and passed checks; never for checks that were not assessed or are not applicable
        var stepsShown = !Blank(item.Recommendation) && item.DisplayStatus is DisplayStatus.Fail or DisplayStatus.Accepted or DisplayStatus.Pass;
        var plain = MarkdownLite.ToPlain(item.Recommendation);

        model["cvss"] = check.Number("cvssScore") ?? 0;
        model["affected"] = check.Int("affectedCount") ?? 0;
        model["details"] = isPathCheck ? Array.Empty<string>() : details.Take(MaxDetails);
        model["moreDetails"] = isPathCheck ? 0 : Math.Max(0, details.Count - MaxDetails);
        model["riskHtml"] = MarkdownLite.ToHtml(RiskText(check));
        model["mitigationHtml"] = MarkdownLite.ToHtml(check.Text("mitigationGuidance"));
        model["remediation"] = plain;
        model["remediationHtml"] = stepsShown ? MarkdownLite.ToHtml(item.Recommendation) : string.Empty;
        model["rec"] = stepsShown ? plain : string.Empty;
        model["collectionNoteHtml"] = MarkdownLite.ToHtml(check.Text("collectionNote"));
        model["references"] = check.Strings("additionalReferences").Prepend(check.Str("referenceUrl")).Where(r => !Blank(r)).DistinctBy(r => r.ToUpperInvariant());
        model["mitre"] = check.Strings("mitreAttackTechniques");
        model["category"] = check.Text("category");
        if (check.Str("assessment") == "partial" && Content.PartialNote.Length > 0)
        {
            model["tag"] = Content.PartialNote;
        }

        if (!isPathCheck && Table(check) is { } table)
        {
            // "more": rows that are only in the findings file
            model["table"] = new { columns = table.Columns, rows = table.Rows.Take(MaxDetails), more = Math.Max(0, table.Rows.Count - MaxDetails) };
        }
        else if (!isPathCheck && details.Count > 0)
        {
            var derived = DetailTableBuilder.TableOf(details.Take(MaxDetails).ToList(), AccountNames, Doc.German);
            model["table"] = new { columns = derived.Columns, rows = derived.Rows, more = Math.Max(0, details.Count - MaxDetails) };
        }

        var groups = check.Obj("data").Objs("objectGroups").Select(g => new { label = g.Text("label"), kind = g.Text("kind"), names = g.Strings("names") }).ToList();
        if (groups.Count > 0)
        {
            model["objectGroups"] = groups;
        }

        var tracking = check.Obj("tracking");
        var shown = new[] { "owner", "due", "ticket", "note" }.Where(k => !Blank(tracking.Str(k))).ToDictionary(k => k, k => tracking.Str(k));
        if (shown.Count > 0 || tracking.Str("status") is not ("" or "open"))
        {
            model["tracking"] = shown.Prepend(new("status", tracking.Str("status"))).ToDictionary();
        }
    }

    /// <summary>The graph of the explorer (<c>dashboard-graph.js</c>); the short names keep the page small in a large domain.</summary>
    private static object? Graph(JsonElement graph, string target) => graph.ValueKind != JsonValueKind.Object ? null : new
    {
        nodes = graph.Objs("nodes").Select(n => new { n = n.Text("kind") == "tier0" ? Or(target, n.Text("name")) : n.Text("name"), k = n.Text("kind"), f = n.Strings("flags") }).ToList(),
        edges = graph.Objs("edges").Select(e => new { s = e.Int("from") ?? 0, t = e.Int("to") ?? 0, k = e.Text("kind"), l = e.Text("label"), r = e.Text("relation") }).ToList(),
        omitted = graph.Int("omittedNodes") ?? 0
    };

    protected override void AddModel(Dictionary<string, object?> model, IReadOnlyList<Item> items)
    {
        var check = items.FirstOrDefault(i => i.Id == AttackPathCheckId);
        var target = Content.Of("attackPaths", "target");
        var paths = (check?.Data ?? default).Obj("data").Objs("attackPaths").Select(p =>
        {
            var steps = p.Objs("steps").Select(s => (Step: s, Tier0: s.Str("toKind") == "tier0")).ToList();
            return new
            {
                entry = p.Text("entry"),
                kind = p.Text("entryKind"),
                exposed = p.Int("exposedUsers") ?? 0,
                length = p.Int("length") ?? steps.Count,
                steps = steps.Select(s => new { relation = s.Step.Text("relation"), to = s.Tier0 ? Or(target, s.Step.Text("to")) : s.Step.Text("to"), tier0 = s.Tier0 }).ToList()
            };
        }).ToList();

        // objects between entry and Tier 0 that several paths share: securing one of them closes all of these paths
        var chokePoints = paths.SelectMany(p => p.steps.Where(s => !s.tier0).Select(s => s.to).Distinct())
            .GroupBy(node => node)
            .Where(g => g.Count() > 1)
            .OrderByDescending(g => g.Count()).ThenBy(g => g.Key, StringComparer.OrdinalIgnoreCase)
            .Take(6)
            .Select(g => new { node = g.Key, paths = g.Count() });
        model["ad"] = new { pathCheck = check is not null, pathCheckId = AttackPathCheckId, attackPaths = paths, chokePoints, graph = Graph((check?.Data ?? default).Obj("data").Obj("controlGraph"), target), history = History() };

        var accounts = Doc.ScannerData.Obj("accounts");
        if (accounts.ValueKind == JsonValueKind.Object)
        {
            model["accounts"] = new { users = Accounts(accounts.Obj("users"), false), computers = Accounts(accounts.Obj("computers"), true) };
        }
    }

    /// <summary>One list of accounts; the rows are arrays, because a large domain has tens of thousands of them.</summary>
    private static object Accounts(JsonElement list, bool withSystem)
    {
        var fields = new[] { "name", "operatingSystem", "lastLogon", "passwordLastSet", "created", "location" }.Where(f => withSystem || f != "operatingSystem").ToArray();
        return new
        {
            lead = list.Text("lead"),
            note = list.Text("note"),
            total = list.Int("total") ?? 0,
            enabled = list.Int("enabled") ?? 0,
            flags = list.Objs("flags").Select(f => new { key = f.Text("key"), label = f.Text("label"), text = f.Text("text"), risk = f.IsTrue("risk"), checkId = f.Text("checkId"), count = f.Int("count") ?? 0 }),
            list = new
            {
                columns = fields.Append("flags"),
                rows = list.Objs("accounts").Select(a => fields.Select(f => a.Text(f)).Append(string.Join(' ', a.Strings("flags"))))
            }
        };
    }

    /// <summary>The timeline over earlier runs (<c>--history</c>), or <c>null</c> when no earlier run was compared.</summary>
    private object? History()
    {
        var history = Doc.ScannerData.Obj("history");
        var runs = history.Objs("runs")
            .Where(r => r.Int("index") is not null && DateTimeOffset.TryParse(r.Str("at"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out _))
            .Select(r => (Run: r, At: DateTimeOffset.Parse(r.Str("at"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal)))
            .OrderBy(r => r.At)
            .Select(r => new { time = r.At.ToUnixTimeMilliseconds(), date = DateShort(r.At, Doc.German), index = r.Run.Int("index"), open = r.Run.Int("openFindings") ?? 0 })
            .ToList();
        if (runs.Count < 2)
        {
            return null;
        }

        var change = history.Obj("change");
        return new
        {
            runs,
            before = change.Int("indexBefore"),
            now = change.Int("indexNow"),
            newFindings = change.Strings("newFindings"),
            backAgain = change.Strings("backAgain"),
            @fixed = change.Strings("fixedFindings"),
            overdue = history.Int("overdue") ?? 0,
            medianDays = history.Number("medianDaysToFix")
        };
    }

    protected override Dictionary<string, string> Labels()
    {
        var labels = base.Labels();
        labels["navAreas"] = L("Prüfgebiete", "Audit areas");
        labels["navItems"] = L("Alle Befunde", "All findings");
        labels["navPaths"] = L("Angriffspfade", "Attack paths");
        labels["navUsers"] = L("Benutzerkonten", "User accounts");
        labels["navComputers"] = L("Computerkonten", "Computer accounts");
        labels["accSearch"] = L("Konten suchen …", "Search accounts …");
        labels["accTotal"] = L("Konten", "Accounts");
        labels["accEnabled"] = L("Aktiviert", "Enabled");
        labels["accFlags"] = L("Merkmale", "Marks");
        labels["accNoMatch"] = L("Keine Konten für diese Auswahl.", "No accounts for this selection.");
        labels["accMore"] = L("Weitere anzeigen", "Show more");
        labels["accShown"] = L("{0} von {1} Konten", "{0} of {1} accounts");
        labels["accName"] = "Name";
        labels["accOperatingSystem"] = L("Betriebssystem", "Operating system");
        labels["accLastLogon"] = L("Letzte Anmeldung", "Last logon");
        labels["accPasswordLastSet"] = L("Kennwort geändert", "Password changed");
        labels["accCreated"] = L("Erstellt", "Created");
        labels["accLocation"] = L("Ort im Verzeichnis", "Location in the directory");
        labels["overallIndex"] = L("Gesamtindex", "Overall index");
        labels["areas"] = L("Prüfgebiete", "Audit areas");
        labels["area"] = L("Prüfgebiet", "Audit area");
        labels["allAreas"] = L("Alle Prüfgebiete", "All audit areas");
        labels["checks"] = "Checks";
        labels["findings"] = L("Befunde", "Findings");
        labels["affectedObjects"] = L("Betroffene Objekte", "Affected objects");
        labels["indexPerArea"] = L("Index je Prüfgebiet", "Index per audit area");
        labels["indexPerAreaSub"] = L("0–100, gewichtet nach CVSS · Klick öffnet das Prüfgebiet", "0–100, weighted by CVSS · click opens the audit area");
        labels["areasLead"] = L("0–100, gewichtet nach CVSS · Klick öffnet das Prüfgebiet", "0–100, weighted by CVSS · click opens the audit area");
        labels["areaScore"] = "Index";
        labels["resultsPerArea"] = L("Ergebnisse je Prüfgebiet", "Results per audit area");
        labels["resultsPerAreaSub"] = L("Anzahl Checks nach Status", "Number of checks by status");
        labels["openBySeverity"] = L("Offene Befunde nach Schwere", "Open findings by severity");
        labels["openBySeveritySub"] = L("Nicht erfüllte Checks", "Checks not met");
        labels["topItems"] = L("Top-Befunde", "Top findings");
        labels["topItemsSub"] = L("Nicht erfüllte Checks mit der höchsten Schwere", "Unmet checks with the highest severity");
        labels["search"] = L("Suchen (ID, Titel, Objekt) …", "Search (ID, title, object) …");
        labels["objects"] = L("Objekte", "Objects");
        labels["noMatch"] = L("Keine Befunde für diese Auswahl.", "No findings for this selection.");
        labels["scope"] = L("Prüfumfang", "Scope");
        labels["openItems"] = L("Offene Befunde", "Open findings");
        labels["requirementsMet"] = L("Erfüllte Anforderungen", "Requirements met");
        labels["secAccepted"] = L("Akzeptierte Risiken", "Accepted risks");
        labels["secManual"] = L("Manuell zu prüfende Checks", "Checks to review by hand");
        labels["secNotAssessable"] = L("Nicht bewertbare Checks", "Checks not assessable");
        labels["secNotApplicable"] = L("Nicht zutreffende Checks", "Checks not applicable");
        labels["assessedOfTotal"] = L("Checks bewertet", "checks assessed");
        labels["assessedOfTotalOne"] = L("Check bewertet", "check assessed");
        labels["noOpen"] = L("Keine offenen Befunde in diesem Prüfgebiet.", "No open findings in this audit area.");
        labels["risk"] = L("Risiko und Auswirkung", "Risk and impact");
        labels["riskIfDeviates"] = L("Risiko bei Abweichung", "Risk if it deviates");
        labels["collectionNote"] = L("Hinweis zur Erhebung", "Collection note");
        labels["mitigation"] = L("Maßnahmen", "Remediation");
        labels["mitigationIfDeviates"] = L("Maßnahmen bei Abweichung", "Measures if it deviates");
        labels["references"] = L("Referenzen", "References");
        labels["tracking"] = L("Nachverfolgung", "Tracking");
        labels["moreInJson"] = L("weitere Einträge in der Befund-JSON", "more entries in the findings JSON");
        labels["moreInJsonOne"] = L("weiterer Eintrag in der Befund-JSON", "more entry in the findings JSON");
        labels["tabFinding"] = L("Befund", "Finding");
        labels["tabObjects"] = L("Alle Objekte", "All objects");
        labels["showNames"] = L("Alle {0} Objekte mit Namen anzeigen", "Show all {0} objects by name");
        labels["groupColumn"] = L("Gruppe", "Group");
        labels["kindColumn"] = L("Art", "Kind");
        labels["nameColumn"] = "Name";
        labels["filterNames"] = L("Namen filtern …", "Filter names …");
        labels["objectsFile"] = L("betroffene-objekte", "affected-objects");
        labels["rowsOmitted"] = L("Hinweis: {0} weitere Zeilen sind nicht im Dashboard enthalten; sie stehen in der Befund-JSON.", "Note: {0} more rows are not included in the dashboard; they are in the findings JSON.");
        labels["rowsOmittedOne"] = L("Hinweis: 1 weitere Zeile ist nicht im Dashboard enthalten; sie steht in der Befund-JSON.", "Note: 1 more row is not included in the dashboard; it is in the findings JSON.");
        labels["nItems"] = L("Checks", "checks");
        labels["nItemsOne"] = L("Check", "check");
        labels["nFindings"] = L("Befunde", "findings");
        labels["nFindingsOne"] = L("Befund", "finding");
        labels["nObjects"] = L("Objekte", "objects");
        labels["nObjectsOne"] = L("Objekt", "object");
        labels["prev"] = L("Vorheriger Befund", "Previous finding");
        labels["next"] = L("Nächster Befund", "Next finding");
        labels["pathsLead"] = Content.Of("attackPaths", "lead");
        labels["paths"] = L("Pfade", "Paths");
        labels["nPaths"] = L("Pfade", "paths");
        labels["nPathsOne"] = L("Pfad", "path");
        labels["graphPart"] = L("{0} von {1} Pfaden", "{0} of {1} paths");
        labels["chokePoints"] = L("Engstellen: Ein abgesichertes Objekt schließt mehrere dieser kürzesten Pfade. Danach neu prüfen, längere Pfade können bleiben.", "Choke points: securing one object closes several of these shortest paths. Scan again afterwards, longer paths can remain.");
        labels["chokePaths"] = L("{0} von {1} Pfaden führen darüber", "{0} of {1} paths lead through it");
        labels["clearSelection"] = L("Auswahl aufheben", "Clear the selection");
        labels["broadPaths"] = L("Für jedes Konto erreichbar", "Open to every account");
        labels["shortest"] = L("Kürzester Pfad", "Shortest path");
        labels["steps"] = L("Schritte", "steps");
        labels["stepsOne"] = L("Schritt", "step");
        labels["kindBroad"] = Or(Content.Of("attackPaths", "broadEntry"), L("jedes Konto", "every account"));
        labels["kindGroup"] = L("Gruppe", "group");
        labels["kindUser"] = L("Benutzer", "user");
        labels["kindComputer"] = "Computer";
        labels["kindPrincipal"] = L("nicht auflösbar", "not resolved");
        labels["viaMembership"] = L("Benutzer über Mitgliedschaft", "users through membership");
        labels["viaMembershipOne"] = L("Benutzer über Mitgliedschaft", "user through membership");
        GraphLabels(labels);
        labels["noPaths"] = Content.Of("attackPaths", "none");
        labels["pathsAdvancedOnly"] = Content.Of("attackPaths", "notRun");
        labels["scoreToday"] = L("Index heute", "Index today");
        labels["scoreAfterPlan"] = L("Index nach Umsetzung", "Index after the plan");
        labels["scoreCourse"] = L("Entwicklung des Index", "Course of the index");
        labels["scoreCourseSub"] = L("Index nach jedem umgesetzten Arbeitspaket", "Index after each work package");
        labels["scoreAfter"] = L("Index danach", "Index after");
        labels["noPlan"] = L("Keine offenen Befunde – kein Maßnahmenplan nötig.", "No open findings – no action plan needed.");
        labels["objectsList"] = L("Betroffene Objekte (Liste)", "Affected objects (list)");
        labels["findingsFile"] = L("Befunde", "Findings");
        labels["itemsFile"] = L("Befunde", "Findings");
        labels["idTable"] = L("Kennungen der Prüfungen", "Check identifiers");
        labels["profile"] = L("Profil", "Profile");
        labels["startFirst"] = L("Zuerst beheben", "Fix first");
        labels["startFirstSub"] = L("Die ersten Arbeitspakete des Maßnahmenplans und ihr Gewinn im Index", "The first work packages of the action plan and what they add to the index");
        labels["startPathsSub"] = L("Wege von gewöhnlichen Konten zur Kontrolle der Domäne", "Ways from ordinary accounts to control of the domain");
        labels["startAreasSub"] = L("Schwächste zuerst · Klick öffnet das Prüfgebiet", "Weakest first · click opens the audit area");
        labels["timeline"] = L("Zeitverlauf", "Timeline");
        labels["trendSub"] = L("Index über die gemeinsam bewerteten Checks seit dem letzten Lauf: {0} → {1}", "Index over the checks that both runs assessed, since the previous run: {0} → {1}");
        labels["trendNew"] = L("Neu", "New");
        labels["trendBack"] = L("Wieder offen", "Back again");
        labels["trendFixed"] = L("Behoben", "Fixed");
        labels["trendOverdue"] = L("Überfällig", "Overdue");
        labels["trendMedian"] = L("Median Tage bis Behebung", "Median days to fix");
        return labels;
    }

    /// <summary>The texts of the attack path explorer.</summary>
    private void GraphLabels(Dictionary<string, string> labels)
    {
        labels["gQueries"] = L("Abfragen", "Queries");
        labels["qPaths"] = L("Kürzeste Pfade zu Tier 0", "Shortest paths to Tier 0");
        labels["qPathsHint"] = L("Wer außerhalb von Tier 0 die Domäne übernehmen kann, und auf welchem Weg", "Who outside Tier 0 can take over the domain, and on which way");
        labels["qBroad"] = L("Pfade für jedes Konto", "Paths open to every account");
        labels["qBroadHint"] = L("Wege, die bei „Jeder“, „Authentifizierte Benutzer“ oder „Domänen-Benutzer“ beginnen", "Ways that begin at Everyone, Authenticated Users or Domain Users");
        labels["qMembers"] = L("Mitglieder von Tier 0", "Members of Tier 0");
        labels["qMembersHint"] = L("Alle Mitglieder der Tier-0-Gruppen, auch über verschachtelte Gruppen", "All members of the Tier 0 groups, through nested groups too");
        labels["qDcsync"] = L("DCSync-Rechte", "DCSync rights");
        labels["qDcsyncHint"] = L("Wer alle Kennwort-Hashes der Domäne replizieren kann, ohne dafür vorgesehen zu sein", "Who can replicate all password hashes of the domain without being meant to");
        labels["qKerberoast"] = L("Kerberoasting-fähige Benutzer", "Kerberoastable users");
        labels["qKerberoastHint"] = L("Aktive Benutzer mit Dienstprinzipalnamen (SPN) und ihr Weg zu Tier 0", "Enabled users with a service principal name (SPN) and their way to Tier 0");
        labels["qAsrep"] = L("AS-REP-Roasting-fähige Benutzer", "AS-REP roastable users");
        labels["qAsrepHint"] = L("Aktive Benutzer ohne Kerberos-Vorauthentifizierung und ihr Weg zu Tier 0", "Enabled users without Kerberos pre-authentication and their way to Tier 0");
        labels["qUnconstrained"] = L("Uneingeschränkte Delegierung", "Unconstrained delegation");
        labels["qUnconstrainedHint"] = L("Konten, die das Ticket eines Domänencontrollers abgreifen können; Domänencontroller selbst zählen nicht", "Accounts that can capture the ticket of a domain controller; domain controllers themselves do not count");
        labels["qConstrained"] = L("Delegierung auf Domänencontroller", "Delegation to domain controllers");
        labels["qConstrainedHint"] = L("Eingeschränkte Delegierung auf einen Dienst eines Domänencontrollers", "Constrained delegation to a service of a domain controller");
        labels["qControl"] = L("Rechte auf Tier-0-Objekten", "Rights on Tier 0 objects");
        labels["qControlHint"] = L("Schreib- und Kontrollrechte auf Domäne, privilegierten Gruppen und OUs mit geschützten Konten", "Write and control rights on the domain, privileged groups and OUs with protected accounts");
        labels["qPolicies"] = L("Schreibrechte auf GPOs und SYSVOL", "Write access to GPOs and SYSVOL");
        labels["qPoliciesHint"] = L("Wer Richtlinien oder Skripte ändern kann, die auf Domänencontrollern wirken", "Who can change policies or scripts that apply to domain controllers");
        labels["gFrom"] = L("Start: Benutzer, Gruppe, Computer …", "Start: user, group, computer …");
        labels["gTo"] = L("Ziel", "Target");
        labels["gFindPath"] = L("Weg suchen", "Find path");
        labels["gUnknown"] = L("„{0}“ ist nicht im Graphen. Er enthält nur Objekte mit einem Weg zu Tier 0 und angreifbare Konten.", "\"{0}\" is not in the graph. It holds only objects with a way to Tier 0 and accounts that can be attacked.");
        labels["gNoPathBetween"] = L("Zwischen diesen Objekten gibt es keinen Weg.", "There is no way between these objects.");
        labels["gNothing"] = L("Nichts gefunden: Zu dieser Abfrage gibt es kein Objekt.", "Nothing found: no object matches this query.");
        labels["gNoWay"] = L("kein Weg zu Tier 0", "no way to Tier 0");
        labels["gToTier0"] = L("{0} bis Tier 0", "{0} to Tier 0");
        labels["gRelations"] = L("Beziehungen", "relations");
        labels["gRelationsOne"] = L("Beziehung", "relation");
        labels["gNotDrawn"] = L("{0} weitere nicht gezeichnet", "{0} more not drawn");
        labels["gOmitted"] = L("{0} Gruppenmitglieder ausgelassen", "{0} group members left out");
        labels["gPathToTier0"] = L("Weg zu Tier 0", "Path to Tier 0");
        labels["gExpandIn"] = L("Wer führt hierher", "What leads here");
        labels["gExpandOut"] = L("Was ist erreichbar", "What it reaches");
        labels["gAsStart"] = L("Als Start", "As start");
        labels["gAsTarget"] = L("Als Ziel", "As target");
        labels["gHide"] = L("Ausblenden", "Hide");
        labels["gOut"] = L("Kontrolliert", "Controls");
        labels["gIn"] = L("Kontrolliert von", "Controlled by");
        labels["gZoomIn"] = L("Vergrößern", "Zoom in");
        labels["gZoomOut"] = L("Verkleinern", "Zoom out");
        labels["gFit"] = L("Einpassen", "Fit");
        labels["gFitHint"] = L("Alles zeigen", "Show everything");
        labels["gLayout"] = L("Ordnen", "Arrange");
        labels["gLayoutHint"] = L("Verschobene Objekte neu anordnen", "Arrange moved objects again");
        labels["gFull"] = L("Vollbild", "Full screen");
        labels["gSvg"] = L("Als SVG speichern", "Save as SVG");
        labels["gHelp"] = L("Klick: Details und Pfade eines Objekts. Ziehen: Objekt oder Ansicht verschieben. Mausrad: zoomen, nachdem der Graph angeklickt ist, sonst mit Strg.", "Click: details and paths of an object. Drag: move an object or the view. Wheel: zoom once the graph is clicked, otherwise with Ctrl.");
        labels["gkUser"] = L("Benutzer", "User");
        labels["gkGroup"] = L("Gruppe", "Group");
        labels["gkComputer"] = L("Computer", "Computer");
        labels["gkObject"] = L("OU oder Objekt", "OU or object");
        labels["gkPolicy"] = L("GPO oder SYSVOL", "GPO or SYSVOL");
        labels["gkBroad"] = L("Jedes Konto", "Every account");
        labels["gkPrincipal"] = L("Nicht auflösbar", "Not resolved");
        labels["gkTier0"] = L("Tier 0", "Tier 0");
        labels["gfDisabled"] = L("deaktiviert", "disabled");
        labels["gfKerberoastable"] = L("SPN: Kerberoasting", "SPN: Kerberoasting");
        labels["gfAsrep"] = L("ohne Vorauthentifizierung", "no pre-authentication");
        labels["gfUnconstrained"] = L("uneingeschränkte Delegierung", "unconstrained delegation");
        labels["gfConstrained"] = L("Delegierung auf Domänencontroller", "delegation to a domain controller");
        labels["gfDc"] = L("Domänencontroller", "domain controller");
        labels["gfTier0"] = L("Tier 0", "Tier 0");
    }
}
