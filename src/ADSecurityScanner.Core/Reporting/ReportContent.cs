using System.Text.RegularExpressions;
using ADSecurityScanner.Core.Localization;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Reporting;

/// <summary>
/// One finding as the report content needs it, with the values as they are written to the findings file: the id, the outcome (<c>Fail</c>,
/// <c>Warning</c>, <c>Pass</c>, <c>Accepted</c>, <c>Error</c>, <c>NotApplicable</c>), the assessment (<c>complete</c>, <c>partial</c>,
/// <c>notReadable</c>, <c>notPresent</c>) and the summary.
/// </summary>
public sealed record ReportContentFinding(string Id, string Outcome, string Assessment, string Summary);

/// <summary>A work package of the action plan as the plan note needs it: the index before and after the package, as written to <c>actionPlan</c>.</summary>
public sealed record ReportPlanPackage(int IndexBefore, int IndexAfter);

/// <summary>
/// What the report content of a run is built from: the findings of the file, the number of its audit areas, the passive mode, the number
/// of collection warnings, the work packages of the action plan in the order of the file (phase by phase), the simulation mode, the index of
/// today (<c>actionPlan.scoreNow</c>, <c>null</c> when nothing could be rated), the failed checks that cap the index
/// (<c>rating.secondary.criticalFailures</c>) and the critical findings by display status (<c>rating.failBySeverity.critical</c>).
/// </summary>
public sealed record ReportContentInput(
    IReadOnlyList<ReportContentFinding> Findings,
    int AuditAreas,
    bool Passive,
    int CollectionWarnings,
    IReadOnlyList<ReportPlanPackage> PlanPackages,
    bool Simulation,
    int? IndexNow,
    int CappingFailures = 0,
    int CriticalFindings = 0);

/// <summary>A step of the method chapter: title and text.</summary>
public sealed record ReportStep(string Title, string Text);

/// <summary>A row of the identifier table: the identifier family and what it means.</summary>
public sealed record ReportIdentifier(string Id, string Meaning);

/// <summary>The method chapter of the report.</summary>
public sealed record ReportMethod(
    string Title,
    IReadOnlyList<ReportStep> Steps,
    IReadOnlyList<ScaleEntry> Scale,
    IReadOnlyList<string> Notes,
    IReadOnlyList<ReportIdentifier> Identifiers,
    IReadOnlyList<string> IdentifierNotes);

/// <summary>One note for a group of not assessable checks of the same family with the same summary; the findings stay separate.</summary>
public sealed record ReportCollectiveNote(IReadOnlyList<string> Ids, string Text);

/// <summary>
/// The report content as it goes into the findings file (<c>reportContent</c>), in the language of the file. The collective notes (<c>notes</c>), the
/// note under the action plan (<c>actionPlan.note</c>) and the limitations of the run (<c>collection.limitations</c>) are written to other parts of
/// the file.
/// </summary>
public sealed record ReportContentText(
    string Subject,
    string Claim,
    string Closing,
    string Profile,
    string Badge,
    string Mode,
    string FilePrefix,
    string AreasLead,
    string PlanLead,
    string PlanTitle,
    string PlanTeaser,
    string ManualReviewLead,
    string ControlsLabel,
    string NoOpenItems,
    ReportUnrated Unrated,
    ReportMethod Method,
    IReadOnlyDictionary<string, string> StatusLabels,
    ReportAssessmentNotes AssessmentNotes,
    ReportAttackPaths AttackPaths)
{
    [System.Text.Json.Serialization.JsonIgnore]
    public IReadOnlyList<ReportCollectiveNote> CollectiveNotes { get; init; } = Array.Empty<ReportCollectiveNote>();

    [System.Text.Json.Serialization.JsonIgnore]
    public string PlanNote { get; init; } = string.Empty;

    [System.Text.Json.Serialization.JsonIgnore]
    public IReadOnlyList<Limitation> Limitations { get; init; } = Array.Empty<Limitation>();
}

/// <summary>The text in place of severity and CVSS of a check that is not rated (not assessable, not applicable), and its explanation.</summary>
public sealed record ReportUnrated(string Label, string Tip);

/// <summary>The notes on the collection of a single check by its assessment, shown next to its status: <c>partial</c>.</summary>
public sealed record ReportAssessmentNotes(string Partial);

/// <summary>
/// The texts of the attack paths: the title (the renderer appends the number), the lead, the name of a step that reaches Tier 0, the name of a
/// broad entry, the text when no path was found and the text when the analysis was not run.
/// </summary>
public sealed record ReportAttackPaths(string Title, string Lead, string Target, string BroadEntry, string None, string NotRun);

/// <summary>
/// Writes the texts of the report that are specific to the ad-security-scanner: the kicker and claim of the cover, the closing line, the method
/// chapter (steps, rating scale, notes on interpretation, identifier table), the collective notes for groups of checks that could not be assessed
/// for the same reason, the note under the action plan, the names of the profile, the mode and the file prefix, the leads and titles of the area
/// overview, the action plan and the manual review items, the texts of an empty list and of a check that is not rated, the note on a partly
/// assessable check, the limitations of the run and the texts of the attack paths. The scanner writes them into the findings file (format 4.0:
/// <c>reportContent</c>, <c>notes</c>, <c>actionPlan.note</c>, <c>collection.limitations</c>) in the language of the file; the report renderer
/// only shows them. The attack paths are named only when the run contains AD-1301 and the identifier table lists only the families of the
/// checks of the run.
/// </summary>
public static class ReportContent
{
    private const RegexOptions IdOptions = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;

    /// <summary>The check of the attack path analysis.</summary>
    private const string AttackPathCheck = "AD-1301";

    /// <summary>The checks that compare the Group Policies of the domain controllers with the Microsoft baseline, and with the CIS benchmark.</summary>
    private static readonly Regex DcMicrosoftBaseline = new(@"^AD-062[3-6]$", IdOptions);
    private static readonly Regex DcCisBaseline = new(@"^AD-092[1-8]$", IdOptions);

    /// <summary>The identifier families of the checks, in the order of the table: (pattern, identifier German, identifier English, meaning German, meaning English).</summary>
    private static readonly (Regex Pattern, string IdDe, string IdEn, string De, string En)[] IdFamilies =
    {
        (new Regex(@"^AD-(?!062[3-6]|092[1-9]|093[0-6])\d{4}$", IdOptions), "AD-bbnn", "AD-aann",
            "Prüfungen des Scanners: bb ist der Prüfbereich (AD-0312 gehört zu PG03), nn die laufende Nummer",
            "Checks of the scanner: aa is the audit area (AD-0312 belongs to PG03), nn the running number"),
        (new Regex(@"^AD-(062[3-6]|092[1-9]|093[0-6])$", IdOptions), "AD-0623 bis AD-0626, AD-0921 bis AD-0936", "AD-0623 to AD-0626, AD-0921 to AD-0936",
            "Abgleich der Gruppenrichtlinien mit der Microsoft Security Baseline Windows Server 2022 (DC), dem CIS Microsoft Windows "
            + "Server 2022 Benchmark v5.1.0 (DC), dem CIS Microsoft Windows 11 Enterprise Benchmark v5.1.1 und dem CIS Microsoft Defender Antivirus Benchmark v1.0.1",
            "Comparison of the Group Policies with the Microsoft Security Baseline Windows Server 2022 (DC), the CIS Microsoft Windows "
            + "Server 2022 Benchmark v5.1.0 (DC), the CIS Microsoft Windows 11 Enterprise Benchmark v5.1.1 and the CIS Microsoft Defender Antivirus Benchmark v1.0.1"),
        (new Regex(@"^PKI-ESC\d+$", IdOptions), "PKI-ESCn", "PKI-ESCn",
            "AD-Zertifikatdienste: Missbrauchstechniken ESC1–ESC16",
            "AD Certificate Services: abuse techniques ESC1–ESC16")
    };

    /// <summary>
    /// Families of checks that get one collective note when two or more of them are not assessable for the same reason (same summary):
    /// (pattern of the id, name of the family in the note).
    /// </summary>
    private static readonly (Regex Pattern, string Family)[] CollectiveFamilies =
    {
        (new Regex(@"^AD-09(29|3[0-6])$", IdOptions), "CIS Windows 11")
    };

    /// <summary>The outcomes that a complete assessment shows as such; every other outcome (Error, NotApplicable) is shown as not assessable.</summary>
    private static readonly HashSet<string> RatedOutcomes = new(StringComparer.Ordinal) { "Fail", "Warning", "Pass", "Accepted" };

    public static ReportContentText Build(ReportContentInput input)
    {
        var ids = input.Findings.Select(f => f.Id).ToList();
        var passive = T("Passiv (LDAP/SYSVOL)", "Passive (LDAP/SYSVOL)");
        return new ReportContentText(
            "Active Directory Security",
            T("Wissen, wo Ihr Active Directory steht", "Know where your Active Directory stands"),
            T("Ihr Active Directory.", "Your directory."),
            "Active Directory",
            Cli.ScanRunner.Title,
            input.Simulation ? "Simulation" : input.Passive ? passive : "Live",
            Cli.ScanRunner.ProgramName,
            AreasLead(input),
            PlanLead(input.IndexNow),
            T("Maßnahmenplan", "Action plan"),
            T("Arbeitspakete", "Work packages"),
            T("Konzepte, Prozesse und der installierte Patch-Stand sind im Verzeichnis nicht sichtbar.", "Concepts, processes and the installed patch level are not visible in the directory."),
            $"CIS Controls {Compliance.CisControlCatalog.Version}",
            T("Kein Check ist fehlgeschlagen.", "No check failed."),
            new ReportUnrated(T("nicht gewertet", "not rated"),
                T("Schwere und CVSS gelten nur für einen bewerteten Check und werden hier nicht gewertet.",
                  "Severity and CVSS apply only to a rated check and are not rated here.")),
            new ReportMethod(
                T("Durchführung des AD-Security-Checks", "How the AD security check is performed"),
                Steps(input, ids),
                FindingsDocument.Scale(ScaleTexts()),
                Notes(input),
                IdFamilies.Where(f => ids.Any(id => f.Pattern.IsMatch(id))).Select(f => new ReportIdentifier(T(f.IdDe, f.IdEn), T(f.De, f.En))).ToList(),
                ConflictNote(ids) is { } conflict ? new[] { conflict } : Array.Empty<string>()),
            new Dictionary<string, string>(),
            new ReportAssessmentNotes(T("nur teilweise bewertbar", "partially assessable")),
            new ReportAttackPaths(
                T("Angriffspfade zu Tier 0", "Attack paths to Tier 0"),
                T("Kürzeste Wege von Konten und Gruppen außerhalb von Tier 0 zu Tier 0 (Domänen-Admins, Domänencontroller und gleichwertige Objekte). Jeder Schritt ist eine Berechtigung oder Mitgliedschaft, die ein Angreifer ausnutzen kann.",
                  "Shortest routes from accounts and groups outside Tier 0 to Tier 0 (domain admins, domain controllers and equivalent objects). Each step is a permission or membership an attacker can abuse."),
                "Tier 0",
                T("jedes Konto der Domäne", "every account of the domain"),
                T("Die Angriffspfadanalyse hat keinen Pfad zu Tier 0 gefunden.", "The attack path analysis found no path to Tier 0."),
                T("Die Angriffspfadanalyse wurde nicht ausgeführt.", "The attack path analysis was not run.")))
        {
            CollectiveNotes = CollectiveNotes(input.Findings),
            PlanNote = input.IndexNow is null ? string.Empty : PlanNote(input.PlanPackages),
            Limitations = Limitations(input, passive)
        };
    }

    /// <summary>The lead of the action plan, with the index of today when there is one.</summary>
    private static string PlanLead(int? indexNow)
    {
        var today = indexNow is { } index ? T($" (heute {index})", $" (today {index})") : string.Empty;
        return T($"Die offenen Befunde sind zu Arbeitspaketen mit gemeinsamer Ursache zusammengefasst und in drei Phasen geordnet: zuerst Wege zur Übernahme der Domäne, dann die Angriffsfläche, zuletzt Härtung und Betrieb. Der Index nach jedem Paket zeigt die Wirkung{today}.",
                 $"The open findings are grouped into work packages with a common cause and ordered in three phases: first the paths to domain takeover, then the attack surface, finally hardening and operations. The index after each package shows the effect{today}.");
    }

    /// <summary>
    /// The limits of the run as a whole (<c>collection.limitations</c>): the simulation, the passive mode and the checks that could be assessed only
    /// partly (with their ids); empty when there are none.
    /// </summary>
    private static List<Limitation> Limitations(ReportContentInput input, string passive)
    {
        var limitations = new List<Limitation>();
        if (input.Simulation)
        {
            limitations.Add(new Limitation("simulation",
                T("Die Ergebnisse stammen aus der Simulation (Demodaten).", "The results come from the simulation (demo data)."),
                T("Simulation – Demodaten", "Simulation – demo data")));
        }

        if (input.Passive)
        {
            limitations.Add(new Limitation("passiveMode",
                T("Passiver Modus: Prüfungen, die eine Verbindung zu einzelnen Servern benötigen, wurden übersprungen.",
                  "Passive mode: checks that need a connection to individual servers were skipped."),
                passive));
        }

        var partial = input.Findings.Where(f => f.Assessment == "partial").Select(f => f.Id).ToList();
        if (partial.Count > 0)
        {
            var named = partial.Count == 1 ? partial[0] : IdRange(partial);
            limitations.Add(new Limitation("partialAssessment",
                partial.Count == 1
                    ? T($"Der Check {named} war nur teilweise bewertbar; sein Ergebnis gilt für den bewerteten Teil.",
                        $"The check {named} was only partially assessable; its result applies to the assessed part.")
                    : T($"Die Checks {named} waren nur teilweise bewertbar; ihr Ergebnis gilt jeweils für den bewerteten Teil.",
                        $"The checks {named} were only partially assessable; each result applies to the assessed part."),
                Ids: partial));
        }

        return limitations;
    }

    /// <summary>The lead of "Audit areas at a glance": how many areas the check rates with how many checks, and what the index of an area means.</summary>
    private static string AreasLead(ReportContentInput input)
    {
        var areas = P(input.AuditAreas, "1 Prüfgebiet", "{n} Prüfgebiete", "1 audit area", "{n} audit areas");
        var checks = P(input.Findings.Count, "1 automatisierten Check", "{n} automatisierten Checks", "1 automated check", "{n} automated checks");
        return T($"Der Check bewertet {areas} mit {checks}. Der Index je Prüfgebiet reicht von 0 bis 100 und gewichtet jeden Check nach seiner Schwere (CVSS).",
                 $"The check rates {areas} with {checks}. The index per audit area ranges from 0 to 100 and weights each check by its severity (CVSS).");
    }

    private static string T(string german, string english) => Loc.IsGerman ? german : english;

    /// <summary>The phrase for the number n in the current language: the singular for exactly one, the plural (with {n}) otherwise, also for 0.</summary>
    private static string P(int n, string oneDe, string manyDe, string oneEn, string manyEn) =>
        (n == 1 ? T(oneDe, oneEn) : T(manyDe, manyEn)).Replace("{n}", n.ToString(System.Globalization.CultureInfo.InvariantCulture), StringComparison.Ordinal);

    private static List<ReportStep> Steps(ReportContentInput input, IReadOnlyList<string> ids)
    {
        var paths = ids.Any(id => string.Equals(id, AttackPathCheck, StringComparison.OrdinalIgnoreCase));
        return new List<ReportStep>
        {
            new(T("Vorbereitung", "Preparation"), T("Festlegung von Domäne und Prüfkonto; Abstimmung mit dem SOC", "Domain and reading account agreed; SOC informed")),
            new(T("Datenerhebung", "Collection"), T("Ausschließlich lesender Zugriff auf LDAP und SYSVOL, optional Registry der DCs und CAs", "Read-only access to LDAP and SYSVOL, optionally the registry of DCs and CAs")),
            new(T("Analyse", "Analysis"),
                P(input.Findings.Count, "1 automatisierter Check", "{n} automatisierte Checks", "1 automated check", "{n} automated checks")
                + P(input.AuditAreas, " in 1 Prüfgebiet", " in {n} Prüfgebieten", " in 1 audit area", " in {n} audit areas")),
            new(T("Bewertung", "Rating"),
                T("CVSS-gewichteter Index je Prüfgebiet und gesamt", "CVSS weighted index per audit area and overall")
                + (paths ? T(", Angriffspfade zu Tier 0", ", attack paths to Tier 0") : string.Empty)),
            new(T("Bericht", "Report"), T("Befunde, Maßnahmenplan und manuelle Prüfpunkte", "Findings, action plan and manual review items"))
        };
    }

    /// <summary>
    /// The texts of the rating scale. A check is met or not met: a warning is not met, and a check that could be assessed only partly is met or not
    /// met by the assessed part. The manual review items of the audit areas are rated by the auditor.
    /// </summary>
    private static Dictionary<string, string> ScaleTexts() => new()
    {
        [DisplayStatus.Pass] = T("Anforderung vollständig umgesetzt.", "Requirement fully implemented."),
        [DisplayStatus.Fail] = T("Anforderung nicht oder nur mit Einschränkungen umgesetzt; Handlungsbedarf.", "Requirement not implemented or only with limitations; action required."),
        [DisplayStatus.Accepted] = T("Befund bekannt, Risiko bewusst akzeptiert.", "Finding known, risk deliberately accepted."),
        [DisplayStatus.Manual] = T("Im Verzeichnis nicht sichtbar; der Prüfer bewertet den Prüfpunkt im Gespräch oder anhand von Unterlagen.",
                                   "Not visible in the directory; the auditor rates the review item in interviews or from documents."),
        [DisplayStatus.NotAssessable] = T("Daten nicht lesbar oder bei dieser Erhebung nicht erfasst.", "Data not readable or not collected in this run."),
        [DisplayStatus.NotApplicable] = T("Die geprüfte Komponente ist in der Umgebung nicht vorhanden.", "The checked component is not present in the environment.")
    };

    /// <summary>The notes on interpretation. The renderer adds its own notes (technical appendix, confidentiality); they are not written here.</summary>
    private static List<string> Notes(ReportContentInput input)
    {
        var notes = new List<string>
        {
            T("Der Index (0–100) ergibt sich aus den bewerteten Checks, gewichtet nach CVSS; ein offener kritischer Befund begrenzt den "
              + "Gesamtindex (Deckelung). Noten: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 50, sonst F.",
              "The index (0–100) is computed from the assessed checks weighted by CVSS; an open critical finding caps the overall index. "
              + "Grades: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 50, otherwise F."),
            T("Nicht bewertbare und nicht zutreffende Checks fließen nicht in den Index ein.",
              "Checks that are not assessable or not applicable do not count towards the index."),
            T("Bei nicht bewertbaren und nicht zutreffenden Checks werden Schwere und CVSS nicht gewertet; sie zählen nicht zu den "
              + "offenen Befunden nach Schwere.",
              "For checks that are not assessable or not applicable, severity and CVSS are not rated; they do not count as open findings "
              + "by severity."),
            T("Konzepte, Prozesse und der installierte Patch-Stand sind im Verzeichnis nicht sichtbar; sie stehen als manuelle Prüfpunkte im jeweiligen Kapitel.",
              "Concepts, processes and the installed patch level are not visible in the directory; they are listed as manual review items in each chapter.")
        };

        if (input.CappingFailures != input.CriticalFindings)
        {
            notes.Add(T($"Die Deckelung des Gesamtindex zählt nur fehlgeschlagene Checks (keine Warnungen) mit einem Gewicht ab 9,0 (CVSS), in diesem "
                        + $"Lauf {input.CappingFailures}. Die Zahl der kritischen Befunde ({input.CriticalFindings}) folgt dagegen der Schwere und "
                        + "schließt Warnungen ein; beide Zahlen können daher voneinander abweichen.",
                        $"The cap of the overall index counts only failed checks (no warnings) with a weight of 9.0 or more (CVSS), {input.CappingFailures} "
                        + $"in this run. The number of critical findings ({input.CriticalFindings}) follows the severity instead and includes warnings; "
                        + "the two numbers can therefore differ."));
        }

        if (input.Passive)
        {
            notes.Add(T("Passiver Modus: Prüfungen, die eine Verbindung zu einzelnen Servern benötigen, wurden übersprungen.",
                        "Passive mode: checks that need a connection to individual servers were skipped."));
        }

        if (input.CollectionWarnings > 0)
        {
            notes.Add(P(input.CollectionWarnings,
                "1 Hinweis der Datenerhebung (z. B. ein nicht lesbarer Bereich) liegt in der Befund-JSON vor.",
                "{n} Hinweise der Datenerhebung (z. B. nicht lesbare Bereiche) liegen in der Befund-JSON vor.",
                "1 collection warning (for example an unreadable part) is listed in the findings JSON.",
                "{n} collection warnings (for example unreadable parts) are listed in the findings JSON."));
        }

        return notes;
    }

    /// <summary>
    /// The note on the two baselines for domain controllers, when the run has checks of both families: AD-0623 to AD-0626 (Microsoft) and AD-0921 to AD-0928 (CIS)
    /// compare the same Group Policy with target values that partly contradict each other. The report does not decide which baseline is binding.
    /// </summary>
    private static string? ConflictNote(IEnumerable<string> ids)
    {
        var all = ids.ToList();
        if (!all.Any(id => DcMicrosoftBaseline.IsMatch(id)) || !all.Any(id => DcCisBaseline.IsMatch(id)))
        {
            return null;
        }

        return T(
            "AD-0623 bis AD-0626 und AD-0921 bis AD-0928 vergleichen dieselben Gruppenrichtlinien der Domänencontroller mit zwei Baselines, der Microsoft Security "
            + "Baseline und dem CIS Benchmark. Für einige Einstellungen verlangen beide unterschiedliche Sollwerte, zum Beispiel für die "
            + "Kontosperrschwelle (Microsoft: 1 bis 10 Fehlversuche, CIS: 1 bis 5). Ein Domänencontroller kann dann nur eine der beiden Vorgaben "
            + "erfüllen, und dieselbe Einstellung kann in beiden Befunden als Abweichung erscheinen. Solche Einstellungen tragen im Befund einen "
            + "Hinweis mit dem Sollwert der anderen Baseline. Welche Baseline führend ist, legt die Organisation fest.",
            "AD-0623 to AD-0626 and AD-0921 to AD-0928 compare the same Group Policy of the domain controllers with two baselines, the Microsoft Security Baseline "
            + "and the CIS Benchmark. For some settings the two expect different values, for example for the account lockout threshold "
            + "(Microsoft: 1 to 10 failed attempts, CIS: 1 to 5). A domain controller can then meet only one of the two, and the same setting can "
            + "appear as a deviation in both findings. Such settings carry a note in the finding with the value of the other baseline. Which "
            + "baseline is binding is for the organisation to decide.");
    }

    /// <summary>
    /// True when the report shows the finding as not assessable: the assessment is notReadable, or the assessment is complete and the outcome is
    /// none of Fail, Warning, Pass and Accepted (Error, NotApplicable).
    /// </summary>
    public static bool IsNotAssessable(string outcome, string assessment) =>
        assessment == "notReadable" || (assessment == "complete" && !RatedOutcomes.Contains(outcome));

    /// <summary>
    /// One note per group of two or more not assessable checks of a collective family with the same (trimmed) summary; the ids in natural order,
    /// the notes in the order of the first finding of each group.
    /// </summary>
    private static List<ReportCollectiveNote> CollectiveNotes(IEnumerable<ReportContentFinding> findings)
    {
        var groups = new List<(string Family, string Summary, List<string> Ids)>();
        foreach (var finding in findings)
        {
            var summary = finding.Summary?.Trim() ?? string.Empty;
            if (!IsNotAssessable(finding.Outcome, finding.Assessment) || summary.Length == 0)
            {
                continue;
            }

            foreach (var (pattern, family) in CollectiveFamilies)
            {
                if (!pattern.IsMatch(finding.Id))
                {
                    continue;
                }

                var index = groups.FindIndex(g => g.Family == family && g.Summary == summary);
                if (index < 0)
                {
                    groups.Add((family, summary, new List<string>()));
                    index = groups.Count - 1;
                }

                if (!groups[index].Ids.Contains(finding.Id))
                {
                    groups[index].Ids.Add(finding.Id);
                }

                break;
            }
        }

        var notes = new List<ReportCollectiveNote>();
        foreach (var (family, summary, ids) in groups.Where(g => g.Ids.Count >= 2))
        {
            var sorted = ids.OrderBy(id => id, NaturalOrder.Instance).ToList();
            var reason = summary.TrimEnd(' ', '.');
            var range = IdRange(sorted);
            notes.Add(new ReportCollectiveNote(sorted, T(
                $"Hinweis: Die Prüfungen {range} ({family}) konnten nicht bewertet werden: {reason}.",
                $"Note: The checks {range} ({family}) could not be assessed: {reason}.")));
        }

        return notes;
    }

    /// <summary>
    /// The note under the action plan why a work package can show no change of the index ("49 → 49"); the example is the first package of the plan
    /// without a change, and is left out when every package changes the index. Empty when the plan has no packages.
    /// </summary>
    private static string PlanNote(IReadOnlyList<ReportPlanPackage> packages)
    {
        if (packages.Count == 0)
        {
            return string.Empty;
        }

        var same = packages.FirstOrDefault(p => p.IndexBefore == p.IndexAfter)?.IndexAfter;
        if (Loc.IsGerman)
        {
            var example = same is null ? string.Empty : $" (z. B. „{same} → {same}“)";
            return "Solange kritische Befunde offen sind, begrenzen sie den Gesamtindex (Deckelung). Der Gesamtindex steigt daher erst, "
                   + $"wenn alle kritischen Befunde behoben sind; bis dahin können Arbeitspakete keine Veränderung des Index zeigen{example}, "
                   + "obwohl sie Risiken beseitigen.";
        }

        var exampleEn = same is null ? string.Empty : $" (for example \"{same} → {same}\")";
        return "As long as critical findings are open, they cap the overall index. The overall index therefore rises only when all critical "
               + $"findings are fixed; until then work packages can show no change of the index{exampleEn} although they remove risks.";
    }

    private static readonly Regex NumberedId = new(@"^(.*?)(\d+)$", RegexOptions.CultureInvariant);

    /// <summary>"AD-0929 bis AD-0936" for three or more consecutive numbers of one prefix, else "A, B und C".</summary>
    internal static string IdRange(IReadOnlyList<string> ids)
    {
        var split = ids.Select(id => NumberedId.Match(id)).ToList();
        if (ids.Count >= 3 && split.All(m => m.Success) && split.Select(m => m.Groups[1].Value).Distinct(StringComparer.Ordinal).Count() == 1)
        {
            var numbers = split.Select(m => int.Parse(m.Groups[2].Value, System.Globalization.CultureInfo.InvariantCulture)).ToList();
            if (numbers.Select((n, i) => n - i).All(n => n == numbers[0]))
            {
                return $"{ids[0]} {T("bis", "to")} {ids[^1]}";
            }
        }

        return string.Join(", ", ids.Take(ids.Count - 1)) + T(" und ", " and ") + ids[^1];
    }

    /// <summary>Natural order of ids: the digit runs compare as numbers, the rest case-insensitively (AD-0929, AD-0930 … AD-0936).</summary>
    private sealed class NaturalOrder : IComparer<string>
    {
        public static readonly NaturalOrder Instance = new();

        private static readonly Regex Parts = new(@"(\d+)", RegexOptions.CultureInvariant);

        public int Compare(string? x, string? y)
        {
            var a = Parts.Split(x ?? string.Empty);
            var b = Parts.Split(y ?? string.Empty);
            for (var i = 0; i < Math.Min(a.Length, b.Length); i++)
            {
                // Regex.Split with a capturing group alternates text (even index) and digits (odd index), as re.split in the renderer
                var c = i % 2 == 1
                    ? System.Numerics.BigInteger.Parse(a[i], System.Globalization.CultureInfo.InvariantCulture).CompareTo(System.Numerics.BigInteger.Parse(b[i], System.Globalization.CultureInfo.InvariantCulture))
                    : string.Compare(a[i].ToUpperInvariant(), b[i].ToUpperInvariant(), StringComparison.Ordinal);
                if (c != 0)
                {
                    return c;
                }
            }

            return a.Length.CompareTo(b.Length);
        }
    }
}
