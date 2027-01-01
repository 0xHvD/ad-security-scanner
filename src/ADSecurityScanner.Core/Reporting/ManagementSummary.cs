using ADSecurityScanner.Core.Localization;

namespace ADSecurityScanner.Core.Reporting;

/// <summary>One audit area as the management summary needs it: the short title, the status (<c>fail</c>, <c>pass</c>, <c>notAssessed</c>) and the index.</summary>
public sealed record SummaryArea(string ShortTitle, string Status, int? Index);

/// <summary>An attack path to domain takeover as the management summary needs it: where it starts and what kind of principal that is (<c>broad</c> = every account of the domain).</summary>
public sealed record SummaryPath(string Entry, string EntryKind);

/// <summary>
/// What the management summary of a run is built from. The counts are those of the display statuses of the report: an area with a check not met
/// (a failure or a warning, also of a partly assessed check) has the status <c>fail</c>, and the critical findings are the checks not met with
/// severity Critical. The checks that were only partly assessed, could not be read or concern a component that is not present are named in their
/// own sentences.
/// </summary>
public sealed record SummaryInput(
    string Grade,
    IReadOnlyList<SummaryArea> Areas,
    int CriticalFailed,
    IReadOnlyList<SummaryPath> Paths,
    int PartlyAssessed,
    int NotReadable,
    int NotPresent);

/// <summary>The management summary as it goes into the findings file: the grade it describes and the text in the language of the file.</summary>
public sealed record ManagementSummaryText(string Grade, string Text);

/// <summary>
/// Writes the management summary of the report: a text that follows the rating. The wording is graded by the grade of the posture index (A very good,
/// B good, C mostly protected with gaps, D only partly protected, F insufficient, N/A not rated), followed by what the numbers say (audit areas with
/// unmet requirements, critical findings, the weakest areas, attack paths, checks that could not be fully assessed). The scanner writes it into the
/// findings file (<c>managementSummary.text</c>) in the language of the file; the report renderer only shows it.
/// </summary>
public static class ManagementSummary
{
    /// <summary>Areas at or above this index are not named as "weakest": there is nothing to improve there that a summary should mention.</summary>
    private const int WeakAreaLimit = 90;

    public static ManagementSummaryText Build(SummaryInput input)
    {
        var text = new List<string> { Level(input.Grade) };
        if (input.Grade == "F")
        {
            text.Add(AttackerSentence(input.Paths));
        }

        var count = input.Areas.Count;
        var failing = input.Areas.Count(a => a.Status == "fail");
        if (failing == 0)
        {
            text.Add(T("Kein Prüfgebiet enthält nicht erfüllte Anforderungen.", "No audit area contains unmet requirements."));
        }
        else
        {
            var areas = failing == 1
                ? T($"1 von {count} Prüfgebieten enthält nicht erfüllte Anforderungen", $"1 of {count} audit areas contains unmet requirements")
                : T($"{failing} von {count} Prüfgebieten enthalten nicht erfüllte Anforderungen", $"{failing} of {count} audit areas contain unmet requirements");
            var critical = input.CriticalFailed switch
            {
                0 => T(", keine davon ist kritisch.", ", none of them critical."),
                1 => T("; 1 Befund ist kritisch.", "; 1 finding is critical."),
                var n => T($"; {n} Befunde sind kritisch.", $"; {n} findings are critical.")
            };
            text.Add(areas + critical);
        }

        var weakest = input.Areas.Where(a => a.Index is not null).OrderBy(a => a.Index).Take(2).ToList();
        if (weakest.Count > 0 && weakest[0].Index < WeakAreaLimit)
        {
            text.Add(T("Am schwächsten bewertet: ", "Weakest: ") + string.Join(T(" und ", " and "), weakest.Select(a => $"{a.ShortTitle} ({a.Index})")) + ".");
        }

        if (input.Paths.Count > 0)
        {
            text.Add(PathSentence(input.Paths.Count, input.Paths.Count(p => p.EntryKind == "broad")));
        }

        if (Action(input.Grade) is { } action)
        {
            text.Add(action);
        }

        if (input.PartlyAssessed > 0)
        {
            text.Add(input.PartlyAssessed == 1
                ? T("1 Check wurde nur teilweise bewertet.", "1 check was only partly assessed.")
                : T($"{input.PartlyAssessed} Checks wurden nur teilweise bewertet.", $"{input.PartlyAssessed} checks were only partly assessed."));
        }

        if (input.NotReadable > 0)
        {
            text.Add(input.NotReadable == 1
                ? T("1 Check konnte nicht bewertet werden (Daten nicht lesbar oder nicht erfasst).", "1 check could not be assessed (data not readable or not collected).")
                : T($"{input.NotReadable} Checks konnten nicht bewertet werden (Daten nicht lesbar oder nicht erfasst).", $"{input.NotReadable} checks could not be assessed (data not readable or not collected)."));
        }

        if (input.NotPresent > 0)
        {
            text.Add(input.NotPresent == 1
                ? T("1 Check betrifft eine Komponente, die in der Umgebung nicht vorhanden ist.", "1 check concerns a component that is not present in the environment.")
                : T($"{input.NotPresent} Checks betreffen Komponenten, die in der Umgebung nicht vorhanden sind.", $"{input.NotPresent} checks concern components that are not present in the environment."));
        }

        return new ManagementSummaryText(input.Grade, string.Join(" ", text));
    }

    private static string T(string german, string english) => Loc.IsGerman ? german : english;

    /// <summary>The opening sentence(s): what the grade says about the environment.</summary>
    private static string Level(string grade) => grade switch
    {
        "A" => T("Die Active-Directory-Umgebung ist insgesamt sehr gut abgesichert. Es bestehen keine wesentlichen Lücken; verbleibende Befunde betreffen einzelne Härtungsmaßnahmen.",
                 "The Active Directory environment is very well protected overall. There are no significant gaps; the remaining findings concern individual hardening measures."),
        "B" => T("Die Active-Directory-Umgebung ist insgesamt gut abgesichert. Die verbleibenden Befunde betreffen einzelne Härtungsmaßnahmen.",
                 "The Active Directory environment is well protected overall. The remaining findings concern individual hardening measures."),
        "C" => T("Die Active-Directory-Umgebung ist überwiegend abgesichert, weist aber in mehreren Prüfgebieten Lücken auf, die Angreifern die Ausweitung ihrer Rechte erleichtern.",
                 "The Active Directory environment is mostly protected, but several audit areas show gaps that make privilege escalation easier for attackers."),
        "D" => T("Die Active-Directory-Umgebung ist nur teilweise abgesichert. In vielen Prüfgebieten bestehen Lücken, die Angreifern die Ausweitung ihrer Rechte erleichtern; es besteht deutlicher Handlungsbedarf.",
                 "The Active Directory environment is only partly protected. Many audit areas show gaps that make privilege escalation easier for attackers; there is a clear need for action."),
        "F" => T("Die Active-Directory-Umgebung ist unzureichend abgesichert. Es besteht dringender Handlungsbedarf.",
                 "The Active Directory environment is insufficiently protected. Urgent action is required."),
        _ => T("Es konnten zu wenige Prüfungen bewertet werden, um einen Gesamtindex zu bilden.", "Too few checks could be assessed to compute an overall index.")
    };

    /// <summary>What to do, by the grade: from routine operation (B) to immediately (F); nothing for A or when there is no grade.</summary>
    private static string? Action(string grade) => grade switch
    {
        "B" => T("Die verbleibenden Befunde lassen sich im Regelbetrieb schließen.", "The remaining findings can be closed in routine operations."),
        "C" => T("Die offenen Befunde sollten zeitnah nach dem Maßnahmenplan geschlossen werden.", "The open findings should be closed promptly according to the action plan."),
        "D" => T("Die Maßnahmen des Maßnahmenplans sollten priorisiert und kurzfristig umgesetzt werden.", "The measures of the action plan should be prioritised and implemented in the short term."),
        "F" => T("Die Maßnahmen der ersten Phase des Maßnahmenplans sollten umgehend umgesetzt werden.", "The measures of the first phase of the action plan should be implemented immediately."),
        _ => null
    };

    /// <summary>
    /// Who can take over the domain, derived from the attack paths: an ordinary user when a path is open to every account; else whoever controls the
    /// Entra Connect account (when a path starts there) or the entry account of a path; no claim without paths.
    /// </summary>
    private static string AttackerSentence(IReadOnlyList<SummaryPath> paths)
    {
        if (paths.Count == 0)
        {
            return T("Es bestehen schwerwiegende Schwachstellen, die einem Angreifer die Ausweitung seiner Rechte erheblich erleichtern.",
                     "There are serious weaknesses that make it considerably easier for an attacker to escalate privileges.");
        }

        if (paths.Any(p => p.EntryKind == "broad"))
        {
            return T("Es bestehen Schwachstellen, über die ein Angreifer mit einem gewöhnlichen Benutzerkonto die Kontrolle über die Domäne erlangen kann.",
                     "There are weaknesses through which an attacker with an ordinary user account can gain control of the domain.");
        }

        if (paths.Any(p => IsEntraConnectAccount(p.Entry)))
        {
            return T("Es bestehen Schwachstellen, über die ein Angreifer, der das Entra-Connect-Konto oder ein privilegiertes Konto kontrolliert, die Domäne übernehmen kann.",
                     "There are weaknesses through which an attacker who controls the Entra Connect account or a privileged account can take over the domain.");
        }

        return T("Es bestehen Schwachstellen, über die ein Angreifer, der das Einstiegskonto eines Angriffspfads oder ein privilegiertes Konto kontrolliert, die Domäne übernehmen kann.",
                 "There are weaknesses through which an attacker who controls the entry account of an attack path or a privileged account can take over the domain.");
    }

    private static string PathSentence(int paths, int broad)
    {
        if (paths == 1)
        {
            return broad > 0
                ? T("Die Angriffspfadanalyse zeigt 1 Pfad zur Domänenübernahme. Er ist für jedes Konto der Domäne erreichbar.", "The attack path analysis shows 1 path to domain takeover. It is open to every account of the domain.")
                : T("Die Angriffspfadanalyse zeigt 1 Pfad zur Domänenübernahme. Dieser ist nicht für jedes Konto der Domäne erreichbar.", "The attack path analysis shows 1 path to domain takeover. It is not open to every account of the domain.");
        }

        if (broad == 0)
        {
            return T($"Die Angriffspfadanalyse zeigt {paths} Pfade zur Domänenübernahme, keiner davon ist für jedes Konto der Domäne erreichbar.",
                     $"The attack path analysis shows {paths} paths to domain takeover, none of them open to every account of the domain.");
        }

        return broad == 1
            ? T($"Die Angriffspfadanalyse zeigt {paths} Pfade zur Domänenübernahme, 1 davon ist für jedes Konto der Domäne erreichbar.",
                $"The attack path analysis shows {paths} paths to domain takeover, 1 of them open to every account of the domain.")
            : T($"Die Angriffspfadanalyse zeigt {paths} Pfade zur Domänenübernahme, {broad} davon sind für jedes Konto der Domäne erreichbar.",
                $"The attack path analysis shows {paths} paths to domain takeover, {broad} of them open to every account of the domain.");
    }

    /// <summary>
    /// True for the synchronisation account of Microsoft Entra Connect: sAMAccountName starting with MSOL_ or Sync_ (case-insensitive). Accepts
    /// <c>DOMAIN\name</c>, <c>name@domain</c> and <c>CN=name,...</c> as well.
    /// </summary>
    public static bool IsEntraConnectAccount(string name)
    {
        var n = name.Trim();
        var backslash = n.LastIndexOf('\\');
        if (backslash >= 0)
        {
            n = n[(backslash + 1)..];
        }

        if (n.StartsWith("CN=", StringComparison.OrdinalIgnoreCase))
        {
            n = n[3..];
            var comma = n.IndexOf(',');
            if (comma >= 0)
            {
                n = n[..comma];
            }
        }

        var at = n.IndexOf('@');
        if (at >= 0)
        {
            n = n[..at];
        }

        return n.StartsWith("MSOL_", StringComparison.OrdinalIgnoreCase) || n.StartsWith("Sync_", StringComparison.OrdinalIgnoreCase);
    }
}
