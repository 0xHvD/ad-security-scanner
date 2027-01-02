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

    public AdDashboard(FindingsModel document, DocumentOptions options) : base(PathFindings.Split(document, AttackPathCheckId), options)
    {
    }

    protected override string ModuleCss => DocumentAssets.Text("dashboard-ad.css");

    protected override string ModuleScript => DocumentAssets.Text("dashboard-graph.js") + "\n" + DocumentAssets.Text("dashboard-ad.js");

    protected override string ItemsRoute => "findings";

    protected override string AreaChart => "radar";

    protected override IReadOnlyList<string> AlwaysShown { get; } = new[] { DisplayStatus.Fail, DisplayStatus.Pass, DisplayStatus.Accepted, DisplayStatus.NotAssessable };

    protected override bool ListAreaCodes => true;

    /// <summary>The index is only shown as measured; its course over the scans is in the index document (<see cref="IndexDocument"/>).</summary>
    protected override bool ShowForecast => false;

    /// <summary>A later scan reads the time of the run and the weight of the checks back from the page (<see cref="History.RunFile"/>).</summary>
    protected override void AddMeta(Dictionary<string, object?> meta) => meta["completedAt"] = Doc.CompletedAt;

    protected override IReadOnlyList<string> Severities { get; } = new[] { "critical", "high", "medium", "low" };

    private int AffectedObjects => Doc.Items.Sum(i => i.Data.Int("affectedCount") ?? 0);

    protected override string Domain() => Or(Doc.TargetDomain, Doc.TargetName);

    protected override string Context() => Domain();

    protected override string ContextLine() => $"{L("Domäne", "Domain")}: {Domain()}";

    protected override void AddPosture(Dictionary<string, object?> posture) => posture["objects"] = AffectedObjects;

    protected override string AreaCode(Area area) => area.Id;

    protected override void AddArea(Dictionary<string, object?> model, Area area)
    {
        model["keepOrder"] = ListedByTechnique(area);
        model["review"] = Array.Empty<string>();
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

    /// <summary>The findings beyond the first one of the path check: they are findings, but not checks.</summary>
    private int MorePaths => Math.Max(0, Doc.Items.Count(i => IsPathCheck(i.Id)) - 1);

    protected override IEnumerable<object> Kpis()
    {
        var counts = Doc.Rating.Counts;
        var critical = Doc.Rating.FailBySeverity["critical"];
        var more = MorePaths;
        yield return Kpi(L("Prüfgebiete", "Audit areas"), Doc.Areas.Count, "#/areas");
        yield return Kpi("Checks", counts.Total - more, ItemsHref());
        yield return Kpi(L("Bewertet", "Assessed"), Assessed(counts) - more, ItemsHref("status=fail,accepted,pass"));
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
        yield return ("Checks", $"{Doc.Rating.Counts.Total - MorePaths}");
        yield return (L("Autor", "Author"), Author);
        yield return (L("Modus", "Mode"), Content["mode"]);
        yield return (L("Produkt", "Product"), Doc.Product);
        yield return ("Version", Doc.ToolLabel);
    }

    private static bool IsPathCheck(string id) => id == AttackPathCheckId || id.StartsWith(AttackPathCheckId + ".", StringComparison.Ordinal);

    protected override void AddItem(Dictionary<string, object?> model, Item item)
    {
        var check = item.Data;
        var isPathCheck = IsPathCheck(item.Id);
        var details = check.Strings("details");
        // the recommendation: for findings, accepted risks and passed checks; never for checks that were not assessed or are not applicable
        var stepsShown = !Blank(item.Recommendation) && item.DisplayStatus is DisplayStatus.Fail or DisplayStatus.Accepted or DisplayStatus.Pass;
        var plain = MarkdownLite.ToPlain(item.Recommendation);

        if (item.Id.StartsWith(AttackPathCheckId + ".", StringComparison.Ordinal))
        {
            model["path"] = int.Parse(item.Id[(AttackPathCheckId.Length + 1)..], System.Globalization.CultureInfo.InvariantCulture) - 1;
        }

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
        model["postureWeight"] = check.Number("postureWeight");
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
    private static object? Graph(JsonElement graph) => graph.ValueKind != JsonValueKind.Object ? null : new
    {
        nodes = graph.Objs("nodes").Select(n => new { n = n.Text("name"), k = n.Text("kind"), f = n.Strings("flags"), g = n.Text("takeover") }).ToList(),
        edges = graph.Objs("edges").Select(e => new { s = e.Int("from") ?? 0, t = e.Int("to") ?? 0, k = e.Text("kind"), l = e.Text("label"), r = e.Text("relation") }).ToList(),
        omitted = graph.Int("omittedNodes") ?? 0
    };

    protected override void AddModel(Dictionary<string, object?> model, IReadOnlyList<Item> items)
    {
        var check = items.FirstOrDefault(i => IsPathCheck(i.Id));
        var paths = (check?.Data ?? default).Obj("data").Objs("attackPaths").Select(p =>
        {
            var steps = p.Objs("steps").ToList();
            return new
            {
                entry = p.Text("entry"),
                kind = p.Text("entryKind"),
                exposed = p.Int("exposedUsers") ?? 0,
                length = p.Int("length") ?? steps.Count,
                steps = steps.Select(s => new { relation = s.Text("relation"), to = s.Text("to") }).ToList()
            };
        }).ToList();

        // objects that several paths share: securing one of them closes all of these paths. A group or computer at the end of a path is not the gap, what leads there is
        var control = (check?.Data ?? default).Obj("data").Obj("controlGraph");
        var chokePoints = (check?.Data ?? default).Obj("data").Objs("attackPaths")
            .SelectMany(p => p.Objs("steps").Reverse().Where((s, fromEnd) => fromEnd > 0 || s.Text("toKind") == "object").Select(s => s.Text("to")).Distinct())
            .GroupBy(node => node)
            .Where(g => g.Count() > 1)
            .OrderByDescending(g => g.Count()).ThenBy(g => g.Key, StringComparer.OrdinalIgnoreCase)
            .Take(6)
            .Select(g => new { node = g.Key, paths = g.Count() });
        model["ad"] = new { pathCheck = check is not null, pathCheckId = AttackPathCheckId, attackPaths = paths, chokePoints, graph = Graph(control) };

        // the manual review items stay in the findings file; this dashboard shows what the scan assessed
        model["manualReview"] = Array.Empty<object>();
        model["scale"] = Content.Scale.Where(e => e.Status != DisplayStatus.Manual).Select(e => new[] { e.Status, Or(e.Label, StatusLabel(e.Status)), e.Text });

        var templates = Doc.ScannerData.Obj("certificateTemplates");
        if (templates.ValueKind == JsonValueKind.Object)
        {
            model["certificateTemplates"] = new { lead = templates.Text("lead"), note = templates.Text("note"), templates = templates.Objs("templates") };
        }

        var domain = Doc.ScannerData.Obj("domainInformation");
        if (domain.ValueKind == JsonValueKind.Object)
        {
            model["domainInformation"] = domain;
        }

        var accounts = Doc.ScannerData.Obj("accounts");
        if (accounts.ValueKind == JsonValueKind.Object)
        {
            model["accounts"] = new { users = Accounts(accounts.Obj("users"), false), computers = Accounts(accounts.Obj("computers"), true), groups = Groups(accounts.Obj("privilegedGroups")), services = Services(accounts.Obj("serviceAccounts")) };
        }
    }

    private static readonly string[] MemberFields =
    {
        "name", "enabled", "active", "passwordNeverExpires", "lockedOut", "smartCardRequired", "serviceAccount", "cannotBeDelegated", "created", "lastLogon", "passwordLastSet",
        "protectedUser", "distinguishedName"
    };

    /// <summary>The privileged groups; <c>null</c> for a file without them. A row has the values of a member in the order of <see cref="MemberFields"/>.</summary>
    private static object? Groups(JsonElement list) => list.ValueKind != JsonValueKind.Object ? null : new
    {
        lead = list.Text("lead"),
        note = list.Text("note"),
        columns = MemberFields,
        groups = list.Objs("groups").Select(g => new
        {
            name = g.Text("name"),
            nested = g.Strings("nestedGroups"),
            computers = g.Strings("computers"),
            external = g.Int("externalMembers") ?? 0,
            rows = g.Objs("members").Select(m => MemberFields.Select(f => m.Get(f)))
        })
    };

    /// <summary>The service accounts; <c>null</c> for a file without them.</summary>
    private static object? Services(JsonElement list) => list.ValueKind != JsonValueKind.Object ? null : new
    {
        lead = list.Text("lead"),
        note = list.Text("note"),
        accounts = list.Objs("accounts")
    };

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

    protected override Dictionary<string, string> Labels()
    {
        var labels = base.Labels();
        labels["navAreas"] = L("Prüfgebiete", "Audit areas");
        labels["navItems"] = L("Alle Befunde", "All findings");
        labels["navPaths"] = L("Angriffspfade", "Attack paths");
        labels["navUsers"] = L("Benutzerkonten", "User accounts");
        labels["navComputers"] = L("Computerkonten", "Computer accounts");
        labels["navDomain"] = L("Domain-Informationen", "Domain information");
        labels["navPrivileged"] = L("Privilegierte Konten", "Privileged accounts");
        labels["yes"] = L("JA", "YES");
        labels["no"] = L("NEIN", "NO");
        labels["pgGroup"] = L("Gruppe", "Group name");
        labels["pgAll"] = L("Alle Benutzer in privilegierten Gruppen", "All users in privileged groups");
        labels["pgNone"] = L("Diese Gruppe hat keine Benutzer.", "This group has no users.");
        labels["pgNested"] = L("Verschachtelte Gruppen", "Nested groups");
        labels["pgComputers"] = L("Computer", "Computers");
        labels["pgExternal"] = L("Mitglieder aus anderen Domänen", "Members of other domains");
        labels["pgBuiltIn"] = L("BuiltIn Gruppen", "BuiltIn Groups");
        labels["pgServices"] = L("Dienstkonten", "Service Accounts");
        labels["pgNoServices"] = L("Keine Dienstkonten gefunden.", "No service accounts found.");
        labels["pgSearch"] = L("Suchen …", "Search …");
        labels["pgShown"] = L("{0} von {1} Zeilen", "{0} of {1} rows");
        void Column(string key, string de, string en, string tipDe, string tipEn)
        {
            labels["pg_" + key] = L(de, en);
            labels["pgt_" + key] = L(tipDe, tipEn);
        }

        labels["ctTitle"] = L("Aktive Zertifikatvorlagen", "Active certificate templates");
        labels["ctNone"] = L("Keine aktiven Zertifikatvorlagen.", "No active certificate templates.");
        Column("template", "Vorlage", "Template", "", "");
        Column("displayName", "Anzeigename", "Display name", "", "");
        Column("purposes", "Zwecke", "Purposes", "Erweiterte Schlüsselverwendung (EKU) des ausgestellten Zertifikats.", "Extended key usage (EKU) of the issued certificate.");
        Column("logon", "Anmeldung möglich", "Logon possible", "Mit dem Zertifikat kann man sich an der Domäne anmelden.", "The certificate can be used to log on to the domain.");
        Column("enrollees", "Registrierung durch", "May enroll", "Wer das Zertifikat anfordern darf, ohne die Administratoren.", "Who may request the certificate, without the administrators.");
        Column("suppliesSubject", "Name frei wählbar", "Requester sets name", "Der Antragsteller bestimmt den Namen im Zertifikat. Zusammen mit „Anmeldung möglich“ und ohne Genehmigung ist das ESC1.", "The requester decides the name in the certificate. Together with \"Logon possible\" and without approval this is ESC1.");
        Column("approval", "Genehmigung nötig", "Approval required", "Ein Zertifikatmanager muss die Anforderung genehmigen, oder sie braucht die Signatur einer berechtigten Person.", "A certificate manager has to approve the request, or it needs the signature of an authorized person.");
        Column("signatures", "Nötige Signaturen", "Required signatures", "", "");
        Column("exportableKey", "Schlüssel exportierbar", "Key exportable", "Der private Schlüssel lässt sich vom Computer kopieren.", "The private key can be copied from the computer.");
        Column("noSecurityExtension", "Ohne SID-Erweiterung", "No SID extension", "", "");
        Column("minimalKeySize", "Schlüssellänge (Bit)", "Key size (bits)", "Minimale Schlüssellänge der Vorlage.", "Minimum key size of the template.");
        Column("validityDays", "Gültigkeit (Tage)", "Validity (days)", "Gültigkeitsdauer eines ausgestellten Zertifikats.", "How long an issued certificate is valid.");
        Column("publishedOn", "Veröffentlicht auf", "Published on", "", "");
        Column("schemaVersion", "Schemaversion", "Schema version", "", "");
        Column("issuancePolicies", "Ausstellungsrichtlinien", "Issuance policies", "", "");
        Column("owner", "Besitzer", "Owner", "", "");
        Column("type", "Typ", "Type", "Benutzerkonto, gruppenverwaltetes (gMSA) oder delegiertes (dMSA) Dienstkonto. Bei gMSA und dMSA verwaltet die Domäne das Kennwort.", "User account, group managed (gMSA) or delegated managed (dMSA) service account. The domain manages the password of a gMSA and a dMSA.");
        Column("recognizedBy", "Erkannt an", "Recognized by", "Merkmal, an dem die Prüfung das Dienstkonto erkannt hat.", "Sign by which the scan recognized the service account.");
        Column("privileged", "Privilegiert", "Privileged", "Mitglied einer privilegierten Gruppe oder durch adminCount geschützt.", "Member of a privileged group or protected through adminCount.");
        Column("encryption", "Verschlüsselung", "Encryption", "Kerberos-Verschlüsselung (msDS-SupportedEncryptionTypes). Ohne Festlegung gilt die Vorgabe der Domänencontroller.", "Kerberos encryption (msDS-SupportedEncryptionTypes). When it is not set, the default of the domain controllers applies.");
        Column("delegation", "Delegierung", "Delegation", "Recht des Kontos, sich im Namen anderer Benutzer anzumelden.", "Right of the account to log on in the name of other users.");
        Column("servicePrincipalNames", "Dienstprinzipalnamen (SPN)", "Service principal names (SPN)", "", "");
        Column("delegationTargets", "Ziele der Delegierung", "Delegation targets", "", "");
        Column("privilegedGroups", "Privilegierte Gruppen", "Privileged groups", "", "");
        Column("passwordReaders", "Dürfen das Kennwort abrufen", "May retrieve the password", "", "");
        Column("noPreAuthentication", "Ohne Kerberos-Vorauthentifizierung", "No Kerberos pre-authentication", "", "");
        Column("reversibleEncryption", "Umkehrbare Verschlüsselung", "Reversible encryption", "", "");
        Column("total", "Benutzer", "Users", "Alle Benutzer der Gruppe, auch über verschachtelte Gruppen.", "All users of the group, through nested groups too.");
        Column("nEnabled", "Aktiviert", "Enabled", "Zahl der aktivierten Konten.", "Number of enabled accounts.");
        Column("nDisabled", "Deaktiviert", "Disabled", "Zahl der deaktivierten Konten.", "Number of disabled accounts.");
        Column("nInactive", "Inaktiv", "Inactive", "Aktivierte Konten ohne Anmeldung seit mehr als 90 Tagen.", "Enabled accounts without a logon for more than 90 days.");
        Column("nProtected", "In Protected Users", "In Protected Users", "Zahl der Konten in der Gruppe Protected Users.", "Number of accounts in the group Protected Users.");
        Column("nDelegable", "Delegierbar", "Can be delegated", "Konten ohne das Kennzeichen „Konto ist vertraulich und kann nicht delegiert werden“.", "Accounts without the flag \"Account is sensitive and cannot be delegated\".");
        Column("external", "Externe Mitglieder", "External members", "Direkte Mitglieder aus anderen Domänen oder Gesamtstrukturen.", "Direct members of other domains or forests.");
        Column("name", "SamAccountName", "SamAccountName", "Anmeldename des Kontos.", "Logon name of the account.");
        Column("enabled", "Aktiviert", "Enabled", "Das Konto ist aktiviert.", "The account is enabled.");
        Column("active", "Aktiv", "Active", "Aktiviert und in den letzten 90 Tagen angemeldet. Ohne Anmeldung zählt das Erstellungsdatum.", "Enabled and logged on in the last 90 days. Without a logon, the creation date counts.");
        Column("passwordNeverExpires", "Kennwort läuft nie ab", "Pwd never expires", "Das Konto ist vom Ablauf des Kennworts ausgenommen.", "The account is exempt from password expiry.");
        Column("lockedOut", "Gesperrt", "Locked", "Nach Fehlanmeldungen zum Zeitpunkt der Prüfung gesperrt.", "Locked out after failed logons at the time of the scan.");
        Column("smartCardRequired", "Smartcard erforderlich", "Smart card required", "Die interaktive Anmeldung ist nur mit Smartcard möglich.", "Interactive logon needs a smart card.");
        Column("serviceAccount", "Dienstkonto", "Service account", "Das Konto hat einen Dienstprinzipalnamen (SPN) und ist damit für Kerberoasting angreifbar.", "The account has a service principal name (SPN), so Kerberoasting is possible.");
        Column("cannotBeDelegated", "Delegierung gesperrt", "Cannot be delegated", "Das Kennzeichen „Konto ist vertraulich und kann nicht delegiert werden“ ist gesetzt.", "The flag \"Account is sensitive and cannot be delegated\" is present.");
        Column("created", "Erstellt", "Creation date", "Erstellungsdatum des Kontos.", "Creation date of the account.");
        Column("lastLogon", "Letzte Anmeldung", "Last login", "lastLogonTimestamp, auf etwa 14 Tage genau.", "lastLogonTimestamp, accurate to about 14 days.");
        Column("passwordLastSet", "Kennwort zuletzt gesetzt", "Password last set", "Datum der letzten Kennwortänderung.", "Date of the last password change.");
        Column("protectedUser", "In Protected Users", "In Protected Users", "Das Konto ist Mitglied der Gruppe Protected Users.", "The account is a member of the group Protected Users.");
        Column("distinguishedName", "Distinguished Name", "Distinguished name", "Ort des Kontos im Verzeichnis.", "Place of the account in the directory.");
        labels["accSearch"] = L("Konten suchen …", "Search accounts …");
        labels["accDelegation"] = L("Uneingeschränkte Delegierung", "Unconstrained delegation");
        labels["accDash"] = L("– = nicht geprüft, zum Beispiel bei deaktivierten Konten", "– = not checked, for example for disabled accounts");
        labels["accDashComputers"] = L("– = nicht geprüft, zum Beispiel bei deaktivierten Konten und Domänencontrollern", "– = not checked, for example for disabled accounts and domain controllers");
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
        labels["assessedOfTotal"] = L("Ergebnissen bewertet", "results assessed");
        labels["assessedOfTotalOne"] = L("Ergebnis bewertet", "result assessed");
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
        labels["nItems"] = L("Ergebnisse", "results");
        labels["nItemsOne"] = L("Ergebnis", "result");
        labels["nFindings"] = L("Befunde", "findings");
        labels["nFindingsOne"] = L("Befund", "finding");
        labels["nObjects"] = L("Objekte", "objects");
        labels["nObjectsOne"] = L("Objekt", "object");
        labels["prev"] = L("Vorheriger Befund", "Previous finding");
        labels["next"] = L("Nächster Befund", "Next finding");
        labels["pathsLead"] = Content.Of("attackPaths", "lead");
        labels["paths"] = L("Pfade", "Paths");
        labels["pathOne"] = L("Angriffspfad", "Attack path");
        labels["pathOpen"] = L("Diesen Pfad im Graphen zeigen", "Show this path in the graph");
        labels["pathsOpen"] = L("Alle Pfade im Graphen ansehen", "See all paths in the graph");
        labels["nPaths"] = L("Pfade", "paths");
        labels["nPathsOne"] = L("Pfad", "path");
        labels["chokePoints"] = L("Engstellen: Ein abgesichertes Objekt schließt mehrere dieser kürzesten Pfade. Danach neu prüfen, längere Pfade können bleiben.", "Choke points: securing one object closes several of these shortest paths. Scan again afterwards, longer paths can remain.");
        labels["chokePaths"] = L("{0} von {1} Pfaden führen darüber", "{0} of {1} paths lead through it");
        labels["clearSelection"] = L("Auswahl aufheben", "Clear the selection");
        labels["broadPaths"] = L("Für jedes Konto erreichbar", "Open to every account");
        labels["shortest"] = L("Kürzester Pfad", "Shortest path");
        labels["steps"] = L("Schritte", "steps");
        labels["stepsOne"] = L("Schritt", "step");
        GraphLabels(labels);
        labels["noPaths"] = Content.Of("attackPaths", "none");
        labels["pathsAdvancedOnly"] = Content.Of("attackPaths", "notRun");
        labels["scoreToday"] = L("Index heute", "Index today");
        labels["noPlan"] = L("Keine offenen Befunde – kein Maßnahmenplan nötig.", "No open findings – no action plan needed.");
        labels["objectsList"] = L("Betroffene Objekte (Liste)", "Affected objects (list)");
        labels["findingsFile"] = L("Befunde", "Findings");
        labels["itemsFile"] = L("Befunde", "Findings");
        labels["idTable"] = L("Kennungen der Prüfungen", "Check identifiers");
        labels["profile"] = L("Profil", "Profile");
        labels["startFirst"] = L("Zuerst beheben", "Fix first");
        labels["startFirstSub"] = L("Die ersten Arbeitspakete des Maßnahmenplans", "The first work packages of the action plan");
        labels["startPathsSub"] = L("Eine Abfrage öffnet den Graphen", "A query opens the graph");
        labels["startAreasSub"] = L("Klick öffnet das Prüfgebiet", "Click opens the audit area");
        return labels;
    }

    /// <summary>The texts of the attack path explorer.</summary>
    private void GraphLabels(Dictionary<string, string> labels)
    {
        labels["gQueries"] = L("Abfragen", "Queries");
        labels["qPaths"] = L("Kürzeste Pfade zur Domänenübernahme", "Shortest paths to domain takeover");
        labels["qPathsHint"] = L("Wer die Domäne übernehmen kann, ohne dafür vorgesehen zu sein, und über welches Objekt", "Who can take over the domain without being meant to, and through which object");
        labels["qBroad"] = L("Pfade für jedes Konto", "Paths open to every account");
        labels["qBroadHint"] = L("Wege, die bei „Jeder“, „Authentifizierte Benutzer“ oder „Domänen-Benutzer“ beginnen", "Ways that begin at Everyone, Authenticated Users or Domain Users");
        labels["qMembers"] = L("Mitglieder privilegierter Gruppen", "Members of privileged groups");
        labels["qMembersHint"] = L("Alle Mitglieder der Gruppen mit Kontrolle über die Domäne, auch über verschachtelte Gruppen", "All members of the groups with control of the domain, through nested groups too");
        labels["qDcsync"] = L("DCSync-Rechte", "DCSync rights");
        labels["qDcsyncHint"] = L("Wer alle Kennwort-Hashes der Domäne replizieren kann, ohne dafür vorgesehen zu sein", "Who can replicate all password hashes of the domain without being meant to");
        labels["qKerberoast"] = L("Kerberoasting-fähige Benutzer", "Kerberoastable users");
        labels["qKerberoastHint"] = L("Aktive Benutzer mit Dienstprinzipalnamen (SPN) und ihr Weg zur Domänenübernahme", "Enabled users with a service principal name (SPN) and their way to domain takeover");
        labels["qAsrep"] = L("AS-REP-Roasting-fähige Benutzer", "AS-REP roastable users");
        labels["qAsrepHint"] = L("Aktive Benutzer ohne Kerberos-Vorauthentifizierung und ihr Weg zur Domänenübernahme", "Enabled users without Kerberos pre-authentication and their way to domain takeover");
        labels["qUnconstrained"] = L("Uneingeschränkte Delegierung", "Unconstrained delegation");
        labels["qUnconstrainedHint"] = L("Konten, die das Ticket eines Domänencontrollers abgreifen können; Domänencontroller selbst zählen nicht", "Accounts that can capture the ticket of a domain controller; domain controllers themselves do not count");
        labels["qConstrained"] = L("Delegierung auf Domänencontroller", "Delegation to domain controllers");
        labels["qConstrainedHint"] = L("Eingeschränkte Delegierung auf einen Dienst eines Domänencontrollers", "Constrained delegation to a service of a domain controller");
        labels["qControl"] = L("Rechte auf kritischen Objekten", "Rights on critical objects");
        labels["qControlHint"] = L("Schreib- und Kontrollrechte auf Domäne, privilegierten Gruppen und OUs mit geschützten Konten", "Write and control rights on the domain, privileged groups and OUs with protected accounts");
        labels["qPolicies"] = L("Schreibrechte auf GPOs und SYSVOL", "Write access to GPOs and SYSVOL");
        labels["qPoliciesHint"] = L("Wer Richtlinien oder Skripte ändern kann, die auf Domänencontrollern wirken", "Who can change policies or scripts that apply to domain controllers");
        labels["gFrom"] = L("Start: Benutzer, Gruppe, Computer …", "Start: user, group, computer …");
        labels["gTo"] = L("Ziel (leer: jede Domänenübernahme)", "Target (empty: any domain takeover)");
        labels["gFindPath"] = L("Weg suchen", "Find path");
        labels["gUnknown"] = L("„{0}“ ist nicht im Graphen. Er enthält nur Objekte mit einem Weg zur Domänenübernahme und angreifbare Konten.", "\"{0}\" is not in the graph. It holds only objects with a way to domain takeover and accounts that can be attacked.");
        labels["gNoPathBetween"] = L("Zwischen diesen Objekten gibt es keinen Weg.", "There is no way between these objects.");
        labels["gNothing"] = L("Nichts gefunden: Zu dieser Abfrage gibt es kein Objekt.", "Nothing found: no object matches this query.");
        labels["gNoWay"] = L("kein Weg zur Domänenübernahme", "no way to domain takeover");
        labels["gToTier0"] = L("{0} bis zur Domänenübernahme", "{0} to domain takeover");
        labels["gRelations"] = L("Beziehungen", "relations");
        labels["gRelationsOne"] = L("Beziehung", "relation");
        labels["gNotDrawn"] = L("{0} weitere nicht gezeichnet", "{0} more not drawn");
        labels["gOmitted"] = L("{0} Gruppenmitglieder ausgelassen", "{0} group members left out");
        labels["gPathToTier0"] = L("Weg zur Domänenübernahme", "Path to domain takeover");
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
        labels["gkTier0"] = L("ermöglicht die Domänenübernahme", "gives control of the domain");
        labels["gfDisabled"] = L("deaktiviert", "disabled");
        labels["gfKerberoastable"] = L("SPN: Kerberoasting", "SPN: Kerberoasting");
        labels["gfAsrep"] = L("ohne Vorauthentifizierung", "no pre-authentication");
        labels["gfUnconstrained"] = L("uneingeschränkte Delegierung", "unconstrained delegation");
        labels["gfConstrained"] = L("Delegierung auf Domänencontroller", "delegation to a domain controller");
        labels["gfDc"] = L("Domänencontroller", "domain controller");
        labels["gfTier0"] = L("kontrolliert die Domäne bereits", "already controls the domain");
    }
}
