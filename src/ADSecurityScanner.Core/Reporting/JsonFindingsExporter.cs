using System.Text.Json;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Compliance;
using ADSecurityScanner.Core.Localization;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Reporting;

/// <summary>
/// Exports assessment findings in a machine-readable JSON format for automation workflows.
/// </summary>
public sealed class JsonFindingsExporter
{
    /// <summary>
    /// Version of the file layout: format 4.0, the one layout of every scanner (<c>docs/schema/findings.schema.json</c>). A findings document
    /// (<c>metadata.documentKind</c> <c>findings</c>) of the ad-security-scanner: the core (metadata, managementSummary, rating, collection,
    /// reportContent, areas, actionPlan, notes, items) and the data of this scanner (<c>scannerData</c>, <c>items[].check</c>). Every entry has a
    /// display status (<see cref="DisplayStatus"/>): a check is met or not met; a warning is not met. The layouts before it (3.x) are described in
    /// docs/schema/findings-legacy.schema.json; <see cref="History.RunSnapshot"/> still reads them.
    /// </summary>
    public const string SchemaVersion = FindingsDocument.SchemaVersion;

    /// <summary>The name of the score in <c>rating.scoreLabel</c>.</summary>
    private static string ScoreLabel => Loc.IsGerman ? "Sicherheitsindex" : "Security index";

    public Task WriteFindingsAsync(AssessmentReport report, string path, CancellationToken cancellationToken = default) =>
        WriteFindingsAsync(report, path, report.Context.Language, cancellationToken);

    /// <summary>
    /// Writes the findings file; <paramref name="language"/> is recorded as <c>metadata.language</c> (the language of the report that
    /// belongs to the file). The texts of the file (titles, summaries, details, narratives, the action plan) are in that language.
    /// </summary>
    public async Task WriteFindingsAsync(AssessmentReport report, string path, string? language, CancellationToken cancellationToken = default)
    {
        using var languageScope = Loc.Use(language ?? report.Context.Language ?? "en");
        var json = JsonSerializer.Serialize(Build(report, language ?? "en"), FindingsDocument.SerializerOptions);

        var directory = Path.GetDirectoryName(path);
        if (!string.IsNullOrWhiteSpace(directory))
        {
            Directory.CreateDirectory(directory);
        }

        await OutputProtection.WriteTextAsync(path, report.Anonymizer?.ApplyToJson(json) ?? json, cancellationToken);
    }

    /// <summary>The content of the findings file in the current language.</summary>
    private static object Build(AssessmentReport report, string language)
    {
        var posture = report.Posture();
        var rated = posture.Grade != "N/A";
        int? Score(int index) => rated ? index : null;
        var plan = ActionPlan.Build(report.Results);
        var riskAreas = RiskAreaScores.Compute(report.Results, plan);
        var timeline = report.Timeline is { HasHistory: true } t ? t : null;
        var areaResults = AuditAreaCatalog.Evaluate(report.Results);

        // the texts of each finding as they are written to the file: the collective notes of the report content quote the summaries
        var exported = report.Results.Select(result => (Result: result, Texts: TextsOf(result), Display: DisplayStatus.Of(result))).ToList();
        var failBySeverity = FailBySeverity.Of(exported.Select(e => (e.Display, e.Result.Definition.Severity.ToString())));
        var counts = DisplayCounts.Of(exported.Select(e => e.Display), areaResults.Sum(a => a.Area.ManualReview.Count));
        var summary = ManagementSummary.Build(SummaryInputOf(report, posture.Grade, areaResults, failBySeverity.Critical));
        var reportContent = ReportContent.Build(new ReportContentInput(
            exported.Select(item => new ReportContentFinding(item.Result.Definition.Id, item.Result.Outcome.ToString(), AssessmentKey(item.Result.EffectiveAssessment), item.Texts.Summary)).ToList(),
            areaResults.Count,
            report.Context.Passive,
            report.CollectionWarnings.Count,
            plan.Phases.SelectMany(p => p.Packages).Select(k => new ReportPlanPackage(k.IndexBefore, k.IndexAfter)).ToList(),
            report.Context.UseSimulation,
            Score(plan.IndexNow),
            posture.CriticalFailures,
            failBySeverity.Critical));

        return new
        {
            metadata = new
            {
                schemaVersion = SchemaVersion,
                documentKind = "findings",
                tool = new { product = ToolInfo.Product, name = ToolInfo.AdName, version = ToolInfo.Version() },
                reportTitle = Cli.ScanRunner.Title,
                profileTitle = Cli.ScanRunner.Title,
                profile = "ad",
                language,
                startedAt = report.Context.StartedAt,
                completedAt = report.CompletedAt,
                simulation = report.Context.UseSimulation,
                anonymized = report.Context.Anonymize,
                target = new
                {
                    kind = "domain",
                    name = report.DisplayDomain,
                    displayName = report.DisplayDomain,
                    domain = report.DisplayDomain,
                    forest = report.ForestName
                }
            },
            managementSummary = new { grade = summary.Grade, text = summary.Text },
            rating = new
            {
                score = Score(posture.Index),
                scoreLabel = ScoreLabel,
                grade = posture.Grade,
                coverage = posture.Coverage,
                counts,
                failBySeverity,
                secondary = new[]
                {
                    new RatingValue("criticalFailures", Loc.IsGerman ? "Fehlgeschlagene Checks mit CVSS ab 9,0 (Deckelung)" : "Failed checks with CVSS 9.0 or more (cap)", posture.CriticalFailures)
                }
            },
            collection = new
            {
                warnings = report.CollectionWarnings.Select(w => Loc.T(w)).ToList(),
                limitations = reportContent.Limitations
            },
            reportContent,
            areas = areaResults.Select(a => new
            {
                id = a.Area.Id,
                order = a.Area.Order,
                title = Current(a.Area.Title),
                shortTitle = Current(a.Area.Short),
                summary = Current(a.Area.Summary),
                status = a.Status,
                score = a.Index,
                grade = a.Index is { } i ? Scoring.PostureScoring.Grade(i) : null,
                counts = a.Counts,
                itemIds = a.CheckIds,
                openItemIds = a.OpenFindingIds,
                manualReview = a.Area.ManualReview.Select((m, n) => new ManualReviewItem($"{a.Area.Id}-MR-{n + 1:00}", Current(m))).ToList()
            }),
            actionPlan = new PlanDocument(
                Score(plan.IndexNow),
                reportContent.PlanNote,
                plan.Phases.Select(p => new PlanPhaseDocument(
                    p.Number,
                    p.Title.Current,
                    p.When.Current,
                    Score(p.IndexAfter),
                    p.Packages.Select(k => new PlanPackageDocument(
                        k.Definition.Id,
                        k.Definition.Title.Current,
                        k.Definition.Goal.Current,
                        k.Definition.Owner.Current,
                        k.Definition.Effort,
                        k.Findings.Count,
                        k.Objects,
                        Score(k.IndexBefore),
                        Score(k.IndexAfter),
                        k.Findings.Select(f => f.Definition.Id).ToList())).ToList())).ToList()),
            notes = reportContent.CollectiveNotes.Select(n => new DocumentNote("collective", n.Ids, null, n.Text)).ToList(),
            items = exported.Select(item => new
            {
                id = item.Result.Definition.Id,
                kind = "check",
                title = item.Texts.Title,
                area = AuditAreaCatalog.AreaOf(item.Result.Definition.Id)?.Id,
                areas = AuditAreaCatalog.AllAreasOf(item.Result.Definition.Id).Select(a => a.Id),
                severity = item.Result.Definition.Severity.ToString(),
                status = item.Result.Outcome.ToString(),
                displayStatus = item.Display,
                summary = item.Texts.Summary,
                description = item.Texts.Description,
                recommendation = item.Texts.Recommendation,
                controls = CisControlMap.For(item.Result.Definition.Id).Select(c => $"{c.Id} {c.Title}"),
                check = new
                {
                    category = item.Result.Definition.Category,
                    riskArea = ActionPlan.AreaOf(item.Result.Definition),
                    package = ActionPlan.PackageIdOf(item.Result.Definition),
                    tier = ActionPlan.TierOf(item.Result.Definition) is var tier && tier >= 0 ? (int?)tier : null,
                    assessment = AssessmentKey(item.Result.EffectiveAssessment),
                    riskAndImpact = item.Texts.RiskAndImpact,
                    collectionNote = item.Texts.CollectionNote,
                    details = item.Result.FindingDetails.Select(d => Loc.T(d)).ToList(),
                    table = item.Result.Table is { } table ? new
                    {
                        columns = table.Columns.Select(c => Loc.T(c)).ToList(),
                        rows = table.Rows.Select(row => row.Select((cell, i) => table.TranslatedColumns.Contains(i) ? Loc.T(cell) : cell).ToList()).ToList()
                    } : null,
                    mitreAttackTechniques = item.Result.Definition.MitreAttackTechniques,
                    cvssScore = item.Result.Definition.CvssScore,
                    cvssVector = string.IsNullOrWhiteSpace(item.Result.Definition.CvssVector) ? null : item.Result.Definition.CvssVector,
                    riskScore = item.Result.RiskScore,
                    affectedCount = item.Result.DisplayedAffectedCount,
                    postureWeight = Scoring.PostureScoring.Weight(item.Result.Definition),
                    cisControls = CisControlMap.For(item.Result.Definition.Id).Select(c => new { safeguard = c.Id, control = c.Control, title = c.Title }),
                    tracking = TrackingOf(item.Result, report.Context.Tracking),
                    trend = timeline?.TrendOf(item.Result.Definition.Id) is { } trend
                        ? new { state = trend.State.ToString(), openSince = trend.OpenSince, atLeast = trend.OpenSince is not null && trend.SinceIsLowerBound, daysOpen = trend.OpenSince is null ? (int?)null : trend.DaysOpen, runsOpen = trend.RunsOpen, targetDays = trend.SlaDays, overdue = trend.Overdue }
                        : null,
                    acceptedRisk = item.Result.Acceptance is { } a ? new { reason = a.Reason, owner = a.Owner, approvedBy = a.ApprovedBy, expires = a.Expires?.ToString("yyyy-MM-dd"), originalOutcome = a.OriginalOutcome.ToString() } : null,
                    extendedDescription = item.Texts.ExtendedDescription,
                    detectionGuidance = item.Texts.DetectionGuidance,
                    validationSteps = item.Texts.ValidationSteps,
                    mitigationGuidance = item.Texts.MitigationGuidance,
                    tierImpact = item.Texts.TierImpact,
                    technicalBackground = Loc.T(item.Result.TechnicalBackground),
                    referenceUrl = item.Result.BestPracticeReference,
                    referenceSource = GetReferenceSource(item.Result.BestPracticeReference),
                    additionalReferences = item.Result.Definition.AdditionalReferences,
                    data = item.Result.Data.Count > 0 ? LocalizedData(item.Result.Data) : null
                }
            }),
            scannerData = new
            {
                passiveMode = report.Context.Passive,
                scope = report.Scope,
                checksRun = report.Results.Count,
                auditAreaCatalogVersion = AuditAreaCatalog.Version,
                cisControlsVersion = CisControlCatalog.Version,
                exceptionsFile = string.IsNullOrWhiteSpace(report.Context.ExceptionsPath) ? null : Path.GetFileName(report.Context.ExceptionsPath),
                trackingFile = string.IsNullOrWhiteSpace(report.Context.TrackingPath) ? null : Path.GetFileName(report.Context.TrackingPath),
                historyRuns = timeline?.Runs.Count - 1,
                totalFindings = report.TotalFindings(),
                averageRiskScore = report.AverageRiskScore(),
                accounts = report.Accounts?.ToFindings(report.Context.Anonymize),
                certificateTemplates = report.CertificateTemplates?.ToFindings(report.Context.Anonymize),
                posture = new
                {
                    rawIndex = rated ? posture.RawIndex : (int?)null,
                    ceilingApplied = posture.CeilingApplied,
                    scoringModel = Scoring.PostureScoring.ModelVersion,
                    areas = riskAreas.Select(a => new
                    {
                        id = a.Area.Id,
                        title = a.Area.Title.En,
                        index = a.Index,
                        assessed = a.Assessed,
                        failed = a.Failed,
                        warnings = a.Warnings,
                        packages = a.Packages
                    }),
                    categories = posture.Categories.Select(c => new
                    {
                        category = c.Category,
                        index = c.Index,
                        assessed = c.Assessed,
                        failed = c.Failed,
                        warnings = c.Warnings
                    })
                },
                history = timeline is null ? null : new
                {
                    runs = timeline.Points.Select(p => new
                    {
                        at = p.At,
                        index = p.Index,
                        rawIndex = p.RawIndex,
                        openFindings = p.OpenFindings,
                        criticalFailures = p.CriticalFailures,
                        current = p.IsCurrent,
                        areas = p.AreaIndex
                    }),
                    change = timeline.Change is { } c ? new
                    {
                        previous = c.Previous.At,
                        indexBefore = c.IndexBefore,
                        indexNow = c.IndexNow,
                        commonChecks = c.CommonChecks,
                        newFindings = c.New,
                        backAgain = c.Regressed,
                        fixedFindings = c.Resolved,
                        stillOpen = c.Persistent,
                        newChecks = c.NewChecks
                    } : null,
                    medianDaysToFix = timeline.MedianDaysToFix,
                    fixesMeasured = timeline.FixTimes.Count,
                    overdue = timeline.Overdue,
                    openByAge = new { upTo30Days = timeline.AgeGroups[0], from31To90Days = timeline.AgeGroups[1], moreThan90Days = timeline.AgeGroups[2] },
                    skipped = timeline.Notes
                }
            }
        };
    }

    /// <summary>A text of the area catalog in the current language.</summary>
    private static string Current(AuditText text) => Loc.IsGerman ? text.De : text.En;

    /// <summary>
    /// The status of a finding from the tracking file (<c>check.tracking</c>): <c>open</c>, <c>planned</c>, <c>thirdParty</c> or <c>accepted</c>, with
    /// owner, due date, ticket and note of the entry for a check that failed or warned; status <c>null</c> for any other check.
    /// </summary>
    private static object TrackingOf(CheckResult result, ADSecurityScanner.Core.Tracking.FindingTracking tracking)
    {
        var entry = result.Outcome is CheckOutcome.Fail or CheckOutcome.Warning ? tracking.For(result.Definition.Id) : null;
        return new
        {
            status = StatusOf(result, tracking),
            owner = entry?.Owner,
            due = entry?.Due?.ToString("yyyy-MM-dd"),
            ticket = entry?.Ticket,
            note = entry?.Note
        };
    }

    /// <summary>
    /// The numbers the management summary is built from, counted like the display statuses of the report: the critical findings are the checks
    /// not met with severity Critical (<c>rating.failBySeverity.critical</c>); every attack path counts as one, as in the dashboard.
    /// </summary>
    private static SummaryInput SummaryInputOf(AssessmentReport report, string grade, IReadOnlyList<AuditAreaResult> areas, int criticalFindings)
    {
        IEnumerable<AttackPath>? paths = null;
        if (report.Results.FirstOrDefault(r => r.Definition.Id == "AD-1301") is { } pathResult && pathResult.Data.TryGetValue("attackPaths", out var value))
        {
            paths = value as IEnumerable<AttackPath>;
        }

        var list = (paths ?? Array.Empty<AttackPath>()).ToList();
        var pathArea = areas.FirstOrDefault(a => a.Area.Id == "PG13");
        var morePaths = pathArea?.Status == DisplayStatus.Fail ? Math.Max(0, list.Count - 1) : 0;
        return new SummaryInput(
            grade,
            areas.Select(a => new SummaryArea(Loc.IsGerman ? a.Area.Short.De : a.Area.Short.En, a.Status, a.Index)).ToList(),
            criticalFindings + morePaths,
            list.Select(p => new SummaryPath(p.Entry, p.EntryKind)).ToList(),
            report.Results.Count(r => r.EffectiveAssessment == CheckAssessment.Partial),
            report.Results.Count(r => r.EffectiveAssessment == CheckAssessment.NotReadable
                                      || (r.EffectiveAssessment == CheckAssessment.Complete && r.Outcome is CheckOutcome.Error or CheckOutcome.NotApplicable)),
            report.Results.Count(r => r.EffectiveAssessment == CheckAssessment.NotPresent));
    }

    /// <summary>The data of a finding for the file; the relations of the attack paths are translated like every other text.</summary>
    private static IDictionary<string, object> LocalizedData(IDictionary<string, object> data)
    {
        var copy = new SortedDictionary<string, object>(data, StringComparer.Ordinal);
        if (copy.TryGetValue("attackPaths", out var value) && value is IEnumerable<AttackPath> paths)
        {
            copy["attackPaths"] = paths.Select(AttackPathTexts.With).ToList();
        }

        if (Loc.IsGerman && copy.TryGetValue("controlGraph", out var graph) && graph is ControlGraph control)
        {
            copy["controlGraph"] = control with { Nodes = control.Nodes.Select(n => n.Takeover is null ? n : n with { Takeover = Loc.Fragment(n.Takeover) }).ToList(), Edges = control.Edges.Select(e => e with { Relation = Loc.Fragment(e.Relation) }).ToList() };
        }

        if (copy.TryGetValue(CheckResult.ObjectGroupsKey, out var groups) && groups is IEnumerable<ObjectGroup> list)
        {
            copy[CheckResult.ObjectGroupsKey] = list.Select(g => g with { Kind = Loc.T(g.Kind) }).ToList();
        }

        return copy;
    }

    /// <summary>English source of the first sentence of the recommendation of a passed check (translated through lang-de.json).</summary>
    internal const string KeepStateText = "Keep this state and monitor changes.";

    /// <summary>English source of the label before the recommendation that applies when a passed check deviates later.</summary>
    internal const string IfItDeviatesText = "If it deviates:";

    private sealed record FindingTexts(
        string Title,
        string Summary,
        string Description,
        string ExtendedDescription,
        string DetectionGuidance,
        string RiskAndImpact,
        string ValidationSteps,
        string MitigationGuidance,
        string TierImpact,
        string CollectionNote,
        string Recommendation);

    /// <summary>
    /// The texts of a finding in the current language: the reviewed texts of <see cref="ReportTexts"/> first, then the texts of the check
    /// and their translation. A passed check gets its positive title, and its recommendation starts with keeping the state; the
    /// recommendation of the check follows as what to do if it deviates. A cross reference ("see also") closes the recommendation.
    /// </summary>
    private static FindingTexts TextsOf(CheckResult result)
    {
        var id = result.Definition.Id;
        var language = Loc.Language;
        var values = new Dictionary<string, string>(result.TextValues, StringComparer.Ordinal);
        var passed = result.Outcome == CheckOutcome.Pass;
        string Text(string field, string fallback) => ReportTexts.Get(id, field, language, values) ?? fallback;

        var title = (passed ? ReportTexts.Get(id, "titlePassed", language, values) : null) ?? Text("title", Loc.T(result.Definition.Title));
        var collectionNote = ReportTexts.Get(id, "collectionNote", language, values)
            ?? (!string.IsNullOrWhiteSpace(result.CollectionNote) ? Loc.T(result.CollectionNote)
                : ReportTexts.TechnicalBackgroundIsCollectionNote.Contains(id) ? Loc.T(result.TechnicalBackground) : string.Empty);

        var recommendation = Text("remediation", Loc.T(result.Remediation));
        if (passed)
        {
            recommendation = ReportTexts.Get(id, "remediationPassed", language, values)
                ?? (string.IsNullOrWhiteSpace(recommendation)
                    ? Loc.T(KeepStateText)
                    : $"{Loc.T(KeepStateText)}\n\n**{Loc.T(IfItDeviatesText)}** {recommendation}");
        }

        // a note that applies only to some data (for example an object of Microsoft Entra Kerberos): the check fills its placeholders
        if (ReportTexts.Get(id, "remediationNote", language, values) is { } note)
        {
            recommendation = string.IsNullOrWhiteSpace(recommendation) ? note : $"{recommendation}\n\n{note}";
        }

        if (ReportTexts.Get(id, "seeAlso", language, values) is { } seeAlso)
        {
            recommendation = string.IsNullOrWhiteSpace(recommendation) ? seeAlso : $"{recommendation}\n\n{seeAlso}";
        }

        return WithGermanPolicyName(new FindingTexts(
            title,
            Text("summary", Loc.T(result.Summary)),
            Text("description", Loc.T(result.Definition.Description)),
            Text("extendedDescription", Loc.T(result.Definition.ExtendedDescription)),
            Text("detectionGuidance", Loc.T(result.Definition.DetectionGuidance)),
            Text("riskAndImpact", Loc.T(result.Definition.RiskAndImpact)),
            Text("validationSteps", Loc.T(result.Definition.ValidationSteps)),
            Text("mitigationGuidance", Loc.T(result.Definition.MitigationGuidance)),
            Text("tierImpact", Loc.T(result.Definition.TierImpact)),
            collectionNote,
            recommendation));
    }

    /// <summary>German name of the Default Domain Policy, added at its first mention in the prose of a finding.</summary>
    internal const string DefaultDomainPolicyGloss = "Standard-Domänenrichtlinie";

    // a mention in prose, with or without the German name: not a quoted object name („Default Domain Policy“, `Default Domain Policy`)
    private static readonly System.Text.RegularExpressions.Regex DefaultDomainPolicyMention = new(
        @"(?<![„""'`])Default Domain Policy(?<named> \(Standard-Domänenrichtlinie\)|, Standard-Domänenrichtlinie(?=\)))?(?![“""'`])",
        System.Text.RegularExpressions.RegexOptions.Compiled);

    /// <summary>
    /// In German texts the first mention of the Default Domain Policy in a finding carries its German name, the later ones do not: the
    /// fields are taken in the order of the report (finding, risk, collection note, recommendation, then the descriptions). A mention
    /// that already stands in brackets gets the name after a comma.
    /// </summary>
    private static FindingTexts WithGermanPolicyName(FindingTexts texts)
    {
        if (!Loc.IsGerman)
        {
            return texts;
        }

        var first = true;
        string Name(string text) => DefaultDomainPolicyMention.Replace(text, m =>
        {
            if (!first)
            {
                return "Default Domain Policy";
            }

            first = false;
            var end = m.Index + m.Length;
            var inBrackets = m.Index > 0 && text[m.Index - 1] == '(' && end < text.Length && text[end] == ')';
            return inBrackets ? $"Default Domain Policy, {DefaultDomainPolicyGloss}" : $"Default Domain Policy ({DefaultDomainPolicyGloss})";
        });

        return texts with
        {
            Summary = Name(texts.Summary), RiskAndImpact = Name(texts.RiskAndImpact), CollectionNote = Name(texts.CollectionNote),
            Recommendation = Name(texts.Recommendation), Description = Name(texts.Description), ExtendedDescription = Name(texts.ExtendedDescription),
            DetectionGuidance = Name(texts.DetectionGuidance), ValidationSteps = Name(texts.ValidationSteps), MitigationGuidance = Name(texts.MitigationGuidance)
        };
    }

    private static string AssessmentKey(CheckAssessment assessment) => assessment switch
    {
        CheckAssessment.Partial => "partial",
        CheckAssessment.NotReadable => "notReadable",
        CheckAssessment.NotPresent => "notPresent",
        _ => "complete"
    };

    /// <summary><c>open</c>, <c>planned</c>, <c>thirdParty</c> or <c>accepted</c> for a finding that is not fixed; <c>null</c> otherwise.</summary>
    private static string? StatusOf(CheckResult result, ADSecurityScanner.Core.Tracking.FindingTracking tracking)
    {
        if (result.Outcome == CheckOutcome.Accepted)
        {
            return "accepted";
        }

        if (result.Outcome is not (CheckOutcome.Fail or CheckOutcome.Warning))
        {
            return null;
        }

        return tracking.For(result.Definition.Id) is { } entry ? (entry.Kind == ADSecurityScanner.Core.Tracking.TrackingStatus.ThirdParty ? "thirdParty" : "planned") : "open";
    }

    private static string? GetReferenceSource(string reference)
    {
        if (string.IsNullOrWhiteSpace(reference))
        {
            return null;
        }

        if (reference.Contains("learn.microsoft.com", StringComparison.OrdinalIgnoreCase))
        {
            return "learn.microsoft.com";
        }

        if (reference.Contains("support.microsoft.com", StringComparison.OrdinalIgnoreCase))
        {
            return "support.microsoft.com";
        }

        if (reference.Contains("cisecurity.org", StringComparison.OrdinalIgnoreCase))
        {
            return "cisecurity.org";
        }

        if (Uri.TryCreate(reference, UriKind.Absolute, out var uri))
        {
            return uri.Host;
        }

        return null;
    }
}
