namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Container for the complete assessment outcome.
/// </summary>
public sealed class AssessmentReport
{
    private readonly List<CheckResult> _results = new();

    public AssessmentReport(AssessmentContext context)
    {
        Context = context;
    }

    public AssessmentContext Context { get; }

    public DateTimeOffset CompletedAt { get; private set; }

    /// <summary>The assessments over time; set with <c>--history</c> (<c>null</c> without it).</summary>
    public ADSecurityScanner.Core.History.Timeline? Timeline { get; set; }

    /// <summary>Set with <c>--anonymize</c>: replaces names in the rendered report and in the JSON.</summary>
    public ADSecurityScanner.Core.Reporting.Anonymizer? Anonymizer { get; set; }

    /// <summary>All user and computer accounts of the domain for the lists of the dashboard.</summary>
    public ADSecurityScanner.Core.Reporting.AccountInventory? Accounts { get; set; }

    /// <summary>The certificate templates that a CA publishes.</summary>
    public ADSecurityScanner.Core.Reporting.CertificateTemplateList? CertificateTemplates { get; set; }

    /// <summary>The facts about the domain, the forest and their services.</summary>
    public ADSecurityScanner.Core.Reporting.DomainInformation? DomainInformation { get; set; }

    /// <summary>
    /// Name of the assessed domain as reported by the directory (<c>null</c> when it could not be read).
    /// </summary>
    public string? DomainName { get; private set; }

    /// <summary>
    /// Name of the forest the domain belongs to (<c>null</c> when it could not be read).
    /// </summary>
    public string? ForestName { get; private set; }

    /// <summary>
    /// Short description of what was assessed when it is not the full check set, for example "Quick scan".
    /// </summary>
    public string? Scope { get; set; }

    /// <summary>
    /// The domain to show in reports: the name read from the directory, else the name given on the command line, else a placeholder.
    /// </summary>
    public string DisplayDomain => FirstNonEmpty(DomainName, Context.Domain) ?? "(domain not detected)";

    public void SetDomain(string? domainName, string? forestName)
    {
        DomainName = FirstNonEmpty(domainName);
        ForestName = FirstNonEmpty(forestName);
    }

    private static string? FirstNonEmpty(params string?[] values) => values.FirstOrDefault(v => !string.IsNullOrWhiteSpace(v))?.Trim();

    public IReadOnlyCollection<CheckResult> Results => _results;

    /// <summary>
    /// Problems of the data collection (unreadable items, cut-off lists): findings that rest on such data may be incomplete.
    /// </summary>
    public IReadOnlyCollection<string> CollectionWarnings { get; private set; } = Array.Empty<string>();

    public void SetCollectionWarnings(IEnumerable<string>? warnings) =>
        CollectionWarnings = (warnings ?? Array.Empty<string>()).Where(w => !string.IsNullOrWhiteSpace(w)).Distinct(StringComparer.Ordinal).ToList();

    public void AddResult(CheckResult result)
    {
        _results.Add(result);
    }

    public void MarkCompleted()
    {
        CompletedAt = DateTimeOffset.UtcNow;
    }

    public double AverageRiskScore() =>
        _results.Count == 0 ? 0d : _results.Average(r => r.RiskScore);

    /// <summary>
    /// Posture index, grade and category indices derived from the check results.
    /// </summary>
    public ADSecurityScanner.Core.Scoring.PostureScore Posture() =>
        ADSecurityScanner.Core.Scoring.PostureScoring.Compute(_results);

    public int TotalFindings() =>
        _results.Count(r => r.Outcome == CheckOutcome.Fail || r.Outcome == CheckOutcome.Warning);
}
