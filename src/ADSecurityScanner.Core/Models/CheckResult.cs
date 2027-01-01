
namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Represents the result of executing a single health check.
/// </summary>
public sealed class CheckResult
{
    private readonly List<string> _findingDetails = new();

    public CheckResult(CheckDefinition definition)
    {
        Definition = definition;
    }

    public CheckDefinition Definition { get; internal set; }

    public CheckOutcome Outcome { get; set; } = CheckOutcome.NotApplicable;

    /// <summary>
    /// Risk score between 0 (no risk) and 100 (critical risk).
    /// </summary>
    public int RiskScore { get; set; }

    /// <summary>
    /// Short summary describing the finding.
    /// </summary>
    public string Summary { get; set; } = string.Empty;

    /// <summary>
    /// Detailed findings that back the summary.
    /// </summary>
    public IReadOnlyCollection<string> FindingDetails => _findingDetails;

    /// <summary>
    /// Recommended remediation steps.
    /// </summary>
    public string Remediation { get; set; } = string.Empty;

    /// <summary>
    /// Additional background useful for the reader.
    /// </summary>
    public string TechnicalBackground { get; set; } = string.Empty;

    /// <summary>
    /// How the data was collected and where the check has limits ("Hinweis zur Erhebung"). It is kept apart from the risk text, which
    /// describes what an attacker can do. English; translated like the other texts.
    /// </summary>
    public string CollectionNote { get; set; } = string.Empty;

    /// <summary>
    /// How completely the check was assessed; <c>null</c> means "derived from the outcome" (see <see cref="EffectiveAssessment"/>).
    /// </summary>
    public CheckAssessment? Assessment { get; set; }

    /// <summary>The assessment as exported: set explicitly, or <see cref="CheckAssessment.NotReadable"/> for a not-applicable result and <see cref="CheckAssessment.Complete"/> otherwise.</summary>
    public CheckAssessment EffectiveAssessment => Assessment ?? (Outcome == CheckOutcome.NotApplicable ? CheckAssessment.NotReadable : CheckAssessment.Complete);

    /// <summary>
    /// Values for the placeholders (<c>{{name}}</c>) of the report texts in <c>Resources/report-texts.json</c>, for example the name of a
    /// trust. A text whose placeholders cannot all be filled is not used, the text of the check stays.
    /// </summary>
    public IDictionary<string, string> TextValues { get; } = new Dictionary<string, string>(StringComparer.Ordinal);

    /// <summary>Optional structured table of the affected objects (columns and rows) for the report and its export.</summary>
    public DetailTable? Table { get; set; }

    /// <summary>
    /// Reference to best-practice documents or vendor guidance.
    /// </summary>
    public string BestPracticeReference { get; set; } = string.Empty;

    /// <summary>
    /// Number of affected objects (the details list may be truncated). When <c>null</c> the number of finding
    /// details is used instead.
    /// </summary>
    public int? AffectedCount { get; set; }

    /// <summary>Set when <see cref="Outcome"/> is <see cref="CheckOutcome.Accepted"/>: who accepted the risk and why.</summary>
    public ADSecurityScanner.Core.Exceptions.RiskAcceptance? Acceptance { get; set; }

    /// <summary>
    /// Structured, machine-readable data of the result for the findings JSON (<c>findings[].data</c>), for example the attack paths of
    /// AD-1301. Keys are camelCase; values must be serializable with System.Text.Json. The HTML report does not use it.
    /// </summary>
    public IDictionary<string, object> Data { get; } = new SortedDictionary<string, object>(StringComparer.Ordinal);

    /// <summary>
    /// The count to display: only failed and warning checks have affected objects, informational lines on a pass or a
    /// not-applicable result are not "affected".
    /// </summary>
    public int DisplayedAffectedCount =>
        Outcome is CheckOutcome.Fail or CheckOutcome.Warning ? AffectedCount ?? FindingDetails.Count : 0;

    public void AddFindingDetail(string detail)
    {
        if (!string.IsNullOrWhiteSpace(detail))
        {
            _findingDetails.Add(detail);
        }
    }

    /// <summary>The entry of <see cref="Data"/> with the groups of affected objects.</summary>
    public const string ObjectGroupsKey = "objectGroups";

    /// <summary>
    /// Adds objects that belong together, for example the computers of an OU, with all their names: the details name only some of them.
    /// They are in <c>check.data.objectGroups</c> and on a tab of their own in the dashboard.
    /// </summary>
    public void AddObjectGroup(string label, string kind, IReadOnlyList<string> names)
    {
        if (!Data.TryGetValue(ObjectGroupsKey, out var value))
        {
            Data[ObjectGroupsKey] = value = new List<ObjectGroup>();
        }

        ((List<ObjectGroup>)value).Add(new ObjectGroup(label, kind, names));
    }
}
