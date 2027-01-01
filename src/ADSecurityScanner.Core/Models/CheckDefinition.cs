namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Metadata describing a single assessment check.
/// </summary>
public sealed record CheckDefinition(
    string Id,
    string Title,
    string Category,
    string Description,
    CheckSeverity Severity)
{
    /// <summary>
    /// Extended multi-paragraph description with attack context and technical details.
    /// </summary>
    public string ExtendedDescription { get; init; } = string.Empty;

    /// <summary>
    /// CVSS v3.1 Base Score (0.0-10.0) representing the severity of this security issue.
    /// </summary>
    public decimal CvssScore { get; init; }

    /// <summary>
    /// CVSS v3.1 vector string (e.g., "AV:N/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:H").
    /// </summary>
    public string CvssVector { get; init; } = string.Empty;

    /// <summary>
    /// MITRE ATT&amp;CK technique IDs associated with this check (e.g., ["T1558.003", "T1558"]).
    /// </summary>
    public IReadOnlyList<string> MitreAttackTechniques { get; init; } = Array.Empty<string>();

    /// <summary>
    /// Detailed detection guidance including LDAP filters, PowerShell scripts, and data requirements.
    /// </summary>
    public string DetectionGuidance { get; init; } = string.Empty;

    /// <summary>
    /// Risk and impact assessment including tier implications and business impact.
    /// </summary>
    public string RiskAndImpact { get; init; } = string.Empty;

    /// <summary>
    /// Step-by-step validation procedures to confirm the finding.
    /// </summary>
    public string ValidationSteps { get; init; } = string.Empty;

    /// <summary>
    /// Additional references to security standards, compliance frameworks, or vendor documentation.
    /// </summary>
    public IReadOnlyList<string> AdditionalReferences { get; init; } = Array.Empty<string>();

    /// <summary>
    /// Complete mitigation and hardening guidance (multi-step), usually taken from the risk-pack narrative.
    /// </summary>
    public string MitigationGuidance { get; init; } = string.Empty;

    /// <summary>
    /// Tier impact statement (for example "Tier 0" or "Tier 2 → Tier 1/0 escalation path").
    /// </summary>
    public string TierImpact { get; init; } = string.Empty;

    /// <summary>
    /// Id of the risk-pack narrative describing this check when it differs from <see cref="Id"/>.
    /// </summary>
    public string NarrativeId { get; init; } = string.Empty;
};
