namespace ADSecurityScanner.Core.Narratives;

/// <summary>
/// The complete risk-pack narrative of a finding as written in Resources/check-narratives.json
/// (description, detection, risk, mitigation, validation, references).
/// </summary>
public sealed record CheckNarrative
{
    public string Id { get; init; } = string.Empty;

    public string Name { get; init; } = string.Empty;

    public decimal? CvssScore { get; init; }

    public string? CvssVector { get; init; }

    public string? TierImpact { get; init; }

    public string Description { get; init; } = string.Empty;

    public string Detection { get; init; } = string.Empty;

    public string Risk { get; init; } = string.Empty;

    public string Mitigation { get; init; } = string.Empty;

    public string Validation { get; init; } = string.Empty;

    public IReadOnlyList<string> References { get; init; } = Array.Empty<string>();

    public IReadOnlyList<string> MitreTechniques { get; init; } = Array.Empty<string>();

    public string SourceFile { get; init; } = string.Empty;
}
