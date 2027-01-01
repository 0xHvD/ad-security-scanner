using System.Text.Json;
using System.Text.Json.Serialization;

namespace ADSecurityScanner.Core.Evidence;

/// <summary>
/// What the assessor supplies about processes that the directory cannot show (<c>--evidence &lt;file.json&gt;</c>). A check that
/// needs such evidence reports "not applicable" while the file or its section is missing.
/// </summary>
public sealed record EvidenceFile
{
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
    };

    /// <summary>The Active Directory forest recovery plan (AD-1202).</summary>
    public ForestRecoveryEvidence? ForestRecovery { get; init; }

    /// <summary>
    /// Reads an evidence file.
    /// </summary>
    /// <exception cref="FileNotFoundException">The file does not exist.</exception>
    /// <exception cref="InvalidDataException">The file is not valid evidence; the message names what to correct.</exception>
    public static EvidenceFile Load(string path)
    {
        if (!File.Exists(path))
        {
            throw new FileNotFoundException($"The evidence file '{path}' was not found.", path);
        }

        EvidenceFile? evidence;
        try
        {
            evidence = JsonSerializer.Deserialize<EvidenceFile>(File.ReadAllText(path), Options);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"The evidence file '{path}' is not valid: {ex.Message}", ex);
        }

        evidence ??= new EvidenceFile();
        evidence.ForestRecovery?.Validate(path);
        return evidence;
    }
}

/// <summary>
/// Evidence about the forest recovery plan. Dates are calendar dates (<c>2026-03-01</c>).
/// </summary>
public sealed record ForestRecoveryEvidence
{
    /// <summary>A written forest recovery plan exists (not just "we have backups").</summary>
    public bool PlanDocumented { get; init; }

    /// <summary>Date the plan was last reviewed or updated.</summary>
    public DateOnly? PlanReviewedOn { get; init; }

    /// <summary>Date of the last tabletop exercise of the plan.</summary>
    public DateOnly? LastTabletopExercise { get; init; }

    /// <summary>Date of the last technical recovery drill in a lab or isolated environment.</summary>
    public DateOnly? LastTechnicalDrill { get; init; }

    /// <summary>The plan describes the order in which domain controllers are rebuilt.</summary>
    public bool CoversDcRebuildSequence { get; init; }

    /// <summary>The plan sequences the krbtgt reset and the rotation of other credentials after recovery.</summary>
    public bool CoversCredentialRotation { get; init; }

    /// <summary>The plan validates GPO and SYSVOL integrity after recovery.</summary>
    public bool CoversGpoSysvolIntegrity { get; init; }

    /// <summary>
    /// The plan covers hybrid dependencies (Entra ID Connect, AD FS); <c>null</c> when the environment has none.
    /// </summary>
    public bool? CoversHybridDependencies { get; init; }

    /// <summary>An accountable owner for Tier 0 recovery is assigned.</summary>
    public bool OwnerAssigned { get; init; }

    /// <summary>
    /// A date in the future is a typo, not evidence. One day of slack covers assessors in time zones ahead of UTC.
    /// </summary>
    internal void Validate(string path)
    {
        var latest = DateOnly.FromDateTime(DateTime.UtcNow).AddDays(1);
        Reject(PlanReviewedOn, nameof(PlanReviewedOn));
        Reject(LastTabletopExercise, nameof(LastTabletopExercise));
        Reject(LastTechnicalDrill, nameof(LastTechnicalDrill));

        void Reject(DateOnly? date, string member)
        {
            if (date is { } value && value > latest)
            {
                throw new InvalidDataException($"The evidence file '{path}' is not valid: '{char.ToLowerInvariant(member[0])}{member[1..]}' ({value.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture)}) lies in the future.");
            }
        }
    }
}
