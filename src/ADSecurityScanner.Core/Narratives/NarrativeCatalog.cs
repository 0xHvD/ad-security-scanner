using System.Reflection;
using System.Text.Json;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Narratives;

/// <summary>
/// Central registry mapping a check id to its complete risk-pack narrative. The catalog is generated from the
/// Resources/check-narratives.json and embedded into the assembly.
/// </summary>
public static class NarrativeCatalog
{
    private const string ResourceName = "check-narratives.json";

    /// <summary>
    /// Maps check ids that predate the risk-pack numbering to the id used in the risk packs.
    /// </summary>
    private static readonly IReadOnlyDictionary<string, string> LegacyIdMap =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["ACC001"] = "PC-ACC-001",
            ["ACC002"] = "PC-ACC-002",
            ["ACC003"] = "PC-ACC-003",
            ["DC001"] = "PC-OPS-004",
            ["PA001"] = "PC-PA-001",
            ["INF001"] = "PC-INF-001",
            ["VA003"] = "PC-KRB-004"
        };

    private static readonly Lazy<IReadOnlyDictionary<string, CheckNarrative>> Entries = new(Load);

    /// <summary>
    /// Number of narratives available in the embedded catalog.
    /// </summary>
    public static int Count => Entries.Value.Count;

    public static bool TryGet(string id, out CheckNarrative narrative)
    {
        if (Entries.Value.TryGetValue(id, out var found))
        {
            narrative = found;
            return true;
        }

        narrative = null!;
        return false;
    }

    /// <summary>
    /// Resolves the narrative for a check definition (explicit narrative id, legacy id mapping, then the check id itself).
    /// </summary>
    public static CheckNarrative? Find(CheckDefinition definition)
    {
        var candidates = new List<string>();
        if (!string.IsNullOrWhiteSpace(definition.NarrativeId))
        {
            candidates.Add(definition.NarrativeId);
        }

        // the risk packs have their own numbers, which the checks used as well before they were numbered by audit area
        var id = FormerCheckIds.FormerOf(definition.Id) ?? definition.Id;
        if (LegacyIdMap.TryGetValue(id, out var mapped))
        {
            candidates.Add(mapped);
        }

        candidates.Add(id);

        foreach (var candidate in candidates)
        {
            if (TryGet(candidate, out var narrative))
            {
                return narrative;
            }
        }

        return null;
    }

    /// <summary>
    /// Returns the definition with every empty narrative field filled from the catalog. Values written by hand
    /// in the check itself always win.
    /// </summary>
    public static CheckDefinition Enrich(CheckDefinition definition)
    {
        var narrative = Find(definition);
        if (narrative is null)
        {
            return definition.CvssScore > 0 ? definition with { Severity = SeverityFromCvss(definition.CvssScore) } : definition;
        }

        var risk = !string.IsNullOrWhiteSpace(narrative.Risk) ? narrative.Risk : string.Empty;
        if (!string.IsNullOrWhiteSpace(narrative.TierImpact))
        {
            risk = string.IsNullOrWhiteSpace(risk)
                ? $"Primary tier impact: {narrative.TierImpact}"
                : $"Primary tier impact: {narrative.TierImpact}\n\n{risk}";
        }

        var cvss = definition.CvssScore > 0 ? definition.CvssScore : narrative.CvssScore ?? 0m;
        return definition with
        {
            // the label follows the CVSS band that also drives the posture weight and the critical gate
            Severity = cvss > 0 ? SeverityFromCvss(cvss) : definition.Severity,
            CvssScore = cvss,
            CvssVector = Prefer(definition.CvssVector, narrative.CvssVector),
            ExtendedDescription = Prefer(definition.ExtendedDescription, narrative.Description),
            DetectionGuidance = Prefer(definition.DetectionGuidance, narrative.Detection),
            RiskAndImpact = Prefer(definition.RiskAndImpact, risk),
            ValidationSteps = Prefer(definition.ValidationSteps, narrative.Validation),
            MitigationGuidance = Prefer(definition.MitigationGuidance, narrative.Mitigation),
            TierImpact = Prefer(definition.TierImpact, narrative.TierImpact),
            MitreAttackTechniques = definition.MitreAttackTechniques.Count > 0 ? definition.MitreAttackTechniques : narrative.MitreTechniques,
            AdditionalReferences = definition.AdditionalReferences.Count > 0 ? definition.AdditionalReferences : narrative.References
        };
    }

    /// <summary>CVSS v3.1 qualitative rating: 9.0+ critical, 7.0+ high, 4.0+ medium, below low.</summary>
    public static CheckSeverity SeverityFromCvss(decimal score) => score switch
    {
        >= 9.0m => CheckSeverity.Critical,
        >= 7.0m => CheckSeverity.High,
        >= 4.0m => CheckSeverity.Medium,
        _ => CheckSeverity.Low
    };

    private static string Prefer(string handWritten, string? fromCatalog) =>
        !string.IsNullOrWhiteSpace(handWritten) ? handWritten : FormerCheckIds.InText(fromCatalog ?? string.Empty);

    private static IReadOnlyDictionary<string, CheckNarrative> Load()
    {
        var assembly = typeof(NarrativeCatalog).Assembly;
        using var stream = assembly.GetManifestResourceStream(ResourceName);
        if (stream is null)
        {
            return new Dictionary<string, CheckNarrative>();
        }

        var document = JsonSerializer.Deserialize<CatalogDocument>(stream, new JsonSerializerOptions
        {
            PropertyNameCaseInsensitive = true
        });

        return new Dictionary<string, CheckNarrative>(
            document?.Entries ?? new Dictionary<string, CheckNarrative>(),
            StringComparer.OrdinalIgnoreCase);
    }

    private sealed class CatalogDocument
    {
        public Dictionary<string, CheckNarrative> Entries { get; set; } = new();
    }
}
