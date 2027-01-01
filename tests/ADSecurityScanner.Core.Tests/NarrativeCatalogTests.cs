using ADSecurityScanner.Core.Models;
using ADSecurityScanner.Core.Narratives;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

public class NarrativeCatalogTests
{
    [Fact]
    public void Narrative_catalog_contains_every_risk_pack_entry()
    {
        Assert.True(NarrativeCatalog.Count >= 99, $"only {NarrativeCatalog.Count} narratives loaded");
        Assert.True(NarrativeCatalog.TryGet("AE005", out var narrative));
        Assert.Equal(9.9m, narrative.CvssScore);
        Assert.False(string.IsNullOrWhiteSpace(narrative.Mitigation));
        Assert.False(string.IsNullOrWhiteSpace(narrative.Validation));
        Assert.NotEmpty(narrative.References);
    }

    [Fact]
    public void Legacy_check_ids_resolve_to_the_risk_pack_narrative()
    {
        var enriched = NarrativeCatalog.Enrich(new CheckDefinition("AD-0206", "x", "x", "x", CheckSeverity.Low));

        Assert.Equal(8.2m, enriched.CvssScore);
        Assert.False(string.IsNullOrWhiteSpace(enriched.MitigationGuidance));
    }

    [Fact]
    public void Hand_written_metadata_wins_over_the_narrative_catalog()
    {
        var definition = new CheckDefinition("AD-0810", "x", "x", "x", CheckSeverity.Low)
        {
            CvssScore = 1.0m,
            ExtendedDescription = "custom"
        };

        var enriched = NarrativeCatalog.Enrich(definition);

        Assert.Equal(1.0m, enriched.CvssScore);
        Assert.Equal("custom", enriched.ExtendedDescription);
        Assert.False(string.IsNullOrWhiteSpace(enriched.DetectionGuidance));
    }
}
