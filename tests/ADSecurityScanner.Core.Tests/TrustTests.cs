using ADSecurityScanner.Core.Checks.Trusts;
using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

public class TrustTests
{
    private static DomainTrustInfo Trust(TrustDirection direction, TrustAttributes attributes, int encryption = 0) =>
        new("partner.example", direction, TrustType.Uplevel, attributes, DateTimeOffset.UtcNow.AddDays(-1000), DateTimeOffset.UtcNow.AddDays(-5))
        {
            SupportedEncryptionTypes = encryption
        };

    [Fact]
    public void External_trust_without_quarantine_accepts_foreign_sids()
    {
        Assert.True(TrustSecurity.AcceptsForeignSids(Trust(TrustDirection.Outbound, TrustAttributes.None)));
        Assert.True(TrustSecurity.AcceptsForeignSids(Trust(TrustDirection.Bidirectional, TrustAttributes.None)));
    }

    [Fact]
    public void Quarantined_trust_rejects_foreign_sids()
    {
        Assert.False(TrustSecurity.AcceptsForeignSids(Trust(TrustDirection.Bidirectional, TrustAttributes.QuarantinedDomain)));
    }

    [Fact]
    public void Forest_trusts_filter_unless_sid_history_was_enabled()
    {
        Assert.False(TrustSecurity.AcceptsForeignSids(Trust(TrustDirection.Bidirectional, TrustAttributes.ForestTransitive)));
        Assert.True(TrustSecurity.AcceptsForeignSids(Trust(TrustDirection.Bidirectional, TrustAttributes.ForestTransitive | TrustAttributes.TreatAsExternal)));
    }

    [Theory]
    [InlineData(TrustDirection.Inbound, TrustAttributes.None)]
    [InlineData(TrustDirection.Unknown, TrustAttributes.None)]
    [InlineData(TrustDirection.Bidirectional, TrustAttributes.WithinForest)]
    [InlineData(TrustDirection.Bidirectional, TrustAttributes.PimTrust)]
    public void Inbound_disabled_intra_forest_and_pim_trusts_are_not_assessed_for_foreign_sids(TrustDirection direction, TrustAttributes attributes)
    {
        Assert.False(TrustSecurity.AcceptsForeignSids(Trust(direction, attributes)));
    }

    [Fact]
    public void Tgt_delegation_needs_an_incoming_forest_trust_with_the_enable_flag()
    {
        var enabled = Trust(TrustDirection.Inbound, TrustAttributes.ForestTransitive | TrustAttributes.EnableTgtDelegation);
        var blocked = Trust(TrustDirection.Inbound, TrustAttributes.ForestTransitive | TrustAttributes.EnableTgtDelegation | TrustAttributes.CrossOrganizationNoTgtDelegation);
        var outbound = Trust(TrustDirection.Outbound, TrustAttributes.ForestTransitive | TrustAttributes.EnableTgtDelegation);
        var external = Trust(TrustDirection.Inbound, TrustAttributes.EnableTgtDelegation);

        Assert.True(TrustSecurity.AllowsTgtDelegation(enabled));
        Assert.False(TrustSecurity.AllowsTgtDelegation(blocked));
        Assert.False(TrustSecurity.AllowsTgtDelegation(outbound));
        Assert.False(TrustSecurity.AllowsTgtDelegation(external));
    }

    [Fact]
    public void Selective_authentication_is_expected_on_outgoing_trusts_across_forests()
    {
        // the setting lives on the trusting side: it limits who of the other domain may authenticate here
        Assert.True(TrustSecurity.LacksSelectiveAuthentication(Trust(TrustDirection.Outbound, TrustAttributes.ForestTransitive)));
        Assert.True(TrustSecurity.LacksSelectiveAuthentication(Trust(TrustDirection.Bidirectional, TrustAttributes.None)));
        Assert.False(TrustSecurity.LacksSelectiveAuthentication(Trust(TrustDirection.Outbound, TrustAttributes.ForestTransitive | TrustAttributes.CrossOrganization)));
        Assert.False(TrustSecurity.LacksSelectiveAuthentication(Trust(TrustDirection.Bidirectional, TrustAttributes.WithinForest)));
        Assert.False(TrustSecurity.LacksSelectiveAuthentication(Trust(TrustDirection.Inbound, TrustAttributes.None)));
    }

    [Theory]
    [InlineData(0, TrustDirection.Bidirectional, true)]
    [InlineData(4, TrustDirection.Bidirectional, true)]
    [InlineData(8, TrustDirection.Bidirectional, false)]
    [InlineData(16, TrustDirection.Inbound, false)]
    [InlineData(24, TrustDirection.Inbound, false)]
    [InlineData(0, TrustDirection.Outbound, false)]
    public void Aes_support_is_read_from_the_supported_encryption_types(int encryptionTypes, TrustDirection direction, bool expectedLacksAes)
    {
        Assert.Equal(expectedLacksAes, TrustSecurity.LacksAes(Trust(direction, TrustAttributes.None, encryptionTypes)));
    }

    [Fact]
    public void Days_since_change_is_unknown_without_a_modification_date()
    {
        var trust = new DomainTrustInfo("x", TrustDirection.Inbound, TrustType.Uplevel, TrustAttributes.None, null, null);

        Assert.Null(TrustSecurity.DaysSinceChange(trust, DateTimeOffset.UtcNow));
    }

    // ---- AD-0102: age, downlevel, AES and MIT per branch ----

    private sealed class TrustAdapter : ForwardingAdapter
    {
        private readonly IReadOnlyCollection<DomainTrustInfo> _trusts;

        public TrustAdapter(params DomainTrustInfo[] trusts) => _trusts = trusts;

        public override Task<IReadOnlyCollection<DomainTrustInfo>> GetDomainTrustsAsync(CancellationToken cancellationToken = default) => Task.FromResult(_trusts);
    }

    private static DomainTrustInfo Aged(int daysSinceChange, TrustType type = TrustType.Uplevel, TrustAttributes attributes = TrustAttributes.ForestTransitive,
        int encryption = 24, TrustDirection direction = TrustDirection.Bidirectional) =>
        new("partner.example", direction, type, attributes, DateTimeOffset.UtcNow.AddDays(-2000), DateTimeOffset.UtcNow.AddDays(-daysSinceChange))
        {
            SupportedEncryptionTypes = encryption
        };

    private static Task<CheckResult> RunLegacyAsync(params DomainTrustInfo[] trusts) =>
        new LegacyTrustCheck().ExecuteAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }), new TrustAdapter(trusts));

    [Fact]
    public async Task A_domain_without_trusts_and_a_maintained_modern_trust_pass()
    {
        Assert.Equal(CheckOutcome.Pass, (await RunLegacyAsync()).Outcome);
        Assert.Equal(CheckOutcome.Pass, (await RunLegacyAsync(Aged(30))).Outcome);
    }

    [Theory]
    [InlineData(90, CheckOutcome.Pass)]       // the stale limit itself is still fine
    [InlineData(91, CheckOutcome.Warning)]
    [InlineData(365, CheckOutcome.Warning)]   // and so is the abandoned limit
    [InlineData(366, CheckOutcome.Fail)]
    public async Task The_age_of_the_trust_object_decides_between_pass_warning_and_fail(int days, CheckOutcome expected)
    {
        var result = await RunLegacyAsync(Aged(days));

        Assert.Equal(expected, result.Outcome);
        if (expected != CheckOutcome.Pass)
        {
            Assert.Contains(result.FindingDetails, d => d.Contains("unchanged"));
        }
    }

    [Fact]
    public async Task An_mit_realm_trust_is_not_judged_by_its_age_because_its_password_is_not_rotated()
    {
        var result = await RunLegacyAsync(Aged(2000, TrustType.Mit, TrustAttributes.None));

        Assert.Equal(CheckOutcome.Pass, result.Outcome);
    }

    [Fact]
    public async Task A_downlevel_trust_is_a_warning_and_a_missing_aes_setting_is_one_where_the_trust_object_configures_it()
    {
        var downlevel = new DomainTrustInfo("legacy.nt4", TrustDirection.Outbound, TrustType.Downlevel, TrustAttributes.None, DateTimeOffset.UtcNow.AddDays(-500), DateTimeOffset.UtcNow.AddDays(-5)) { SupportedEncryptionTypes = 24 };
        var result = await RunLegacyAsync(downlevel);
        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.Equal("legacy.nt4: downlevel (NT4-style) trust", Assert.Single(result.FindingDetails));

        var noAes = await RunLegacyAsync(Aged(30, encryption: 4));
        Assert.Equal(CheckOutcome.Warning, noAes.Outcome);
        Assert.Contains("AES is not enabled", Assert.Single(noAes.FindingDetails));

        // an outgoing trust is configured on the other side, an intra-forest trust uses the domain's own Kerberos settings
        Assert.Equal(CheckOutcome.Pass, (await RunLegacyAsync(Aged(30, encryption: 4, direction: TrustDirection.Outbound))).Outcome);
        Assert.Equal(CheckOutcome.Pass, (await RunLegacyAsync(Aged(30, attributes: TrustAttributes.WithinForest, encryption: 4))).Outcome);
    }

    [Fact]
    public async Task Findings_of_several_trusts_are_all_listed_and_the_worst_one_decides()
    {
        var result = await RunLegacyAsync(Aged(400), Aged(100, encryption: 4));

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Equal(3, result.FindingDetails.Count);   // abandoned; stale; no AES
    }
}
