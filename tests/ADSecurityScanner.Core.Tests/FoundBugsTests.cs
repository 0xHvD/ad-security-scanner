using System.Xml.Linq;
using ADSecurityScanner.Core.Adapters.Helpers;
using ADSecurityScanner.Core.Checks.PrivilegedAccess;
using ADSecurityScanner.Core.Checks.Trusts;
using ADSecurityScanner.Core.Evidence;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>
/// Regression tests for defects found in a review of the existing checks, collectors and the evidence option.
/// </summary>
public class FoundBugsTests
{
    private sealed class NoAccountsAdapter : ForwardingAdapter
    {
        public override Task<IReadOnlyCollection<UserAccountInfo>> GetUserAccountsAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyCollection<UserAccountInfo>>(Array.Empty<UserAccountInfo>());

        public override Task<IReadOnlyCollection<ComputerAccountInfo>> GetComputerAccountsAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyCollection<ComputerAccountInfo>>(Array.Empty<ComputerAccountInfo>());
    }

    private static AssessmentContext Context() => AssessmentContext.FromCommandLine(new[] { "--simulate" });

    [Fact]
    public async Task Same_domain_sid_history_is_not_assessed_without_any_account()
    {
        var result = await new SidHistorySameDomainCheck().ExecuteAsync(Context(), new NoAccountsAdapter());

        Assert.Equal(CheckOutcome.NotApplicable, result.Outcome);
    }

    [Fact]
    public async Task Primary_group_check_is_not_assessed_without_any_account()
    {
        var result = await new PrimaryGroupMembershipCheck().ExecuteAsync(Context(), new NoAccountsAdapter());

        Assert.Equal(CheckOutcome.NotApplicable, result.Outcome);
    }

    [Fact]
    public async Task Both_checks_still_run_when_only_one_kind_of_account_was_returned()
    {
        // the default simulation has users and computers: the guard must not turn real data into "not applicable"
        Assert.NotEqual(CheckOutcome.NotApplicable, (await new SidHistorySameDomainCheck().ExecuteAsync(Context(), new ForwardingAdapter())).Outcome);
        Assert.NotEqual(CheckOutcome.NotApplicable, (await new PrimaryGroupMembershipCheck().ExecuteAsync(Context(), new ForwardingAdapter())).Outcome);
    }

    private static string WriteEvidence(string json)
    {
        var path = Path.Combine(Path.GetTempPath(), "adsecscan-" + Guid.NewGuid().ToString("N") + ".json");
        File.WriteAllText(path, json);
        return path;
    }

    [Fact]
    public void A_future_date_is_rejected_when_the_file_is_loaded_not_only_when_the_check_runs()
    {
        var path = WriteEvidence($$"""{ "forestRecovery": { "planDocumented": true, "planReviewedOn": "{{DateTime.UtcNow.AddDays(3):yyyy-MM-dd}}" } }""");
        try
        {
            var ex = Assert.Throws<InvalidDataException>(() => EvidenceFile.Load(path));
            Assert.Contains("planReviewedOn", ex.Message);
            Assert.Contains("future", ex.Message);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Tomorrows_date_is_accepted_for_assessors_in_time_zones_ahead_of_utc()
    {
        var path = WriteEvidence($$"""{ "forestRecovery": { "planDocumented": true, "lastTabletopExercise": "{{DateTime.UtcNow.AddDays(1):yyyy-MM-dd}}" } }""");
        try
        {
            Assert.NotNull(EvidenceFile.Load(path).ForestRecovery!.LastTabletopExercise);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void A_disabled_local_group_preference_does_not_grant_membership()
    {
        var xml = XDocument.Parse("""
            <Groups>
              <Group name="Administrators (built-in)" disabled="1">
                <Properties action="U" groupSid="S-1-5-32-544"><Members><Member name="CONTOSO\helpdesk" action="ADD"/></Members></Properties>
              </Group>
              <Group name="Remote Desktop Users (built-in)" disabled="true">
                <Properties action="U" groupSid="S-1-5-32-555"><Members><Member name="CONTOSO\helpdesk" action="ADD"/></Members></Properties>
              </Group>
              <Group name="Administrators (built-in)" disabled="0">
                <Properties action="U" groupSid="S-1-5-32-544"><Members><Member name="CONTOSO\ops" action="ADD"/></Members></Properties>
              </Group>
              <Group name="Backup Operators (built-in)">
                <Properties action="U" groupSid="S-1-5-32-551"><Members><Member name="CONTOSO\backup" action="ADD"/></Members></Properties>
              </Group>
            </Groups>
            """);

        var actions = LocalGroupPreferenceParser.Parse(xml, AdministrativeTier.Tier1);

        Assert.Equal(new[] { "Administrators", "Backup Operators" }, actions.Select(a => a.GroupName).ToArray());
        Assert.Equal("CONTOSO\\ops", Assert.Single(actions.First().Members));
    }

    [Fact]
    public void Members_of_a_group_preference_have_their_english_name()
    {
        const string xml = """<Groups><Group name="Administratoren"><Properties action="U" groupSid="S-1-5-32-544" groupName="Administratoren"><Members><Member name="X\Domänen-Admins" action="ADD" sid="S-1-5-21-1-2-3-512"/><Member name="X\Domänen-Benutzer" action="ADD" sid="S-1-5-21-1-2-3-513"/><Member name="X\Helpdesk" action="ADD" sid=""/></Members></Properties></Group></Groups>""";

        Assert.Equal(new[] { @"X\Domain Admins", @"X\Domain Users", @"X\Helpdesk" }, Assert.Single(LocalGroupPreferenceParser.Parse(System.Xml.Linq.XDocument.Parse(xml), AdministrativeTier.Tier0)).Members);
    }
}
