using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.AccountSecurity;
using ADSecurityScanner.Core.Checks.Operations;
using ADSecurityScanner.Core.Evidence;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>
/// AD-0202 (account lockout policy) and AD-1202 (forest recovery plan evidence).
/// </summary>
public class NewCheckTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "adsecscan-evidence-" + Guid.NewGuid().ToString("N"));

    public NewCheckTests() => Directory.CreateDirectory(_directory);

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private sealed class PolicyAdapter : ForwardingAdapter
    {
        private readonly PasswordPolicyInfo _policy;

        public PolicyAdapter(PasswordPolicyInfo policy) => _policy = policy;

        public override Task<PasswordPolicyInfo> GetPasswordPolicyAsync(CancellationToken cancellationToken = default) => Task.FromResult(_policy);
    }

    private static PasswordPolicyInfo Lockout(int? threshold, int? durationMinutes = 15, int? windowMinutes = 15) =>
        new(14, 24, TimeSpan.FromDays(60), TimeSpan.FromDays(1), true, false)
        {
            LockoutThreshold = threshold,
            LockoutDuration = durationMinutes is { } d ? TimeSpan.FromMinutes(d) : null,
            LockoutObservationWindow = windowMinutes is { } w ? TimeSpan.FromMinutes(w) : null
        };

    private static Task<CheckResult> RunLockoutAsync(PasswordPolicyInfo policy) =>
        new AccountLockoutPolicyCheck().ExecuteAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }), new PolicyAdapter(policy));

    [Fact]
    public async Task Lockout_threshold_zero_fails_because_accounts_are_never_locked()
    {
        var result = await RunLockoutAsync(Lockout(0));

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains("never locked", result.FindingDetails.First());
        Assert.Equal(74, result.RiskScore);
    }

    [Fact]
    public async Task Lockout_that_follows_the_baseline_passes()
    {
        Assert.Equal(CheckOutcome.Pass, (await RunLockoutAsync(Lockout(10))).Outcome);
        Assert.Equal(CheckOutcome.Pass, (await RunLockoutAsync(Lockout(5, 30, 30))).Outcome);
    }

    [Fact]
    public async Task Lockout_duration_zero_means_until_an_administrator_unlocks_and_is_not_a_finding()
    {
        Assert.Equal(CheckOutcome.Pass, (await RunLockoutAsync(Lockout(5, durationMinutes: 0))).Outcome);
    }

    [Theory]
    [InlineData(11, 15, 15, "above the recommended maximum")]
    [InlineData(5, 14, 15, "Lockout duration is 14 minutes")]
    [InlineData(5, 15, 10, "reset after 10 minutes")]
    public async Task A_weak_lockout_policy_warns(int threshold, int duration, int window, string expected)
    {
        var result = await RunLockoutAsync(Lockout(threshold, duration, window));

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.Contains(expected));
    }

    [Fact]
    public async Task Unreadable_lockout_settings_are_not_assessed_instead_of_read_as_zero()
    {
        var result = await RunLockoutAsync(Lockout(null));

        Assert.Equal(CheckOutcome.NotApplicable, result.Outcome);
    }

    [Fact]
    public async Task Missing_duration_and_window_do_not_hide_a_good_threshold()
    {
        Assert.Equal(CheckOutcome.Pass, (await RunLockoutAsync(Lockout(5, null, null))).Outcome);
    }

    // ---- AD-1202 ----

    private static string Day(int daysAgo) => DateTime.UtcNow.AddDays(-daysAgo).ToString("yyyy-MM-dd");

    private string WriteEvidence(string json)
    {
        var path = Path.Combine(_directory, Guid.NewGuid().ToString("N") + ".json");
        File.WriteAllText(path, json);
        return path;
    }

    private string CompletePlan(string? overrides = null) => WriteEvidence($$"""
        {
          "forestRecovery": {
            "planDocumented": true,
            "planReviewedOn": "{{Day(60)}}",
            "lastTabletopExercise": "{{Day(90)}}",
            "lastTechnicalDrill": "{{Day(200)}}",
            "coversDcRebuildSequence": true,
            "coversCredentialRotation": true,
            "coversGpoSysvolIntegrity": true,
            "coversHybridDependencies": true,
            "ownerAssigned": true
            {{overrides}}
          }
        }
        """);

    private static Task<CheckResult> RunRecoveryAsync(params string[] args) =>
        new ForestRecoveryPlanCheck().ExecuteAsync(AssessmentContext.FromCommandLine(args), new ForwardingAdapter());

    [Fact]
    public async Task Without_an_evidence_file_the_recovery_plan_is_not_assessed()
    {
        var result = await RunRecoveryAsync("--simulate");

        Assert.Equal(CheckOutcome.NotApplicable, result.Outcome);
        Assert.Contains("No evidence of the forest recovery plan", result.Summary);
    }

    [Fact]
    public async Task An_evidence_file_without_the_recovery_section_is_not_assessed()
    {
        var result = await RunRecoveryAsync("--simulate", "--evidence", WriteEvidence("{}"));

        Assert.Equal(CheckOutcome.NotApplicable, result.Outcome);
        Assert.Contains("forestRecovery", result.Summary);
    }

    [Fact]
    public async Task A_complete_current_exercised_plan_passes()
    {
        var result = await RunRecoveryAsync("--simulate", "--evidence", CompletePlan());

        Assert.Equal(CheckOutcome.Pass, result.Outcome);
        Assert.Empty(result.FindingDetails);
    }

    [Fact]
    public async Task No_documented_plan_fails()
    {
        var path = WriteEvidence("""{ "forestRecovery": { "planDocumented": false, "ownerAssigned": true } }""");

        var result = await RunRecoveryAsync("--simulate", "--evidence", path);

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Equal(50, result.RiskScore);
        Assert.Contains("No written forest recovery plan", result.FindingDetails.First());
    }

    [Fact]
    public async Task Environments_without_hybrid_components_are_not_penalised()
    {
        var path = WriteEvidence($$"""
            { "forestRecovery": { "planDocumented": true, "planReviewedOn": "{{Day(10)}}", "lastTabletopExercise": "{{Day(10)}}",
              "lastTechnicalDrill": "{{Day(10)}}", "coversDcRebuildSequence": true, "coversCredentialRotation": true,
              "coversGpoSysvolIntegrity": true, "ownerAssigned": true } }
            """);

        Assert.Equal(CheckOutcome.Pass, (await RunRecoveryAsync("--simulate", "--evidence", path)).Outcome);
    }

    [Theory]
    [InlineData(""" , "coversHybridDependencies": false """, "hybrid dependencies")]
    [InlineData(""" , "coversDcRebuildSequence": false """, "rebuild sequence")]
    [InlineData(""" , "coversCredentialRotation": false """, "krbtgt reset")]
    [InlineData(""" , "coversGpoSysvolIntegrity": false """, "GPO and SYSVOL")]
    [InlineData(""" , "ownerAssigned": false """, "accountable owner")]
    public async Task Every_coverage_gap_is_reported(string overrides, string expected)
    {
        // later keys win in System.Text.Json, so the override replaces the complete value
        var result = await RunRecoveryAsync("--simulate", "--evidence", CompletePlan(overrides));

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.Equal(40, result.RiskScore);
        Assert.Contains(result.FindingDetails, d => d.Contains(expected));
    }

    [Fact]
    public async Task A_plan_that_was_never_exercised_warns_twice()
    {
        var path = WriteEvidence($$"""
            { "forestRecovery": { "planDocumented": true, "planReviewedOn": "{{Day(5)}}", "coversDcRebuildSequence": true,
              "coversCredentialRotation": true, "coversGpoSysvolIntegrity": true, "ownerAssigned": true } }
            """);

        var result = await RunRecoveryAsync("--simulate", "--evidence", path);

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.Contains("never been exercised"));
        Assert.Contains(result.FindingDetails, d => d.Contains("No technical recovery drill"));
    }

    [Fact]
    public async Task Old_exercises_and_an_old_review_are_stale()
    {
        var path = WriteEvidence($$"""
            { "forestRecovery": { "planDocumented": true, "planReviewedOn": "{{Day(400)}}", "lastTabletopExercise": "{{Day(500)}}",
              "lastTechnicalDrill": "{{Day(800)}}", "coversDcRebuildSequence": true, "coversCredentialRotation": true,
              "coversGpoSysvolIntegrity": true, "coversHybridDependencies": true, "ownerAssigned": true } }
            """);

        var result = await RunRecoveryAsync("--simulate", "--evidence", path);

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.Contains("last reviewed"));
        Assert.Contains(result.FindingDetails, d => d.Contains("not exercised recently"));
    }

    [Fact]
    public async Task A_recent_tabletop_alone_leaves_only_the_missing_drill_to_report()
    {
        var path = WriteEvidence($$"""
            { "forestRecovery": { "planDocumented": true, "planReviewedOn": "{{Day(5)}}", "lastTabletopExercise": "{{Day(30)}}",
              "coversDcRebuildSequence": true, "coversCredentialRotation": true, "coversGpoSysvolIntegrity": true, "ownerAssigned": true } }
            """);

        var result = await RunRecoveryAsync("--simulate", "--evidence", path);

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.Single(result.FindingDetails);
        Assert.Contains("No technical recovery drill", result.FindingDetails.First());
    }

    [Fact]
    public async Task A_date_in_the_future_is_rejected()
    {
        var tomorrow = DateTime.UtcNow.AddDays(2).ToString("yyyy-MM-dd");
        var path = WriteEvidence($$"""{ "forestRecovery": { "planDocumented": true, "lastTechnicalDrill": "{{tomorrow}}" } }""");

        var ex = await Assert.ThrowsAsync<InvalidDataException>(() => RunRecoveryAsync("--simulate", "--evidence", path));

        Assert.Contains("lastTechnicalDrill", ex.Message);
        Assert.Contains("future", ex.Message);
    }

    [Fact]
    public void The_evidence_loader_rejects_a_missing_file_malformed_json_and_unknown_members()
    {
        Assert.Throws<FileNotFoundException>(() => EvidenceFile.Load(Path.Combine(_directory, "missing.json")));
        Assert.Throws<InvalidDataException>(() => EvidenceFile.Load(WriteEvidence("{ not json")));
        var typo = Assert.Throws<InvalidDataException>(() => EvidenceFile.Load(WriteEvidence("""{ "forestRecovry": {} }""")));
        Assert.Contains("forestRecovry", typo.Message);
        Assert.Throws<InvalidDataException>(() => EvidenceFile.Load(WriteEvidence("""{ "forestRecovery": { "planDocumented": "yes" } }""")));
        Assert.Throws<InvalidDataException>(() => EvidenceFile.Load(WriteEvidence("""{ "forestRecovery": { "planReviewedOn": "last spring" } }""")));
    }

    [Fact]
    public void The_evidence_loader_accepts_comments_and_any_casing()
    {
        var evidence = EvidenceFile.Load(WriteEvidence("""
            { // the plan
              "ForestRecovery": { "PLANDOCUMENTED": true, "planReviewedOn": "2026-03-01", } }
            """));

        Assert.True(evidence.ForestRecovery!.PlanDocumented);
        Assert.Equal(new DateOnly(2026, 3, 1), evidence.ForestRecovery.PlanReviewedOn);
    }

    [Fact]
    public void The_evidence_option_is_parsed_and_needs_a_value()
    {
        Assert.Equal("plan.json", AssessmentContext.FromCommandLine(new[] { "--evidence", "plan.json" }).EvidencePath);
        Assert.Null(AssessmentContext.FromCommandLine(Array.Empty<string>()).EvidencePath);
        Assert.Contains("needs a value", Assert.Throws<ArgumentException>(() => AssessmentContext.FromCommandLine(new[] { "--evidence" })).Message);
    }

    [Fact]
    public void The_sample_evidence_file_loads()
    {
        var sample = TestData.Path("sample-evidence.json");

        var plan = EvidenceFile.Load(sample).ForestRecovery;

        // the dates age, so the outcome is not asserted
        Assert.NotNull(plan);
        Assert.True(plan!.PlanDocumented);
        Assert.False(plan.CoversGpoSysvolIntegrity);
        Assert.Null(plan.CoversHybridDependencies);
    }
}
