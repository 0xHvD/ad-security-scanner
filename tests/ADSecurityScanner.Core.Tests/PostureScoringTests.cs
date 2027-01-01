using ADSecurityScanner.Core.Models;
using ADSecurityScanner.Core.Scoring;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

public class PostureScoringTests
{
    private static CheckResult Result(CheckOutcome outcome, decimal cvss, string category = "A", CheckSeverity severity = CheckSeverity.Medium) =>
        new(new CheckDefinition("X", "X", category, "X", severity) { CvssScore = cvss }) { Outcome = outcome };

    [Fact]
    public void All_passed_checks_give_index_100_and_grade_A()
    {
        var posture = PostureScoring.Compute(new[] { Result(CheckOutcome.Pass, 5), Result(CheckOutcome.Pass, 8) });

        Assert.Equal(100, posture.Index);
        Assert.Equal("A", posture.Grade);
        Assert.Null(posture.CeilingApplied);
    }

    [Fact]
    public void Index_is_the_cvss_weighted_credit_with_half_credit_for_warnings()
    {
        // weights 4 / 6 / 10 -> credit 1 / 0.5 / 0  => (4 + 3 + 0) / 20 = 35
        var posture = PostureScoring.Compute(new[]
        {
            Result(CheckOutcome.Pass, 4),
            Result(CheckOutcome.Warning, 6),
            Result(CheckOutcome.Fail, 8.9m + 1.1m)
        });

        Assert.Equal(35, posture.RawIndex);
    }

    [Fact]
    public void Failed_critical_checks_cap_the_index()
    {
        var one = PostureScoring.Compute(new[]
        {
            Result(CheckOutcome.Pass, 5), Result(CheckOutcome.Pass, 5), Result(CheckOutcome.Pass, 5), Result(CheckOutcome.Pass, 5),
            Result(CheckOutcome.Pass, 5), Result(CheckOutcome.Pass, 5), Result(CheckOutcome.Pass, 5), Result(CheckOutcome.Pass, 5),
            Result(CheckOutcome.Pass, 5), Result(CheckOutcome.Pass, 5), Result(CheckOutcome.Pass, 5), Result(CheckOutcome.Pass, 5),
            Result(CheckOutcome.Fail, 9.0m)
        });
        var three = PostureScoring.Compute(Enumerable.Repeat(Result(CheckOutcome.Pass, 5), 40)
            .Concat(Enumerable.Repeat(Result(CheckOutcome.Fail, 9.9m), 3)).ToList());

        Assert.True(one.RawIndex > 69);
        Assert.Equal(69, one.Index);
        Assert.Equal(69, one.CeilingApplied);
        Assert.Equal(1, one.CriticalFailures);
        Assert.Equal(49, three.Index);
        Assert.Equal(3, three.CriticalFailures);
    }

    [Fact]
    public void The_critical_gate_changes_exactly_at_one_and_at_three_failed_critical_checks()
    {
        CheckResult Critical(string id, CheckOutcome outcome) => new(new CheckDefinition(id, id, "Cat", "d", CheckSeverity.Critical) { CvssScore = 9.5m }) { Outcome = outcome };
        var passes = Enumerable.Range(0, 40).Select(i => new CheckResult(new CheckDefinition("P" + i, "p", "Cat", "d", CheckSeverity.Low) { CvssScore = 2.0m }) { Outcome = CheckOutcome.Pass }).ToList();

        int? Ceiling(int failed) => PostureScoring.Compute(passes.Concat(Enumerable.Range(0, failed).Select(i => Critical("C" + i, CheckOutcome.Fail))).ToList()).CeilingApplied;

        Assert.Null(Ceiling(0));
        Assert.Equal(69, Ceiling(1));
        Assert.Equal(69, Ceiling(2));
        Assert.Equal(49, Ceiling(3));
        Assert.Equal(49, Ceiling(4));
    }

    [Fact]
    public void Failed_checks_below_the_critical_weight_do_not_trigger_the_gate()
    {
        var posture = PostureScoring.Compute(new[] { Result(CheckOutcome.Pass, 5), Result(CheckOutcome.Fail, 8.9m) });

        Assert.Null(posture.CeilingApplied);
        Assert.Equal(0, posture.CriticalFailures);
    }

    [Fact]
    public void Not_applicable_and_error_results_are_excluded_but_lower_the_coverage()
    {
        var posture = PostureScoring.Compute(new[]
        {
            Result(CheckOutcome.Pass, 5),
            Result(CheckOutcome.NotApplicable, 9),
            Result(CheckOutcome.Error, 9),
            Result(CheckOutcome.Fail, 5)
        });

        Assert.Equal(50, posture.RawIndex);
        Assert.Equal(50, posture.Coverage);
    }

    [Fact]
    public void Without_assessed_checks_the_grade_is_not_available()
    {
        var posture = PostureScoring.Compute(new[] { Result(CheckOutcome.NotApplicable, 5) });

        Assert.Equal("N/A", posture.Grade);
        Assert.Equal(0, posture.Coverage);
    }

    [Theory]
    [InlineData(100, "A")]
    [InlineData(90, "A")]
    [InlineData(89, "B")]
    [InlineData(80, "B")]
    [InlineData(79, "C")]
    [InlineData(70, "C")]
    [InlineData(69, "D")]
    [InlineData(50, "D")]
    [InlineData(49, "F")]
    [InlineData(0, "F")]
    public void Grades_follow_the_documented_bands(int index, string grade)
    {
        Assert.Equal(grade, PostureScoring.Grade(index));
    }

    [Theory]
    [InlineData(CheckSeverity.Critical, 9.0)]
    [InlineData(CheckSeverity.High, 7.5)]
    [InlineData(CheckSeverity.Medium, 5.0)]
    [InlineData(CheckSeverity.Low, 2.5)]
    public void Weight_falls_back_to_the_severity_when_no_cvss_score_exists(CheckSeverity severity, double expected)
    {
        var definition = new CheckDefinition("X", "X", "X", "X", severity);

        Assert.Equal((decimal)expected, PostureScoring.Weight(definition));
    }

    [Fact]
    public void Category_posture_is_computed_per_category_without_the_critical_gate()
    {
        var posture = PostureScoring.Compute(new[]
        {
            Result(CheckOutcome.Pass, 5, "Good"),
            Result(CheckOutcome.Fail, 9.5m, "Bad"),
            Result(CheckOutcome.Warning, 5, "Bad")
        });

        var bad = posture.Categories.Single(c => c.Category == "Bad");
        Assert.Equal(1, bad.Failed);
        Assert.Equal(1, bad.Warnings);
        Assert.Equal(100, posture.Categories.Single(c => c.Category == "Good").Index);
        Assert.Equal("Bad", posture.Categories[0].Category); // worst category first
    }

    [Fact]
    public void A_category_without_an_assessed_check_has_no_index_and_is_not_listed_as_the_weakest()
    {
        var posture = PostureScoring.Compute(new[]
        {
            Result(CheckOutcome.Fail, 5, "Weak"),
            Result(CheckOutcome.Pass, 5, "Strong"),
            Result(CheckOutcome.NotApplicable, 5, "Unread"),
            Result(CheckOutcome.Error, 5, "Unread")
        });

        Assert.Null(posture.Categories.Single(c => c.Category == "Unread").Index);
        Assert.Equal(new[] { "Weak", "Strong", "Unread" }, posture.Categories.Select(c => c.Category));
    }

    [Theory]
    [InlineData(5, 10, "D")]    // 50% coverage is enough for a grade
    [InlineData(4, 10, "N/A")]  // 40% is not: the index over four checks would look like a result
    [InlineData(10, 10, "A")]
    public void A_grade_needs_the_minimum_coverage(int assessed, int total, string expectedGrade)
    {
        var results = Enumerable.Range(0, total)
            .Select(i => Result(i < assessed ? (i < assessed / 2 ? CheckOutcome.Fail : CheckOutcome.Pass) : CheckOutcome.NotApplicable, 5))
            .ToList();
        if (expectedGrade == "A")
        {
            results = Enumerable.Range(0, total).Select(_ => Result(CheckOutcome.Pass, 5)).ToList();
        }

        Assert.Equal(expectedGrade, PostureScoring.Compute(results).Grade);
    }

    [Fact]
    public void The_index_rounds_half_up_not_to_even()
    {
        // one pass and seven failures of equal weight give exactly 12.5; banker's rounding would show 12
        var results = new[] { Result(CheckOutcome.Pass, 5) }.Concat(Enumerable.Range(0, 7).Select(_ => Result(CheckOutcome.Fail, 5))).ToList();

        Assert.Equal(13, PostureScoring.Compute(results).Index);
    }
}
