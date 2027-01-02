using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

public class AssessmentContextTests
{
    [Fact]
    public void Without_arguments_the_defaults_apply()
    {
        var context = AssessmentContext.FromCommandLine(Array.Empty<string>());

        Assert.Null(context.Domain);
        Assert.Null(context.OutputPath);
        Assert.Null(context.DataSeedPath);
        Assert.False(context.UseSimulation);
        Assert.False(context.Diagnostics);
    }

    [Fact]
    public void All_options_are_parsed()
    {
        var context = AssessmentContext.FromCommandLine(new[]
        {
            "--domain", "corp.example.com", "--output", "reports/out.html", "--simulate", "--data-seed", "seed.json", "--diagnostics"
        });

        Assert.Equal("corp.example.com", context.Domain);
        Assert.Equal("reports/out.html", context.OutputPath);
        Assert.Equal("seed.json", context.DataSeedPath);
        Assert.True(context.UseSimulation);
        Assert.True(context.Diagnostics);
    }

    [Fact]
    public void The_order_of_options_does_not_matter()
    {
        var context = AssessmentContext.FromCommandLine(new[] { "--simulate", "--output", "a.html", "--domain", "x.test" });

        Assert.True(context.UseSimulation);
        Assert.Equal("a.html", context.OutputPath);
        Assert.Equal("x.test", context.Domain);
    }

    [Theory]
    [InlineData("en", new[] { "en" })]
    [InlineData("de", new[] { "de" })]
    [InlineData("en,de", new[] { "en", "de" })]
    [InlineData("de, en", new[] { "de", "en" })]
    [InlineData("DE,de", new[] { "de" })]
    [InlineData("all", new[] { "en", "de" })]
    public void Several_languages_are_taken_in_the_order_given(string value, string[] expected)
    {
        var context = AssessmentContext.FromCommandLine(new[] { "--language", value });

        Assert.Equal(expected, context.Languages);
        Assert.Equal(expected[0], context.Language);
    }

    [Fact]
    public void An_unknown_language_in_the_list_is_an_error()
    {
        var ex = Assert.Throws<ArgumentException>(() => AssessmentContext.FromCommandLine(new[] { "--language", "en,fr" }));

        Assert.Contains("'fr'", ex.Message);
    }

    [Fact]
    public void Without_a_language_none_is_chosen()
    {
        var context = AssessmentContext.FromCommandLine(Array.Empty<string>());

        Assert.Empty(context.Languages);
        Assert.Null(context.Language);
    }

    [Theory]
    [InlineData("--output", "--simulate")]
    [InlineData("--simulate", "--domain")]
    [InlineData("--data-seed")]
    public void An_option_without_a_value_is_an_error(params string[] args)
    {
        var ex = Assert.Throws<ArgumentException>(() => AssessmentContext.FromCommandLine(args));

        Assert.Contains("needs a value", ex.Message);
    }

    [Theory]
    [InlineData("--unknown", "Unknown option '--unknown'")]
    [InlineData("--outptu", "Unknown option '--outptu'")]
    [InlineData("stray", "Unexpected argument 'stray'")]
    public void Unknown_options_and_stray_values_are_an_error(string argument, string expectedMessage)
    {
        var ex = Assert.Throws<ArgumentException>(() => AssessmentContext.FromCommandLine(new[] { "--simulate", argument }));

        Assert.Contains(expectedMessage, ex.Message);
    }

    [Fact]
    public void The_start_time_is_recorded()
    {
        var before = DateTimeOffset.UtcNow;

        var context = AssessmentContext.FromCommandLine(Array.Empty<string>());

        Assert.InRange(context.StartedAt, before, DateTimeOffset.UtcNow);
    }

    [Fact]
    public void A_seed_without_the_simulation_is_refused_because_the_run_would_be_live() =>
        Assert.Throws<ArgumentException>(() => AssessmentContext.FromCommandLine(new[] { "--data-seed", "seed.json" }));
}
