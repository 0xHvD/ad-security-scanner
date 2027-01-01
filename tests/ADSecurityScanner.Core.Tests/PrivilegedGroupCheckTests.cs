using ADSecurityScanner.Core.Adapters;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

public class PrivilegedGroupCheckTests
{
    private static async Task<CheckResult> RunAsync(string id)
    {
        var context = AssessmentContext.FromCommandLine(new[] { "--simulate" });
        var engine = new AssessmentEngine(CheckRegistry.CreateDefaultChecks(), new ActiveDirectoryAdapterFactory());
        var report = await engine.RunAsync(context);
        return report.Results.Single(r => r.Definition.Id == id);
    }

    [Fact]
    public async Task Operator_groups_check_lists_members_of_the_operator_groups()
    {
        var result = await RunAsync("AD-0302");

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains("Server Operators: delegsvc", result.FindingDetails);
    }

    [Fact]
    public async Task Backup_operators_with_interactive_users_fail()
    {
        var result = await RunAsync("AD-0303");

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("bob") && d.Contains("user account"));
    }

    [Fact]
    public async Task Dns_admins_with_nested_groups_fail()
    {
        var result = await RunAsync("AD-0304");

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains("Nested group: Network Team", result.FindingDetails);
    }

    [Fact]
    public async Task Nesting_check_ignores_the_default_nesting_of_the_Administrators_group()
    {
        var result = await RunAsync("AD-0305");

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains("Domain Admins contains group Helpdesk Leads", result.FindingDetails);
        Assert.DoesNotContain(result.FindingDetails, d => d.StartsWith("Administrators contains group"));
    }

    [Fact]
    public async Task Disabled_and_inactive_privileged_members_are_reported()
    {
        var result = await RunAsync("AD-0306");

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.Contains("former.contractor") && d.Contains("disabled"));
        Assert.Contains(result.FindingDetails, d => d.Contains("Administrator") && d.Contains("inactive"));
    }

    [Fact]
    public async Task Service_accounts_with_static_passwords_are_reported_with_their_password_age()
    {
        var result = await RunAsync("AD-0502");

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("svc_sql") && d.Contains("privileged"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("legacyapp") && d.Contains("1500 days"));
    }

    [Fact]
    public async Task Reversible_encryption_is_found_in_policy_and_on_accounts()
    {
        var result = await RunAsync("AD-0205");

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("The domain password policy"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("legacyapp"));
    }

    [Fact]
    public async Task Privileged_password_baseline_uses_the_covering_fine_grained_policy()
    {
        var result = await RunAsync("AD-0203");

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("Domain Admins: minimum length 10 (fine-grained policy PSO-Admins-Weak)"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("Enterprise Admins: minimum length 8 (domain policy)"));
    }

    [Fact]
    public async Task Seamless_sso_account_key_age_is_checked()
    {
        var result = await RunAsync("AD-0103");

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("AZUREADSSOACC password last set"));
    }

    [Fact]
    public async Task Laps_coverage_ignores_the_seamless_sso_account()
    {
        var result = await RunAsync("AD-1106");

        Assert.DoesNotContain(result.FindingDetails, d => d.StartsWith("AZUREADSSOACC"));
    }
}
