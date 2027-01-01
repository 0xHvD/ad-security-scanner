using ADSecurityScanner.Core.Adapters;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

public class PolicyCheckTests
{
    private static async Task<CheckResult> RunAsync(string id)
    {
        var context = AssessmentContext.FromCommandLine(new[] { "--simulate" });
        var engine = new AssessmentEngine(CheckRegistry.CreateDefaultChecks(), new ActiveDirectoryAdapterFactory());
        var report = await engine.RunAsync(context);
        return report.Results.Single(r => r.Definition.Id == id);
    }

    [Fact]
    public async Task Ntlm_level_distinguishes_domain_controllers_from_members()
    {
        var result = await RunAsync("AD-0605");

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("Domain controllers: LmCompatibilityLevel = 3") && d.Contains("set 5"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("Domain members: LmCompatibilityLevel = 2"));
        Assert.DoesNotContain(result.FindingDetails, d => d.Contains("SMB"));
    }

    [Fact]
    public async Task Smb_signing_is_a_check_of_its_own_and_includes_the_server_side_of_domain_members()
    {
        var result = await RunAsync("AD-0607");

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains("SMB server signing is not required on DCs.", result.FindingDetails);
        Assert.Contains("SMB client signing is not required for domain members.", result.FindingDetails);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("SMB server signing on domain members") && d.Contains("not required by Group Policy"));
        Assert.DoesNotContain(result.FindingDetails, d => d.Contains("SYSVOL") || d.Contains("LmCompatibilityLevel"));
    }

    [Fact]
    public async Task Ntlm_restriction_program_reports_audit_without_restriction_as_warning()
    {
        var result = await RunAsync("AD-0606");

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("Audit incoming NTLM traffic = 2"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("Restrict incoming NTLM traffic: not configured"));
    }

    [Fact]
    public async Task Anonymous_access_policy_finds_everyone_includes_anonymous_and_null_session_pipes()
    {
        var result = await RunAsync("AD-0613");

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("EveryoneIncludesAnonymous = 1"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("RestrictAnonymous = 0"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("NullSessionPipes = browser|spoolss"));
    }

    [Fact]
    public async Task Lsass_check_reports_wdigest_and_partially_deployed_protections()
    {
        var result = await RunAsync("AD-0618");

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("WDigest clear-text credential caching is enabled via GPO 'Legacy SSO Compatibility'"));
        Assert.Contains(result.FindingDetails, d => d.Contains("LSA protection is configured only for part of the domain") && d.Contains("Workstation Hardening"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("Credential Guard (LsaCfgFlags) is not configured"));
    }

    [Fact]
    public async Task Winrm_check_finds_unencrypted_transport_and_open_listeners()
    {
        var result = await RunAsync("AD-0909");

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("WinRM service allows unencrypted traffic via GPO 'Legacy Software Deployment'"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("WinRM listeners are enabled for all IPv4 addresses"));
    }

    [Fact]
    public async Task Always_install_elevated_fails_when_machine_and_user_scope_are_enabled()
    {
        var result = await RunAsync("AD-0907");

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("Computer configuration enables it"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("User configuration enables it"));
    }

    [Fact]
    public async Task Kerberos_armoring_warns_when_neither_side_is_configured()
    {
        var result = await RunAsync("AD-0111");

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.Equal("Kerberos armoring is not enabled by Group Policy.", result.Summary);
    }

    [Fact]
    public async Task Policy_checks_are_not_applicable_without_policy_data()
    {
        var engine = new AssessmentEngine(
            new Core.Abstractions.IHealthCheck[]
            {
                new Core.Checks.GroupPolicy.LmAuthenticationLevelCheck(),
                new Core.Checks.GroupPolicy.NtlmRestrictionProgramCheck(),
                new Core.Checks.GroupPolicy.AnonymousAccessPolicyCheck(),
                new Core.Checks.GroupPolicy.LsassProtectionPolicyCheck(),
                new Core.Checks.GroupPolicy.WinRmPolicyCheck(),
                new Core.Checks.GroupPolicy.AlwaysInstallElevatedCheck(),
                new Core.Checks.DomainConfiguration.KerberosArmoringPolicyCheck()
            },
            new FixedAdapterFactory(new NoPolicyAdapter()));

        var report = await engine.RunAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }));

        Assert.All(report.Results, r => Assert.Equal(CheckOutcome.NotApplicable, r.Outcome));
    }

    private sealed class NoPolicyAdapter : ForwardingAdapter
    {
        public override Task<PolicySettingsSnapshot> GetPolicySettingsAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(new PolicySettingsSnapshot { HasData = false });
    }
}
