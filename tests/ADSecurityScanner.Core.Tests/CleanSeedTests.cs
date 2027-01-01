using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Adapters.Helpers;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>
/// The other tests run the checks on the simulated environment, in which nearly everything is wrong, so they pin what is reported
/// but cannot show that a check is quiet when it should be. These run every check on a healthy environment (<c>TestSeeds/clean-seed.json</c>
/// plus the Group Policy that meets a baseline of the catalog) and expect no finding. A check that raises a finding here is wrong, or
/// contradicts another source; the contradictions that exist are listed below, each with its reason, and are asserted to still exist.
/// </summary>
public class CleanSeedTests
{
    private const string WorkstationsOu = "OU=Workstations,DC=lab,DC=local";
    private const string ServersOu = "OU=Servers,DC=lab,DC=local";

    /// <summary>The seed, with the baseline policy added and the status objects derived from the combined policy as in a live run.</summary>
    private sealed class HealthyEnvironment : ForwardingAdapter
    {
        private readonly CompliantBaselinePolicy _baseline;

        public HealthyEnvironment(CompliantBaselinePolicy baseline) : base(TestData.TemplateSeed("clean-seed.json")) => _baseline = baseline;

        public override async Task<PolicySettingsSnapshot> GetPolicySettingsAsync(CancellationToken cancellationToken = default) =>
            _baseline.Apply(await base.GetPolicySettingsAsync(cancellationToken), WorkstationsOu, ServersOu);

        public override async Task<AuditPolicyStatus> GetAuditPolicyStatusAsync(CancellationToken cancellationToken = default) =>
            PolicyStatusBuilder.Audit(await GetPolicySettingsAsync(cancellationToken), await GetDirectoryAclsAsync(cancellationToken));

        public override async Task<RdpSecurityStatus> GetRdpSecurityStatusAsync(CancellationToken cancellationToken = default) =>
            PolicyStatusBuilder.Rdp(await GetPolicySettingsAsync(cancellationToken), await GetGroupPolicyObjectsAsync(cancellationToken));

        public override async Task<UncHardeningStatus> GetUncHardeningStatusAsync(CancellationToken cancellationToken = default) =>
            PolicyStatusBuilder.Unc(await GetPolicySettingsAsync(cancellationToken));

        public override async Task<ScriptEnginePolicyStatus> GetScriptEnginePolicyStatusAsync(CancellationToken cancellationToken = default) =>
            PolicyStatusBuilder.ScriptEngines(await GetPolicySettingsAsync(cancellationToken));

        public override async Task<NameResolutionPolicyStatus> GetNameResolutionPolicyStatusAsync(CancellationToken cancellationToken = default) =>
            PolicyStatusBuilder.NameResolution(await GetPolicySettingsAsync(cancellationToken));

        public override async Task<InfrastructureProtocolSettings> GetInfrastructureProtocolsAsync(CancellationToken cancellationToken = default) =>
            PolicyStatusBuilder.Protocols(await GetPolicySettingsAsync(cancellationToken));
    }

    private static async Task<Dictionary<string, CheckResult>> RunAsync(BaselineBenchmark serverBaseline, CompliantBaselinePolicy baseline)
    {
        var adapter = new HealthyEnvironment(baseline);
        var context = AssessmentContext.FromCommandLine(new[] { "--simulate" });
        var results = new Dictionary<string, CheckResult>();
        foreach (var check in CheckRegistry.CreateDefaultChecks())
        {
            results[check.Definition.Id] = await check.ExecuteAsync(context, adapter);
        }

        return results;
    }

    /// <summary>Optional features that the healthy environment does not have, and a process finding that needs an evidence file.</summary>
    private static readonly Dictionary<string, string> NotApplicable = new()
    {
        ["AD-0316"] = "no break-glass account: one that is unused for 90 days is a stale privileged member (AD-0306) after 90 days",
        ["AD-0320"] = "no Microsoft Entra Connect synchronization account",
        ["AD-1202"] = "needs the evidence file (--evidence)",
        ["AD-1105"] = "no read-only domain controller",
        ["AD-0811"] = "no Configuration Manager",
        ["AD-1107"] = "no Configuration Manager",
        ["AD-0404"] = "no read-only domain controller and no krbtgt_<number> account",
        ["AD-0204"] = "no fine-grained password policy returned: none defined, or the Password Settings Container is not readable",
        ["AD-0103"] = "no Microsoft Entra Seamless SSO (AZUREADSSOACC)"
    };

    private static IEnumerable<string> Problems(IReadOnlyDictionary<string, CheckResult> results, Func<string, bool> excluded) =>
        results.Values
            .Where(r => !excluded(r.Definition.Id))
            .Where(r => r.Outcome is CheckOutcome.Fail or CheckOutcome.Warning or CheckOutcome.Error
                        || (r.Outcome == CheckOutcome.NotApplicable && !NotApplicable.ContainsKey(r.Definition.Id)))
            .Select(r => $"{r.Definition.Id} {r.Outcome}: {r.Summary} {string.Join(" ;; ", r.FindingDetails.Take(3))}")
            .OrderBy(x => x, StringComparer.Ordinal);

    private static bool InRange(string id, string first, string last) =>
        string.CompareOrdinal(id, first) >= 0 && string.CompareOrdinal(id, last) <= 0;

    [Fact]
    public async Task A_healthy_environment_that_meets_the_cis_baseline_raises_no_finding()
    {
        var baseline = new CompliantBaselinePolicy(BaselineCatalog.Cis);

        var results = await RunAsync(BaselineCatalog.Cis, baseline);

        Assert.Empty(baseline.Conflicts);
        // AD-0623 to AD-0626 compare with the Microsoft baseline, which asks for other values than CIS in several places: both cannot be met at once
        var problems = Problems(results, id => InRange(id, "AD-0623", "AD-0626")).ToList();
        Assert.True(problems.Count == 0, string.Join(Environment.NewLine, problems));

        // what the Microsoft baseline reports here is the consequence of following CIS, and the finding says so
        Assert.Contains(results["AD-0623"].FindingDetails.Concat(results["AD-0625"].FindingDetails), d => d.Contains("the CIS benchmark expects") && d.Contains("cannot both be met"));
    }

    [Fact]
    public async Task A_healthy_environment_that_meets_the_microsoft_baseline_raises_no_finding_beyond_the_two_audit_differences()
    {
        var baseline = new CompliantBaselinePolicy(BaselineCatalog.Microsoft);

        var results = await RunAsync(BaselineCatalog.Microsoft, baseline);

        Assert.Empty(baseline.Conflicts);
        // AD-0921 to AD-0928 compare with the CIS server baseline, which this variant does not meet
        var problems = Problems(results, id => InRange(id, "AD-0921", "AD-0928") || id == "AD-0620").ToList();
        Assert.True(problems.Count == 0, string.Join(Environment.NewLine, problems));

        // the Microsoft baseline of the domain controllers audits Kerberos service ticket operations and credential validation for failure only;
        // the audit readiness check needs success as well, because the successful ticket requests (event 4769) show Kerberoasting and the
        // successful NTLM validations (event 4776) show password spraying that worked
        var audit = results["AD-0620"];
        Assert.Equal(CheckOutcome.Warning, audit.Outcome);
        Assert.Equal(2, audit.FindingDetails.Count);
        Assert.Contains(audit.FindingDetails, d => d.Contains("Kerberos Service Ticket Operations"));
        Assert.Contains(audit.FindingDetails, d => d.Contains("Credential Validation"));
        Assert.Contains(results["AD-0921"].FindingDetails, d => d.Contains("the Microsoft baseline expects"));
    }

    [Fact]
    public async Task The_checks_that_are_not_applicable_in_the_healthy_environment_are_the_ones_listed()
    {
        var results = await RunAsync(BaselineCatalog.Cis, new CompliantBaselinePolicy(BaselineCatalog.Cis));

        var notApplicable = results.Values.Where(r => r.Outcome == CheckOutcome.NotApplicable).Select(r => r.Definition.Id).Order().ToList();

        Assert.Equal(NotApplicable.Keys.Order(), notApplicable);
    }
}
