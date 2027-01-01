using ADSecurityScanner.Core.Adapters;
using ADSecurityScanner.Core.Adapters.Helpers;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

public class CredentialExposureCheckTests
{
    private static async Task<CheckResult> RunAsync(string id)
    {
        var context = AssessmentContext.FromCommandLine(new[] { "--simulate" });
        var engine = new AssessmentEngine(CheckRegistry.CreateDefaultChecks(), new ActiveDirectoryAdapterFactory());
        var report = await engine.RunAsync(context);
        return report.Results.Single(r => r.Definition.Id == id);
    }

    private const string GroupsXml = """
        <?xml version="1.0" encoding="utf-8"?>
        <Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}">
          <User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}" name="Administrator (built-in)" image="2">
            <Properties action="U" newName="" fullName="" description="" cpassword="edBSHOwhZLTjt/QS9FeIcJ83mjWA98gw9guKOhJOdcqh+ZGMeXOsQbCpZ3xUjTLfCuNH8pG5aSVYdYw/NglVmQ" userName="Administrator"/>
          </User>
          <User name="Empty"><Properties cpassword="" userName="x"/></User>
        </Groups>
        """;

    [Fact]
    public void Gpp_parser_finds_items_with_a_cpassword_and_never_exposes_the_value()
    {
        var id = Guid.NewGuid();

        var findings = GppXmlParser.FindCredentials(GroupsXml, id, "Legacy", @"Machine\Preferences\Groups\Groups.xml");

        var finding = Assert.Single(findings);
        Assert.Equal(id, finding.GpoId);
        Assert.Equal("User", finding.ItemType);
        Assert.Equal("Administrator (built-in)", finding.ItemName);
        Assert.Equal("Administrator", finding.UserName);
        Assert.DoesNotContain("edBSHOwh", finding.ToString());
    }

    [Fact]
    public void Gpp_parser_ignores_malformed_xml_and_refuses_dtds()
    {
        Assert.Empty(GppXmlParser.FindCredentials("<not xml", Guid.Empty, "x", "f"));
        Assert.Empty(GppXmlParser.FindCredentials(
            "<!DOCTYPE d [<!ENTITY e SYSTEM \"file:///etc/passwd\">]><Groups><User name=\"a\"><Properties cpassword=\"&e;\"/></User></Groups>",
            Guid.Empty, "x", "f"));

        // an internal entity that expands to a genuine cpassword would be found if DTD processing were on; with DTDs refused it is not
        const string Cpassword = "edBSHOwhZLTjt/QS9FeIcJ83mjWA98gw9guKOhJOdcqh+ZGMeXOsQbCpZ3xUjTLfCuNH8pG5aSVYdYw/NglVmQ";
        Assert.NotEmpty(GppXmlParser.FindCredentials($"<Groups><User name=\"a\"><Properties cpassword=\"{Cpassword}\" userName=\"x\"/></User></Groups>", Guid.Empty, "x", "f"));
        Assert.Empty(GppXmlParser.FindCredentials(
            $"<!DOCTYPE d [<!ENTITY e \"{Cpassword}\">]><Groups><User name=\"a\"><Properties cpassword=\"&e;\" userName=\"x\"/></User></Groups>",
            Guid.Empty, "x", "f"));
    }

    [Fact]
    public async Task Gpp_check_lists_every_stored_password_with_gpo_and_file()
    {
        var result = await RunAsync("AD-0905");

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Equal(2, result.AffectedCount);
        Assert.Contains(result.FindingDetails, d => d.Contains("Legacy Software Deployment") && d.Contains("Groups.xml") && d.Contains("Administrator"));
        Assert.Contains(result.FindingDetails, d => d.Contains("Services.xml") && d.Contains("svc_backup"));
    }

    [Fact]
    public async Task Password_retrieval_check_combines_directory_attributes_and_gpp()
    {
        var result = await RunAsync("AD-0210");

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("legacyapp: attribute userPassword is populated"));
        Assert.Contains(result.FindingDetails, d => d.Contains("Groups.xml"));
    }

    [Fact]
    public async Task Time_policy_check_flags_unlimited_phase_correction_and_the_single_ntp_source()
    {
        var result = await RunAsync("AD-0617");

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("MaxPosPhaseCorrection is unlimited"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("MaxNegPhaseCorrection = 172800"));
        Assert.Contains(result.FindingDetails, d => d.Contains("single NTP source"));
    }

    [Fact]
    public async Task Duplicate_spns_and_duplicate_computer_objects_are_separate_findings()
    {
        var result = await RunAsync("AD-0503");

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("SPN HTTP/legacy.lab.local is registered on legacyapp, SRV-OLD01$"));
        result = await RunAsync("AD-0505");
        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        // the conflict object carries the winner's host name: it is reported as a conflict, not additionally as a duplicate host
        Assert.DoesNotContain(result.FindingDetails, d => d.StartsWith("DNS host name wks-001.lab.local"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("Replication conflict object: WKS-001 CNF:"));
    }

    [Fact]
    public async Task Gpp_checks_are_not_applicable_when_sysvol_cannot_be_scanned()
    {
        var engine = new AssessmentEngine(
            new Core.Abstractions.IHealthCheck[] { new Core.Checks.GroupPolicy.GppPasswordsCheck() },
            new FixedAdapterFactory(new NoGppAdapter()));

        var report = await engine.RunAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }));

        Assert.Equal(CheckOutcome.NotApplicable, Assert.Single(report.Results).Outcome);
    }

    private sealed class NoGppAdapter : ForwardingAdapter
    {
        public override Task<GppScanResult> GetGppCredentialsAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(new GppScanResult { HasData = false });
    }

    [Fact]
    public void Diagnostics_flag_is_parsed_from_the_command_line()
    {
        Assert.True(AssessmentContext.FromCommandLine(new[] { "--simulate", "--diagnostics" }).Diagnostics);
        Assert.False(AssessmentContext.FromCommandLine(new[] { "--simulate" }).Diagnostics);
    }

    [Fact]
    public async Task Collector_diagnostics_report_every_collector_and_survive_a_failing_one()
    {
        var lines = await Core.Diagnostics.CollectorDiagnostics.RunAsync(new FailingTrustAdapter());

        Assert.Contains(lines, l => l.StartsWith("Domain information") && l.Contains("lab.local"));
        Assert.Contains(lines, l => l.StartsWith("Trusts") && l.Contains("FAILED"));
        Assert.Contains(lines, l => l.StartsWith("Directory ACLs") && l.Contains("DomainRoot 1"));
        Assert.Contains(lines, l => l.StartsWith("GPP passwords") && l.Contains("2 stored passwords"));
    }

    private sealed class FailingTrustAdapter : ForwardingAdapter
    {
        public override Task<IReadOnlyCollection<DomainTrustInfo>> GetDomainTrustsAsync(CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("boom");
    }
}
