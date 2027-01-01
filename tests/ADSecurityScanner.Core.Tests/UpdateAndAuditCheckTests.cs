using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Adapters;
using ADSecurityScanner.Core.Adapters.Helpers;
using ADSecurityScanner.Core.Checks.Operations;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

public class UpdateAndAuditCheckTests
{
    private const string DomainDn = "DC=x,DC=y";
    private const string DcOu = "OU=Domain Controllers," + DomainDn;
    private const string WindowsUpdate = @"software\policies\microsoft\windows\windowsupdate";
    private const string AutomaticUpdates = WindowsUpdate + @"\au";
    private const string SecurityLog = @"software\policies\microsoft\windows\eventlog\security";

    private sealed class PolicyAdapter : ForwardingAdapter
    {
        private readonly PolicySettingsSnapshot _policy;

        public PolicyAdapter(PolicySettingsSnapshot policy) => _policy = policy;

        public override Task<PolicySettingsSnapshot> GetPolicySettingsAsync(CancellationToken cancellationToken = default) => Task.FromResult(_policy);
    }

    private static PolicySettingsSnapshot Policy(params PolicyValue[] dcValues)
    {
        var id = Guid.NewGuid();
        return new PolicySettingsSnapshot
        {
            HasData = true,
            DomainDn = DomainDn,
            DomainControllersOuDn = DcOu,
            Gpos = new[] { new GpoPolicySettings { Id = id, Name = "DC policy", Values = dcValues } },
            Containers = new[] { new GpoContainer { DistinguishedName = DcOu, Links = new[] { new GpoLink(id) } } }
        };
    }

    private static PolicyValue Dword(string key, string name, long value) => new() { Key = key, Name = name.ToLowerInvariant(), Number = value };

    private static PolicyValue Text(string key, string name, string value) => new() { Key = key, Name = name.ToLowerInvariant(), Text = value };

    private static PolicyValue Audit(string guid, int setting) => new() { Key = PolicyValue.AdvancedAuditKey, Name = guid, Number = setting };

    private static async Task<CheckResult> RunAsync(IHealthCheck check, PolicySettingsSnapshot policy) =>
        await check.ExecuteAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }), new PolicyAdapter(policy));

    private static async Task<CheckResult> RunSimulatedAsync(string id)
    {
        var engine = new AssessmentEngine(CheckRegistry.CreateDefaultChecks(), new ActiveDirectoryAdapterFactory());
        var report = await engine.RunAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }));
        return report.Results.Single(r => r.Definition.Id == id);
    }

    // ---- audit.csv / [Event Audit] parsing ----

    [Fact]
    public void Audit_csv_yields_a_value_per_guid_and_per_subcategory_name()
    {
        const string csv = "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\r\n" +
                           ",System,Audit Directory Service Changes,{0CCE923C-69AE-11D9-BED3-505054503030},Success,,1\r\n" +
                           ",System,Audit Logon,{0CCE9215-69AE-11D9-BED3-505054503030},Success and Failure,,3\r\n" +
                           "broken line\r\n";

        var values = AuditPolicyParser.ParseAuditCsv("﻿" + csv);

        Assert.Equal(4, values.Count);
        Assert.All(values, v => Assert.Equal(PolicyValue.AdvancedAuditKey, v.Key));
        Assert.Contains(values, v => v.Name == "0cce923c-69ae-11d9-bed3-505054503030" && v.Number == 1);
        Assert.Contains(values, v => v.Name == "directory service changes" && v.Number == 1);
        Assert.Contains(values, v => v.Name == "logon" && v.Number == 3);
    }

    [Fact]
    public void Event_audit_section_becomes_legacy_values_and_ignores_garbage()
    {
        var values = AuditPolicyParser.FromEventAudit(new Dictionary<string, string>
        {
            ["AuditDSAccess"] = "3", ["AuditPolicyChange"] = " 1 ", ["AuditLogonEvents"] = "x", ["AuditSystemEvents"] = "9"
        });

        Assert.Equal(2, values.Count);
        Assert.Contains(values, v => v.Key == PolicyValue.LegacyAuditKey && v.Name == "auditdsaccess" && v.Number == 3);
        Assert.Contains(values, v => v.Name == "auditpolicychange" && v.Number == 1);
    }

    // ---- AD-0620 ----

    private static PolicyValue[] FullAdvancedAudit(int logSizeKilobytes = 1024 * 1024) => new[]
    {
        Audit("0cce923c-69ae-11d9-bed3-505054503030", 1), Audit("0cce9237-69ae-11d9-bed3-505054503030", 1),
        Audit("0cce9235-69ae-11d9-bed3-505054503030", 1), Audit("0cce9236-69ae-11d9-bed3-505054503030", 1),
        Audit("0cce9242-69ae-11d9-bed3-505054503030", 3), Audit("0cce9240-69ae-11d9-bed3-505054503030", 3),
        Audit("0cce923f-69ae-11d9-bed3-505054503030", 3), Audit("0cce9215-69ae-11d9-bed3-505054503030", 3),
        Audit("0cce922f-69ae-11d9-bed3-505054503030", 1), Dword(SecurityLog, "MaxSize", logSizeKilobytes)
    };

    [Fact]
    public async Task Audit_readiness_passes_with_full_advanced_audit_and_a_large_security_log()
    {
        var result = await RunAsync(new AuditReadinessCheck(), Policy(FullAdvancedAudit()));

        Assert.Equal(CheckOutcome.Pass, result.Outcome);
    }

    [Fact]
    public async Task Missing_directory_service_changes_auditing_is_a_core_gap()
    {
        var values = FullAdvancedAudit().Where(v => v.Name != "0cce923c-69ae-11d9-bed3-505054503030").ToArray();

        var result = await RunAsync(new AuditReadinessCheck(), Policy(values));

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("Directory Service Changes") && d.Contains("not audited"));
    }

    [Fact]
    public async Task Partial_settings_and_a_small_log_only_warn()
    {
        var values = FullAdvancedAudit(logSizeKilobytes: 32768)
            .Where(v => v.Name != "0cce9242-69ae-11d9-bed3-505054503030")
            .Append(Audit("0cce9242-69ae-11d9-bed3-505054503030", 1))
            .ToArray();

        var result = await RunAsync(new AuditReadinessCheck(), Policy(values));

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("Kerberos Authentication Service") && d.Contains("success and failure required"));
        Assert.Contains(result.FindingDetails, d => d.Contains("32 MB"));
    }

    [Fact]
    public async Task Legacy_categories_count_unless_the_advanced_policy_is_forced_and_names_work_as_fallback()
    {
        var legacy = new[]
        {
            new PolicyValue { Key = PolicyValue.LegacyAuditKey, Name = "auditdsaccess", Number = 1 },
            new PolicyValue { Key = PolicyValue.LegacyAuditKey, Name = "auditaccountmanage", Number = 1 },
            new PolicyValue { Key = PolicyValue.LegacyAuditKey, Name = "auditaccountlogon", Number = 3 },
            new PolicyValue { Key = PolicyValue.LegacyAuditKey, Name = "auditlogonevents", Number = 3 },
            new PolicyValue { Key = PolicyValue.LegacyAuditKey, Name = "auditpolicychange", Number = 1 },
            Dword(SecurityLog, "MaxSize", 1024 * 1024)
        };

        // the legacy category "directory service access" is not accepted for Directory Service Changes: only the subcategory proves change events
        var result = await RunAsync(new AuditReadinessCheck(), Policy(legacy));
        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("Directory Service Changes") && d.Contains("not audited"));
        Assert.DoesNotContain(result.FindingDetails, d => !d.StartsWith("Directory Service Changes"));

        var forced = legacy.Append(Dword(@"system\currentcontrolset\control\lsa", "SCENoApplyLegacyAuditPolicy", 1)).ToArray();
        result = await RunAsync(new AuditReadinessCheck(), Policy(forced));
        Assert.Equal(CheckOutcome.Fail, result.Outcome);

        var byName = new[] { new PolicyValue { Key = PolicyValue.AdvancedAuditKey, Name = "directory service changes", Number = 1 } }
            .Concat(legacy.Where(v => v.Name != "auditdsaccess")).ToArray();
        result = await RunAsync(new AuditReadinessCheck(), Policy(byName));
        Assert.Equal(CheckOutcome.Pass, result.Outcome);
    }

    [Theory]
    [InlineData(196608, CheckOutcome.Pass)]    // 192 MB: what the Microsoft baseline sets and CIS names as the minimum
    [InlineData(196607, CheckOutcome.Warning)]
    public async Task The_security_log_needs_the_size_that_the_baselines_ask_for(int kilobytes, CheckOutcome expected)
    {
        var result = await RunAsync(new AuditReadinessCheck(), Policy(FullAdvancedAudit(kilobytes)));

        Assert.Equal(expected, result.Outcome);
        if (expected == CheckOutcome.Warning)
        {
            Assert.Contains("192 MB", Assert.Single(result.FindingDetails));
        }
    }

    [Fact]
    public async Task Audit_readiness_is_not_applicable_without_policy_data()
    {
        var result = await RunAsync(new AuditReadinessCheck(), new PolicySettingsSnapshot { HasData = false });

        Assert.Equal(CheckOutcome.NotApplicable, result.Outcome);
    }

    // ---- AD-0602 ----

    [Fact]
    public async Task Wsus_over_https_with_automatic_updates_passes()
    {
        var result = await RunAsync(new UpdateManagementCheck(), Policy(
            Text(WindowsUpdate, "WUServer", "https://wsus.x.y:8531"), Dword(AutomaticUpdates, "UseWUServer", 1)));

        Assert.Equal(CheckOutcome.Pass, result.Outcome);
    }

    [Fact]
    public async Task Wsus_over_http_fails()
    {
        var result = await RunAsync(new UpdateManagementCheck(), Policy(
            Text(WindowsUpdate, "WUServer", "http://wsus.x.y:8530"), Dword(AutomaticUpdates, "UseWUServer", 1)));

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.Contains("http://wsus.x.y:8530") && d.Contains("unencrypted"));
    }

    [Fact]
    public async Task An_http_wsus_server_is_reported_even_when_its_gpo_is_linked_to_another_ou()
    {
        var id = Guid.NewGuid();
        var policy = new PolicySettingsSnapshot
        {
            HasData = true,
            DomainDn = DomainDn,
            DomainControllersOuDn = DcOu,
            Gpos = new[] { new GpoPolicySettings { Id = id, Name = "Servers WSUS", Values = new[] { Text(WindowsUpdate, "WUServer", "http://wsus") } } },
            Containers = new[] { new GpoContainer { DistinguishedName = "OU=Servers," + DomainDn, Links = new[] { new GpoLink(id) } } }
        };

        var result = await RunAsync(new UpdateManagementCheck(), policy);

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
    }

    [Fact]
    public async Task Disabled_automatic_updates_fail_and_missing_policy_only_warns()
    {
        var disabled = await RunAsync(new UpdateManagementCheck(), Policy(Dword(AutomaticUpdates, "NoAutoUpdate", 1)));
        Assert.Equal(CheckOutcome.Fail, disabled.Outcome);

        var none = await RunAsync(new UpdateManagementCheck(), Policy(Dword(@"software\other", "x", 1)));
        Assert.Equal(CheckOutcome.Warning, none.Outcome);
        Assert.Contains("cannot be verified", none.Summary);
    }

    [Fact]
    public async Task Simulation_has_an_http_wsus_server_and_no_directory_change_auditing()
    {
        var updates = await RunSimulatedAsync("AD-0602");
        Assert.Equal(CheckOutcome.Fail, updates.Outcome);
        Assert.Contains(updates.FindingDetails, d => d.Contains("http://wsus.lab.local:8530"));

        var audit = await RunSimulatedAsync("AD-0620");
        Assert.Equal(CheckOutcome.Fail, audit.Outcome);
        Assert.Contains(audit.FindingDetails, d => d.StartsWith("Directory Service Changes"));
        Assert.Contains(audit.FindingDetails, d => d.Contains("102400") || d.Contains("100 MB"));
    }
}
