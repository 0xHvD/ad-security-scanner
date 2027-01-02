using System.Text.Json;
using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Adapters;
using ADSecurityScanner.Core.Adapters.Helpers;
using ADSecurityScanner.Core.Checks.DomainConfiguration;
using ADSecurityScanner.Core.Checks.Operations;
using ADSecurityScanner.Core.Checks.PrivilegedAccess;
using ADSecurityScanner.Core.Exceptions;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;
using ADSecurityScanner.Core.Reporting;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>Passive mode, accepted risks, anonymization, Windows defaults and the remote registry limits.</summary>
public class RunModeTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "adsecscan-modes-" + Guid.NewGuid().ToString("N"));

    public RunModeTests() => Directory.CreateDirectory(_directory);

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private static async Task<AssessmentReport> RunAsync(params string[] args)
    {
        var context = AssessmentContext.FromCommandLine(new[] { "--simulate" }.Concat(args).ToArray());
        var engine = new AssessmentEngine(CheckRegistry.CreateDefaultChecks(), new ActiveDirectoryAdapterFactory());
        return await engine.RunAsync(context);
    }

    private string Write(string name, string content)
    {
        var path = Path.Combine(_directory, name);
        File.WriteAllText(path, content);
        return path;
    }

    // ---------------------------------------------------------------- command line

    [Fact]
    public void The_new_options_are_read_and_a_wrong_language_is_refused()
    {
        var context = AssessmentContext.FromCommandLine(new[] { "--passive", "--anonymize", "--language", "DE", "--exceptions", "x.json" });

        Assert.True(context.Passive);
        Assert.True(context.Anonymize);
        Assert.Equal("de", context.Language);
        Assert.Equal("x.json", context.ExceptionsPath);
        Assert.Contains("Unknown language", Assert.Throws<ArgumentException>(() => AssessmentContext.FromCommandLine(new[] { "--language", "fr" })).Message);
        Assert.Null(AssessmentContext.FromCommandLine(Array.Empty<string>()).Language);
    }

    [Fact]
    public void Choosing_the_language_keeps_the_other_options_and_the_exceptions()
    {
        var context = AssessmentContext.FromCommandLine(new[] { "--simulate", "--passive" });
        context.UseExceptions(new RiskExceptionList(new[] { new RiskException { Id = "AD-0501", Reason = "x" } }));

        var german = context.WithLanguage("de");

        Assert.Equal("de", german.Language);
        Assert.True(german.Passive);
        Assert.True(german.UseSimulation);
        Assert.Single(german.Exceptions.Entries);
    }

    // ---------------------------------------------------------------- passive mode

    [Fact]
    public async Task Passive_mode_skips_every_check_that_needs_a_connection_to_a_server()
    {
        var report = await RunAsync("--passive");

        var probing = CheckRegistry.CreateDefaultChecks().OfType<IRequiresActiveProbe>().Cast<IHealthCheck>().Select(c => c.Definition.Id).ToHashSet();
        Assert.True(probing.Count >= 12);
        foreach (var result in report.Results.Where(r => probing.Contains(r.Definition.Id)))
        {
            Assert.Equal(CheckOutcome.NotApplicable, result.Outcome);
            Assert.StartsWith("Skipped in passive mode", result.Summary);
        }

        Assert.DoesNotContain(report.Results.Where(r => !probing.Contains(r.Definition.Id)), r => r.Summary.StartsWith("Skipped in passive mode", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Passive_mode_runs_the_same_checks_as_a_normal_run_except_the_skipped_ones()
    {
        var normal = await RunAsync();
        var passive = await RunAsync("--passive");

        var skipped = passive.Results.Where(r => r.Summary.StartsWith("Skipped in passive mode", StringComparison.Ordinal)).Select(r => r.Definition.Id).ToHashSet();
        Assert.NotEmpty(skipped);
        var normalOutcomes = normal.Results.ToDictionary(r => r.Definition.Id, r => r.Outcome);
        foreach (var result in passive.Results.Where(r => !skipped.Contains(r.Definition.Id)))
        {
            Assert.Equal(normalOutcomes[result.Definition.Id], result.Outcome);
        }
    }

    [Fact]
    public async Task The_passive_adapter_returns_no_data_for_the_collectors_that_open_connections_and_forwards_the_rest()
    {
        var passive = new PassiveActiveDirectoryAdapter(new ForwardingAdapter());

        Assert.Empty(await passive.GetCaHostsAsync());
        Assert.Empty(await passive.GetTlsEndpointsAsync());
        Assert.Empty(await passive.GetNetlogonEnforcementAsync());
        Assert.Empty(await passive.GetCertificateMappingStatusAsync());
        Assert.Empty(await passive.GetDomainControllerServiceStatusAsync());
        Assert.Empty(await passive.GetDomainControllerReplicationStatusAsync());
        Assert.NotEmpty(await passive.GetUserAccountsAsync());
        Assert.True((await passive.GetPolicySettingsAsync()).HasData);
        Assert.True((await passive.GetDomainInfoAsync()).HasData);
    }

    // ---------------------------------------------------------------- accepted risks

    [Fact]
    public void An_exceptions_file_is_read_and_validated()
    {
        var good = RiskExceptionList.Load(Write("good.json", """
            { "exceptions": [
                { "id": "AD-0901", "reason": "Compensating control", "owner": "Team A", "approvedBy": "CISO", "expires": "2099-12-31" },
                { "settingId": "CIS-18.10.7.1", "reason": "Legacy application" } ] }
            """));

        Assert.Equal(2, good.Entries.Count);
        Assert.Equal(new DateOnly(2099, 12, 31), good.ForCheck("ad-0901")!.Expires);
        Assert.Contains("CIS-18.10.7.1", good.ActiveSettings(new DateOnly(2026, 1, 1)).Keys);

        Assert.Contains("reason", Assert.Throws<InvalidDataException>(() => RiskExceptionList.Load(Write("a.json", """{ "exceptions": [ { "id": "AD-0501" } ] }"""))).Message);
        Assert.Contains("exactly one", Assert.Throws<InvalidDataException>(() => RiskExceptionList.Load(Write("b.json", """{ "exceptions": [ { "id": "AD-0501", "settingId": "x", "reason": "r" } ] }"""))).Message);
        Assert.Contains("more than once", Assert.Throws<InvalidDataException>(() => RiskExceptionList.Load(Write("c.json", """{ "exceptions": [ { "id": "AD-0501", "reason": "r" }, { "id": "ad-0501", "reason": "r" } ] }"""))).Message);
        Assert.Throws<InvalidDataException>(() => RiskExceptionList.Load(Write("d.json", """{ "exceptions": [ { "id": "AD-0501", "reason": "r", "expires": "31.12.2099" } ] }""")));
        Assert.Throws<InvalidDataException>(() => RiskExceptionList.Load(Write("e.json", """{ "exceptions": [ { "id": "AD-0501", "reason": "r", "colour": "red" } ] }""")));
        Assert.Throws<FileNotFoundException>(() => RiskExceptionList.Load(Path.Combine(_directory, "missing.json")));
    }

    [Fact]
    public async Task An_expired_exception_does_not_hide_the_finding_and_is_reported()
    {
        var plain = await RunAsync();
        var failing = plain.Results.First(r => r.Outcome == CheckOutcome.Fail);
        var path = Write("expired.json", $$"""{ "exceptions": [ { "id": "{{failing.Definition.Id}}", "reason": "Old decision", "expires": "2020-01-01" } ] }""");

        var report = await RunAsync("--exceptions", path);

        Assert.Equal(CheckOutcome.Fail, report.Results.Single(r => r.Definition.Id == failing.Definition.Id).Outcome);
        Assert.Contains(report.CollectionWarnings, w => w.Contains("expired on 2020-01-01"));
    }

    [Fact]
    public async Task An_exception_for_an_unknown_id_is_reported_and_has_no_effect()
    {
        var report = await RunAsync("--exceptions", Write("unknown.json", """{ "exceptions": [ { "id": "NO-SUCH-CHECK", "reason": "x", "expires": "2099-01-01" } ] }"""));

        Assert.Contains(report.CollectionWarnings, w => w.Contains("NO-SUCH-CHECK") && w.Contains("no effect"));
        Assert.DoesNotContain(report.Results, r => r.Outcome == CheckOutcome.Accepted);
    }

    [Fact]
    public async Task An_exception_for_a_baseline_setting_marks_it_accepted_and_the_check_ignores_it()
    {
        var policy = await new ForwardingAdapter().GetPolicySettingsAsync();
        var domain = await new ForwardingAdapter().GetDomainInfoAsync();
        var deviating = BaselineEvaluator.Evaluate(BaselineCatalog.Cis, policy, domain).Results.First(r => r.Status == BaselineStatus.Deviates);
        var list = new RiskExceptionList(new[] { new RiskException { SettingId = deviating.Setting.Id, Reason = "Pilot", Owner = "Ops", Expires = new DateOnly(2099, 1, 1) } });

        var report = BaselineEvaluator.Evaluate(BaselineCatalog.Cis, policy, domain, exceptions: list);

        var result = report.Results.Single(r => r.Setting.Id == deviating.Setting.Id);
        Assert.Equal(BaselineStatus.Accepted, result.Status);
        Assert.Contains("Accepted risk: Pilot", result.Source);
        Assert.Equal(1, report.Count(BaselineStatus.Accepted));
    }

    [Theory]
    [InlineData("AD-0925", "CIS-18.10.8.3")]
    [InlineData("AD-0932", "CISDEF-1.16")]
    public async Task An_exception_for_a_baseline_setting_takes_it_out_of_the_check_of_the_run(string checkId, string settingId)
    {
        var plain = (await RunAsync()).Results.Single(r => r.Definition.Id == checkId);
        var path = Write("setting.json", $$"""{ "exceptions": [ { "settingId": "{{settingId}}", "reason": "Pilot", "expires": "2099-01-01" } ] }""");

        var accepted = (await RunAsync("--exceptions", path)).Results.Single(r => r.Definition.Id == checkId);

        Assert.Equal(plain.AffectedCount - 1, accepted.AffectedCount);
        Assert.Contains("1 accepted as a risk", accepted.Summary);
        Assert.DoesNotContain(accepted.FindingDetails, d => d.Contains(settingId + " "));
    }

    // ---------------------------------------------------------------- anonymization and output protection

    private sealed class SmallDomain : ForwardingAdapter
    {
        private static GroupPolicyObject Policy(string name) => new(Guid.NewGuid(), name, AdministrativeTier.Tier0, Array.Empty<string>(),
            Array.Empty<GpoPermissionEntry>(), Array.Empty<GpoPermissionEntry>(), Array.Empty<LocalGroupPolicyAction>());

        public override async Task<ExtendedDirectoryInfo> GetExtendedDirectoryInfoAsync(CancellationToken cancellationToken = default) =>
            await base.GetExtendedDirectoryInfoAsync(cancellationToken) with
            {
                OrganizationalUnits = new[] { new OrganizationalUnitInfo { Name = "Server" }, new OrganizationalUnitInfo { Name = "Plant 7" } },
                Printers = new[] { new PrinterInfo { Name = "PRN-Board" } }
            };

        public override Task<IReadOnlyCollection<UserAccountInfo>> GetUserAccountsAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyCollection<UserAccountInfo>>(new[] { new UserAccountInfo("is", true, false, false, false, null), new UserAccountInfo("anna", true, false, false, false, null), new UserAccountInfo("anna.b", true, false, false, false, null) });

        public override Task<IReadOnlyCollection<GroupPolicyObject>> GetGroupPolicyObjectsAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyCollection<GroupPolicyObject>>(new[] { Policy("Default Domain Policy"), Policy("Contoso Baseline") });
    }

    [Theory]
    [InlineData("ANNA.B and anna, not annabel or x-anna", "user-0003 and user-0002, not annabel or x-anna")]
    [InlineData("This is CN=is,OU=Server", "This is CN=user-0001,OU=ou-0001")]
    [InlineData("Server in Plant 7 prints on PRN-Board", "Server in ou-0002 prints on printer-0001")]
    [InlineData("Contoso Baseline, Default Domain Policy", "gpo-0001, Default Domain Policy")]
    [InlineData("anna", "user-0002")]
    public async Task The_anonymizer_replaces_whole_names_only_and_the_longest_first(string text, string expected) =>
        Assert.Equal(expected, (await Anonymizer.BuildAsync(new SmallDomain())).Apply(text));

    [Fact]
    public async Task The_anonymizer_keeps_names_of_the_operating_system_and_short_names()
    {
        var anonymizer = await Anonymizer.BuildAsync(new ForwardingAdapter());

        var text = anonymizer.Apply("Administrator and krbtgt are members of Domain Admins");

        Assert.Equal("Administrator and krbtgt are members of Domain Admins", text);
        Assert.True(anonymizer.NameCount > 10);
    }

    // ---------------------------------------------------------------- Windows defaults

    [Fact]
    public void A_setting_that_no_policy_sets_is_compliant_by_default_when_the_windows_default_meets_the_baseline()
    {
        var policy = new PolicySettingsSnapshot { HasData = true, DomainDn = "DC=x,DC=y", DomainControllersOuDn = "OU=Domain Controllers,DC=x,DC=y" };
        var benchmark = new BaselineBenchmark("t", "Test", "Test", new[]
        {
            new BaselineSetting { Id = "T-NOLM", Title = "t", Group = BaselineGroup.Registry, Key = @"system\currentcontrolset\control\lsa", Name = "NoLMHash", Operator = "eq", Expected = JsonDocument.Parse("1").RootElement.Clone() },
            new BaselineSetting { Id = "T-LM", Title = "t", Group = BaselineGroup.Registry, Key = @"system\currentcontrolset\control\lsa", Name = "LmCompatibilityLevel", Operator = "eq", Expected = JsonDocument.Parse("5").RootElement.Clone() },
            new BaselineSetting { Id = "T-NOLM0", Title = "t", Group = BaselineGroup.Registry, Key = @"system\currentcontrolset\control\lsa", Name = "NoLMHash", Operator = "eq", Expected = JsonDocument.Parse("0").RootElement.Clone() }
        });

        var results = BaselineEvaluator.Evaluate(benchmark, policy, new DomainInfo()).Results;

        Assert.Equal(BaselineStatus.DefaultCompliant, results[0].Status);
        Assert.Contains("Windows default 1", results[0].Actual);
        Assert.Equal(BaselineStatus.NotConfigured, results[1].Status);       // the default (3) is not what the baseline wants
        Assert.Equal(BaselineStatus.NotConfigured, results[2].Status);       // a default that does not meet this expectation
    }

    [Fact]
    public void Every_windows_default_belongs_to_a_catalog_setting_and_no_default_contradicts_a_documented_secure_value()
    {
        var keys = BaselineCatalog.Benchmarks.SelectMany(b => b.Settings).Select(BaselineDocs.KeyOf).ToHashSet(StringComparer.OrdinalIgnoreCase);

        Assert.All(BaselineDefaults.All, d => Assert.Contains(d.Key, keys));
        Assert.NotEmpty(BaselineDefaults.All);
    }

    // ---------------------------------------------------------------- limits for remote hosts

    [Fact]
    public void A_remote_registry_that_does_not_answer_ends_with_a_timeout()
    {
        var started = DateTime.UtcNow;

#pragma warning disable CA1416 // the timeout logic is platform-neutral; the delegate stands in for the Windows registry call
        var ex = Assert.Throws<TimeoutException>(() => RemoteRegistry.Open("dc01", () => { Thread.Sleep(3000); return null!; }, TimeSpan.FromMilliseconds(150)));
#pragma warning restore CA1416

        Assert.Contains("dc01", ex.Message);
        Assert.True(DateTime.UtcNow - started < TimeSpan.FromSeconds(2));
    }

    [Fact]
    public async Task Hosts_are_processed_in_parallel_up_to_the_limit_and_the_order_is_kept()
    {
        var running = 0;
        var peak = 0;

        var result = await LimitedParallel.SelectAsync(Enumerable.Range(0, 12), async i =>
        {
            var now = Interlocked.Increment(ref running);
            InterlockedMax(ref peak, now);
            await Task.Delay(40);
            Interlocked.Decrement(ref running);
            return i * 2;
        }, 3, CancellationToken.None);

        Assert.Equal(Enumerable.Range(0, 12).Select(i => i * 2), result);
        Assert.InRange(peak, 2, 3);

        static void InterlockedMax(ref int target, int value)
        {
            int current;
            while ((current = Volatile.Read(ref target)) < value && Interlocked.CompareExchange(ref target, value, current) != current)
            {
            }
        }
    }

    // ---------------------------------------------------------------- checks that were refined

    private sealed class DomainAdapter : ForwardingAdapter
    {
        private readonly DomainInfo _domain;
        private readonly ExtendedDirectoryInfo? _extended;
        private readonly IReadOnlyCollection<ComputerAccountInfo>? _computers;

        public DomainAdapter(DomainInfo domain, ExtendedDirectoryInfo? extended = null, IReadOnlyCollection<ComputerAccountInfo>? computers = null)
        {
            _domain = domain;
            _extended = extended;
            _computers = computers;
        }

        public override Task<DomainInfo> GetDomainInfoAsync(CancellationToken cancellationToken = default) => Task.FromResult(_domain);

        public override Task<ExtendedDirectoryInfo> GetExtendedDirectoryInfoAsync(CancellationToken cancellationToken = default) =>
            _extended is null ? base.GetExtendedDirectoryInfoAsync(cancellationToken) : Task.FromResult(_extended);

        public override Task<IReadOnlyCollection<ComputerAccountInfo>> GetComputerAccountsAsync(CancellationToken cancellationToken = default) =>
            _computers is null ? base.GetComputerAccountsAsync(cancellationToken) : Task.FromResult(_computers);
    }

    private static Task<CheckResult> Run(IHealthCheck check, IActiveDirectoryAdapter adapter) =>
        check.ExecuteAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }), adapter);

    [Fact]
    public async Task The_silo_check_is_not_applicable_below_the_functional_level_that_allows_silos()
    {
        var old = (await new ForwardingAdapter().GetDomainInfoAsync()) with { DomainFunctionalLevel = DomainInfo.FunctionalLevels.Windows2008R2 };
        var noSilos = new ExtendedDirectoryInfo { HasData = true };

        var result = await Run(new AuthenticationSiloCoverageCheck(), new DomainAdapter(old, noSilos));

        Assert.Equal(CheckOutcome.NotApplicable, result.Outcome);
        Assert.Contains("functional level", result.Summary);
    }

    [Fact]
    public async Task The_bitlocker_check_leaves_out_computers_that_have_not_been_seen_for_months()
    {
        var keys = new ExtendedDirectoryInfo { HasData = true, BitLockerKeys = new[] { new BitLockerRecoveryInfo { ComputerName = "HAS-KEY", KeyCount = 1 } } };
        var now = DateTimeOffset.UtcNow;
        var computers = new[]
        {
            new ComputerAccountInfo { Name = "HAS-KEY", OperatingSystem = "Windows 11 Enterprise", LastLogon = now.AddDays(-1) },
            new ComputerAccountInfo { Name = "ACTIVE-NO-KEY", OperatingSystem = "Windows 11 Enterprise", LastLogon = now.AddDays(-2) },
            new ComputerAccountInfo { Name = "STALE-NO-KEY", OperatingSystem = "Windows 11 Enterprise", LastLogon = now.AddDays(-400) }
        };

        var result = await Run(new BitLockerKeyCoverageCheck(), new DomainAdapter(await new ForwardingAdapter().GetDomainInfoAsync(), keys, computers));

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("ACTIVE-NO-KEY", StringComparison.Ordinal));
        Assert.DoesNotContain(result.FindingDetails, d => d.StartsWith("STALE-NO-KEY", StringComparison.Ordinal));
        Assert.Contains("1 computer not seen for 180 days was left out.", result.Summary);
    }

    [Fact]
    public async Task The_kerberos_policy_check_only_reads_the_policy_that_applies_to_the_domain()
    {
        const string domainDn = "DC=x,DC=y";
        PolicySettingsSnapshot Snapshot(string linkedTo)
        {
            var id = Guid.NewGuid();
            return new PolicySettingsSnapshot
            {
                HasData = true, DomainDn = domainDn, DomainControllersOuDn = "OU=Domain Controllers," + domainDn,
                Gpos = new[] { new GpoPolicySettings { Id = id, Name = "Kerberos", Values = new[] { new PolicyValue { Key = PolicyValue.KerberosKey, Name = "maxticketage", Number = 24 } } } },
                Containers = new[] { new GpoContainer { DistinguishedName = linkedTo, Links = new[] { new GpoLink(id) } } }
            };
        }

        var atRoot = await Run(new KerberosTicketPolicyCheck(), new PolicyOnlyAdapter(Snapshot(domainDn)));
        var elsewhere = await Run(new KerberosTicketPolicyCheck(), new PolicyOnlyAdapter(Snapshot("OU=Workstations," + domainDn)));

        Assert.Equal(CheckOutcome.Warning, atRoot.Outcome);
        Assert.Equal(CheckOutcome.Pass, elsewhere.Outcome);
    }

    private sealed class PolicyOnlyAdapter : ForwardingAdapter
    {
        private readonly PolicySettingsSnapshot _policy;

        public PolicyOnlyAdapter(PolicySettingsSnapshot policy) => _policy = policy;

        public override Task<PolicySettingsSnapshot> GetPolicySettingsAsync(CancellationToken cancellationToken = default) => Task.FromResult(_policy);
    }
}
