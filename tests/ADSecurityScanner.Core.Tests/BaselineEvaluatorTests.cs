using System.Text.Json;
using ADSecurityScanner.Core.Compliance;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>The GPO baseline: the evaluator that compares the effective Group Policy with the catalog, and the catalog itself.</summary>
public class BaselineEvaluatorTests
{
    private const string DomainDn = "DC=x,DC=y";
    private const string DcOu = "OU=Domain Controllers," + DomainDn;
    private const string SomeKey = @"software\policies\test";
    private const string CredentialValidation = "0cce923f-69ae-11d9-bed3-505054503030";

    private static readonly string[] KnownOperators = { "eq", "ne", "ge", "le", "containsall", "accountsexactly", "accountsinclude", "auditflags", "oneof", "matches", "sameset", "notconfigured" };

    private static BaselineSetting Setting(string json, BaselineGroup group = BaselineGroup.Registry, string op = "eq", string name = "Value", string key = SomeKey)
    {
        using var document = JsonDocument.Parse(json);
        return new BaselineSetting
        {
            Id = "T-1", Title = "Test", Group = group, Operator = op, Name = name, Key = key, Expected = document.RootElement.Clone()
        };
    }

    private static PolicySettingsSnapshot Policy(params PolicyValue[] values)
    {
        var id = Guid.NewGuid();
        return new PolicySettingsSnapshot
        {
            HasData = true,
            DomainDn = DomainDn,
            DomainControllersOuDn = DcOu,
            Gpos = new[] { new GpoPolicySettings { Id = id, Name = "Test policy", Values = values } },
            Containers = new[] { new GpoContainer { DistinguishedName = DcOu, Links = new[] { new GpoLink(id) } } }
        };
    }

    private static PolicyValue Dword(string name, long value, string key = SomeKey) => new() { Key = key, Name = name.ToLowerInvariant(), Number = value };

    private static PolicyValue Str(string name, string value, string key = SomeKey) => new() { Key = key, Name = name.ToLowerInvariant(), Text = value };

    private static PolicyValue Right(string right, params string[] accounts) =>
        new() { Key = PolicyValue.UserRightsKey, Name = right.ToLowerInvariant(), Text = string.Join('|', accounts) };

    private static BaselineStatus Evaluate(BaselineSetting setting, PolicySettingsSnapshot policy) =>
        BaselineEvaluator.Evaluate(new BaselineBenchmark("test", "Test", "Test", new[] { setting }), policy, new DomainInfo { DomainSid = "S-1-5-21-1-2-3" }).Results.Single().Status;

    // ---------------------------------------------------------------- registry values

    [Fact]
    public void A_number_is_compared_with_the_expected_number()
    {
        Assert.Equal(BaselineStatus.Compliant, Evaluate(Setting("1"), Policy(Dword("Value", 1))));
        Assert.Equal(BaselineStatus.Deviates, Evaluate(Setting("1"), Policy(Dword("Value", 0))));
        Assert.Equal(BaselineStatus.NotConfigured, Evaluate(Setting("1"), Policy(Dword("Other", 1))));
    }

    [Fact]
    public void A_text_expectation_is_met_by_the_same_number()
    {
        // the baseline writes "1" as text for some values while the policy stores a REG_DWORD
        Assert.Equal(BaselineStatus.Compliant, Evaluate(Setting("\"1\""), Policy(Dword("Value", 1))));
        Assert.Equal(BaselineStatus.Compliant, Evaluate(Setting("\"1\""), Policy(Str("Value", "1"))));
        Assert.Equal(BaselineStatus.Deviates, Evaluate(Setting("\"1\""), Policy(Dword("Value", 2))));
        Assert.Equal(BaselineStatus.Compliant, Evaluate(Setting("\"Block\""), Policy(Str("Value", "block"))));
    }

    [Fact]
    public void A_not_equal_operator_accepts_every_other_value()
    {
        Assert.Equal(BaselineStatus.Compliant, Evaluate(Setting("0", op: "ne"), Policy(Dword("Value", 1))));
        Assert.Equal(BaselineStatus.Deviates, Evaluate(Setting("0", op: "ne"), Policy(Dword("Value", 0))));
        Assert.Equal(BaselineStatus.Deviates, Evaluate(Setting("\"0\"", op: "ne"), Policy(Dword("Value", 0))));
    }

    [Fact]
    public void Minimum_and_range_operators_compare_numerically()
    {
        Assert.Equal(BaselineStatus.Compliant, Evaluate(Setting("14", op: "ge"), Policy(Dword("Value", 20))));
        Assert.Equal(BaselineStatus.Deviates, Evaluate(Setting("14", op: "ge"), Policy(Dword("Value", 8))));
        Assert.Equal(BaselineStatus.Compliant, Evaluate(Setting("0", op: "range:1-10"), Policy(Dword("Value", 10))));
        Assert.Equal(BaselineStatus.Deviates, Evaluate(Setting("0", op: "range:1-10"), Policy(Dword("Value", 0))));
        Assert.Equal(BaselineStatus.Deviates, Evaluate(Setting("0", op: "range:1-10"), Policy(Dword("Value", 11))));
    }

    [Fact]
    public void A_multi_value_expectation_needs_every_element()
    {
        var setting = Setting("[\"a\",\"b\"]", op: "containsAll");
        Assert.Equal(BaselineStatus.Compliant, Evaluate(setting, Policy(Str("Value", "B,a,c"))));
        Assert.Equal(BaselineStatus.Deviates, Evaluate(setting, Policy(Str("Value", "a"))));
    }

    [Fact]
    public void Without_readable_policy_nothing_is_assessable()
    {
        Assert.Equal(BaselineStatus.NotAssessable, Evaluate(Setting("1"), new PolicySettingsSnapshot { HasData = false }));
    }

    // ---------------------------------------------------------------- user rights

    [Fact]
    public void A_user_right_held_by_the_expected_accounts_is_compliant()
    {
        var setting = Setting("[\"S-1-5-32-544\"]", BaselineGroup.UserRight, "accountsExactly", "SeDebugPrivilege", "rights");

        Assert.Equal(BaselineStatus.Compliant, Evaluate(setting, Policy(Right("SeDebugPrivilege", "*S-1-5-32-544"))));
        Assert.Equal(BaselineStatus.Compliant, Evaluate(setting, Policy(Right("SeDebugPrivilege", "Administrators"))));
    }

    [Fact]
    public void Enterprise_domain_controllers_are_accepted_but_other_extra_or_missing_accounts_are_not()
    {
        var setting = Setting("[\"S-1-5-11\",\"S-1-5-32-544\"]", BaselineGroup.UserRight, "accountsExactly", "SeNetworkLogonRight", "rights");

        Assert.Equal(BaselineStatus.Compliant, Evaluate(setting, Policy(Right("SeNetworkLogonRight", "*S-1-5-9", "*S-1-5-11", "*S-1-5-32-544"))));
        Assert.Equal(BaselineStatus.Deviates, Evaluate(setting, Policy(Right("SeNetworkLogonRight", "*S-1-5-11", "*S-1-5-32-544", "*S-1-5-32-545"))));
        Assert.Equal(BaselineStatus.Deviates, Evaluate(setting, Policy(Right("SeNetworkLogonRight", "*S-1-5-32-544"))));
    }

    [Fact]
    public void A_right_that_must_be_empty_deviates_when_anyone_holds_it()
    {
        var setting = Setting("[]", BaselineGroup.UserRight, "accountsExactly", "SeTcbPrivilege", "rights");

        Assert.Equal(BaselineStatus.Compliant, Evaluate(setting, Policy(Right("SeTcbPrivilege"))));
        Assert.Equal(BaselineStatus.Deviates, Evaluate(setting, Policy(Right("SeTcbPrivilege", "*S-1-5-32-544"))));
        Assert.Equal(BaselineStatus.NotConfigured, Evaluate(setting, Policy(Dword("Value", 1))));
    }

    [Fact]
    public void Domain_admins_are_recognised_by_name_and_by_sid()
    {
        var setting = Setting("[\"S-1-5-21-1-2-3-512\"]", BaselineGroup.UserRight, "accountsExactly", "SeBackupPrivilege", "rights");

        Assert.Equal(BaselineStatus.Compliant, Evaluate(setting, Policy(Right("SeBackupPrivilege", "X\\Domain Admins"))));
        Assert.Equal(BaselineStatus.Compliant, Evaluate(setting, Policy(Right("SeBackupPrivilege", "*S-1-5-21-1-2-3-512"))));
    }

    // ---------------------------------------------------------------- audit policy

    [Fact]
    public void An_audit_subcategory_needs_every_requested_flag()
    {
        var setting = Setting("3", BaselineGroup.AuditPolicy, "auditFlags", "Credential Validation", "audit");
        setting = setting with { SubcategoryGuid = CredentialValidation };

        PolicyValue Audit(long flags) => new() { Key = PolicyValue.AdvancedAuditKey, Name = CredentialValidation, Number = flags };

        Assert.Equal(BaselineStatus.Compliant, Evaluate(setting, Policy(Audit(3))));
        Assert.Equal(BaselineStatus.Deviates, Evaluate(setting, Policy(Audit(1))));
        Assert.Equal(BaselineStatus.Deviates, Evaluate(setting, Policy(Audit(0))));
        Assert.Equal(BaselineStatus.NotConfigured, Evaluate(setting, Policy(Dword("Value", 1))));
    }

    // ---------------------------------------------------------------- the catalog

    public static IEnumerable<object[]> Benchmarks() => BaselineCatalog.Benchmarks.Select(b => new object[] { b.Id });

    [Theory]
    [MemberData(nameof(Benchmarks))]
    public void The_catalog_loads_with_unique_ids_and_known_operators(string benchmarkId)
    {
        var settings = BaselineCatalog.Benchmarks.First(b => b.Id == benchmarkId).Settings;

        Assert.NotEmpty(settings);
        Assert.Equal(settings.Count, settings.Select(s => s.Id).Distinct(StringComparer.Ordinal).Count());
        Assert.All(settings, s =>
        {
            Assert.False(string.IsNullOrWhiteSpace(s.Title), s.Id);
            Assert.True(KnownOperators.Contains(s.Operator.ToLowerInvariant()) || s.Operator.StartsWith("range:", StringComparison.Ordinal), $"{s.Id}: operator {s.Operator}");
        });
    }

    [Theory]
    [MemberData(nameof(Benchmarks))]
    public void No_two_settings_for_domain_controllers_expect_different_values_for_the_same_policy(string benchmarkId)
    {
        var clashes = BaselineCatalog.Benchmarks.First(b => b.Id == benchmarkId).Settings
            .Where(s => s.Applicable)
            .GroupBy(s => (s.Group, s.Hive.ToLowerInvariant(), s.Key.ToLowerInvariant(), s.Name.ToLowerInvariant()))
            .Where(g => g.Count() > 1)
            .Select(g => string.Join(" vs ", g.Select(s => s.Id)))
            .ToList();

        Assert.True(clashes.Count == 0, "Contradicting settings: " + string.Join("; ", clashes));
    }

    [Theory]
    [MemberData(nameof(Benchmarks))]
    public void Settings_for_member_servers_and_workstations_do_not_apply_to_domain_controllers(string benchmarkId)
    {
        var misplaced = BaselineCatalog.Benchmarks.First(b => b.Id == benchmarkId).Settings
            .Where(s => s.Applicable && (s.Title.Contains("(Member Server)", StringComparison.OrdinalIgnoreCase) || s.Title.Contains("(Workstation)", StringComparison.OrdinalIgnoreCase) || s.Title.Contains("(MS only)", StringComparison.OrdinalIgnoreCase)))
            .Select(s => s.Id)
            .ToList();

        Assert.True(misplaced.Count == 0, string.Join(", ", misplaced));
    }

    [Fact]
    public void The_cis_catalog_names_the_recommendation_and_the_profile()
    {
        var cis = BaselineCatalog.Cis.Settings;

        Assert.True(cis.Count > 400);
        Assert.All(cis, s =>
        {
            Assert.False(string.IsNullOrWhiteSpace(s.CisId), s.Id);
            Assert.Contains(s.Profile, new[] { "L1", "L2", "BL", "NG" });
        });
    }

    // ---------------------------------------------------------------- operators of the CIS catalog

    [Fact]
    public void An_alternative_list_accepts_each_listed_number()
    {
        var setting = Setting("[1,2]", op: "oneOf");

        Assert.Equal(BaselineStatus.Compliant, Evaluate(setting, Policy(Dword("Value", 1))));
        Assert.Equal(BaselineStatus.Compliant, Evaluate(setting, Policy(Dword("Value", 2))));
        Assert.Equal(BaselineStatus.Deviates, Evaluate(setting, Policy(Dword("Value", 0))));
    }

    [Fact]
    public void A_pattern_is_matched_against_the_value()
    {
        var setting = Setting("\"^[0-5]$\"", op: "matches");

        Assert.Equal(BaselineStatus.Compliant, Evaluate(setting, Policy(Str("Value", "3"))));
        Assert.Equal(BaselineStatus.Compliant, Evaluate(setting, Policy(Dword("Value", 5))));
        Assert.Equal(BaselineStatus.Deviates, Evaluate(setting, Policy(Dword("Value", 9))));
    }

    [Fact]
    public void An_exact_list_rejects_missing_and_extra_entries()
    {
        var setting = Setting("[\"a\",\"b\"]", op: "sameSet");

        Assert.Equal(BaselineStatus.Compliant, Evaluate(setting, Policy(Str("Value", "B|a"))));
        Assert.Equal(BaselineStatus.Deviates, Evaluate(setting, Policy(Str("Value", "a"))));
        Assert.Equal(BaselineStatus.Deviates, Evaluate(setting, Policy(Str("Value", "a|b|c"))));
    }

    [Fact]
    public void A_not_configured_recommendation_is_met_only_when_no_policy_sets_the_value()
    {
        var setting = Setting("0", op: "notConfigured");

        Assert.Equal(BaselineStatus.Compliant, Evaluate(setting, Policy(Dword("Other", 1))));
        Assert.Equal(BaselineStatus.Deviates, Evaluate(setting, Policy(Dword("Value", 1))));
    }

    // ---------------------------------------------------------------- explanations

    /// <summary>
    /// The catalogs that still have settings without an explanation. Remove a catalog when its last
    /// text is written; the test fails until that is done.
    /// </summary>
    private static readonly string[] CatalogsWithoutAllExplanations =
    {
    };

    /// <summary>The settings of every catalog.</summary>
    private static Dictionary<string, IReadOnlyList<BaselineSetting>> SettingsByCatalog() =>
        new()
        {
            ["gpo-baseline"] = BaselineCatalog.Microsoft.Settings,
            ["gpo-baseline-cis2022"] = BaselineCatalog.Cis.Settings,
            ["gpo-baseline-cis-win11"] = BaselineCatalog.CisWindows11.Settings,
            ["gpo-baseline-cis-defender"] = BaselineCatalog.CisDefender.Settings
        };

    [Fact]
    public void Every_setting_of_a_catalog_has_an_explanation_unless_the_catalog_is_listed_as_open()
    {
        var problems = new List<string>();
        var catalogs = SettingsByCatalog();
        problems.AddRange(CatalogsWithoutAllExplanations.Except(catalogs.Keys).Select(id => $"{id}: listed as open, but there is no such catalog"));
        foreach (var (id, settings) in catalogs)
        {
            var missing = settings.Where(s => !BaselineDocs.All.ContainsKey(BaselineDocs.KeyOf(s))).ToList();
            var open = CatalogsWithoutAllExplanations.Contains(id);
            if (missing.Count > 0 && !open)
            {
                problems.Add($"{id}: {missing.Count} settings without an explanation, for example {missing[0].Id} ({BaselineDocs.KeyOf(missing[0])})");
            }

            if (missing.Count == 0 && open)
            {
                problems.Add($"{id}: every setting is explained, remove it from {nameof(CatalogsWithoutAllExplanations)}");
            }
        }

        Assert.True(problems.Count == 0, string.Join(Environment.NewLine, problems));
    }

    [Fact]
    public void Every_explanation_has_a_complete_german_text()
    {
        // read from the resource itself: BaselineDocs falls back to the English text and would hide a gap
        using var stream = typeof(BaselineDocs).Assembly.GetManifestResourceStream("gpo-baseline-docs-de.json");
        using var document = JsonDocument.Parse(stream!);
        var german = document.RootElement.GetProperty("entries").EnumerateObject().ToDictionary(e => e.Name, e => e.Value, StringComparer.OrdinalIgnoreCase);

        Assert.Empty(german.Keys.Except(BaselineDocs.All.Keys, StringComparer.OrdinalIgnoreCase));
        var problems = new List<string>();
        foreach (var (key, doc) in BaselineDocs.All)
        {
            var fields = string.IsNullOrWhiteSpace(doc.Impact) ? new[] { "title", "description", "why" } : new[] { "title", "description", "why", "impact" };
            problems.AddRange(fields
                .Where(field => !german.TryGetValue(key, out var entry) || !entry.TryGetProperty(field, out var text) || string.IsNullOrWhiteSpace(text.GetString()))
                .Select(field => $"{key}: no German {field}"));
        }

        Assert.True(problems.Count == 0, string.Join(Environment.NewLine, problems.Take(40)));
    }

    [Fact]
    public void Every_explanation_belongs_to_a_setting_of_a_catalog_and_is_complete()
    {
        var keys = SettingsByCatalog().Values.SelectMany(settings => settings).Select(BaselineDocs.KeyOf).ToHashSet(StringComparer.OrdinalIgnoreCase);

        foreach (var (key, doc) in BaselineDocs.All)
        {
            Assert.True(keys.Contains(key), $"{key} explains no setting of the catalogs");
            Assert.False(string.IsNullOrWhiteSpace(doc.Title), key);
            Assert.False(string.IsNullOrWhiteSpace(doc.Description), key);
            Assert.False(string.IsNullOrWhiteSpace(doc.Why), key);
            if (doc.Values.Count == 0)
            {
                continue; // the list of values is optional: no report shows it
            }

            Assert.All(doc.Values, value => Assert.False(string.IsNullOrWhiteSpace(value.Effect), $"{key} value {value.Value}"));
            Assert.Contains(doc.Values, value => value.Rating == BaselineValueRating.Recommended);
        }
    }

    /// <summary>A policy that sets the value where the evaluator looks for it: the domain root for the account policy, the domain controllers otherwise.</summary>
    private static BaselineStatus EvaluateValue(BaselineSetting setting, long number)
    {
        var key = setting.Group == BaselineGroup.Registry ? PolicyValue.NormalizeKey(setting.Key) : PolicyValue.SystemAccessKey;
        var id = Guid.NewGuid();
        var policy = new PolicySettingsSnapshot
        {
            HasData = true,
            DomainDn = DomainDn,
            DomainControllersOuDn = DcOu,
            Gpos = new[] { new GpoPolicySettings { Id = id, Name = "Test policy", Values = new[] { Dword(setting.Name, number, key) } } },
            Containers = new[] { new GpoContainer { DistinguishedName = DomainDn, Links = new[] { new GpoLink(id) } } }
        };
        return Evaluate(setting with { Key = key }, policy);
    }

    [Fact]
    public void The_ratings_of_an_explanation_agree_with_the_settings_it_explains()
    {
        // an explanation is shared by every setting with the same key (the benchmarks and the role variants ask for different values in a
        // few places), so a value rated Recommended has to meet at least one of them, and a value rated Weak or Insecure not all of them
        var problems = new List<string>();
        var settings = BaselineCatalog.Benchmarks.SelectMany(b => b.Settings)
            .Where(s => s.Applicable && s.Group is BaselineGroup.Registry or BaselineGroup.AccountPolicy or BaselineGroup.SecurityOption
                        && !s.Operator.Equals("notConfigured", StringComparison.OrdinalIgnoreCase))
            .GroupBy(BaselineDocs.KeyOf, StringComparer.OrdinalIgnoreCase);
        foreach (var group in settings)
        {
            if (BaselineDocs.All.GetValueOrDefault(group.Key) is not { } doc)
            {
                continue;
            }

            foreach (var value in doc.Values.Where(v => long.TryParse(v.Value, out _)))
            {
                var number = long.Parse(value.Value);
                var meets = group.Select(setting => EvaluateValue(setting, number) == BaselineStatus.Compliant).ToList();
                if (value.Rating == BaselineValueRating.Recommended && !meets.Contains(true))
                {
                    problems.Add($"{group.First().Id}: value {value.Value} is rated Recommended but no setting ({group.First().Operator} {group.First().Expected}) accepts it");
                }

                if (value.Rating is BaselineValueRating.Weak or BaselineValueRating.Insecure && meets.All(m => m))
                {
                    problems.Add($"{group.First().Id}: value {value.Value} is rated {value.Rating} but every setting ({group.First().Operator} {group.First().Expected}) accepts it");
                }
            }
        }

        Assert.True(problems.Count == 0, string.Join(Environment.NewLine, problems.Take(40)));
    }

    [Fact]
    public void The_ntlm_level_is_explained_with_every_value_from_0_to_5()
    {
        var setting = BaselineCatalog.Cis.Settings.First(s => s.Name == "LmCompatibilityLevel");

        var doc = BaselineDocs.For(setting);

        Assert.NotNull(doc);
        foreach (var level in new[] { "0", "1", "2", "3", "4", "5" })
        {
            Assert.Contains(doc!.Values, v => v.Value == level);
        }

        Assert.Equal(BaselineValueRating.Recommended, doc!.Values.Single(v => v.Value == "5").Rating);
    }
}
