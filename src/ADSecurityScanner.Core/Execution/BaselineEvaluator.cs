using ADSecurityScanner.Core.Checks.GroupPolicy;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Execution;

/// <summary>
/// Evaluates the baseline catalog against the Group Policy settings of the domain: for every setting the value that applies to the
/// domain controllers (or to the whole domain for account policies) is compared with the expected value. Pure function, so it can be
/// tested without a directory.
/// </summary>
public static class BaselineEvaluator
{
    private const string EnterpriseDomainControllers = "S-1-5-9";

    private static readonly Dictionary<string, string> KnownAccounts = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Administrators"] = "S-1-5-32-544", ["BUILTIN\\Administrators"] = "S-1-5-32-544", ["Users"] = "S-1-5-32-545",
        ["Guests"] = "S-1-5-32-546", ["Remote Desktop Users"] = "S-1-5-32-555", ["Backup Operators"] = "S-1-5-32-551",
        ["Local Service"] = "S-1-5-19", ["LOCAL SERVICE"] = "S-1-5-19", ["Network Service"] = "S-1-5-20", ["NETWORK SERVICE"] = "S-1-5-20",
        ["Service"] = "S-1-5-6", ["SERVICE"] = "S-1-5-6", ["Authenticated Users"] = "S-1-5-11",
        ["NT AUTHORITY\\Authenticated Users"] = "S-1-5-11", ["Local account"] = "S-1-5-113", ["Everyone"] = "S-1-1-0",
        ["NT VIRTUAL MACHINE\\Virtual Machines"] = "S-1-5-83-0", ["ENTERPRISE DOMAIN CONTROLLERS"] = EnterpriseDomainControllers
    };

    public static BaselineReport Evaluate(BaselineBenchmark benchmark, PolicySettingsSnapshot policy, DomainInfo domain, IReadOnlyList<string>? chain = null,
        ADSecurityScanner.Core.Exceptions.RiskExceptionList? exceptions = null)
    {
        // default: the policy of a domain controller (domain root, then the Domain Controllers OU)
        chain ??= policy.DomainControllerChain;
        var accepted = (exceptions ?? ADSecurityScanner.Core.Exceptions.RiskExceptionList.Empty).ActiveSettings(DateOnly.FromDateTime(DateTime.Now));
        var results = benchmark.Settings.Select(setting => Accept(EvaluateOne(setting, policy, domain, chain), accepted)).ToList();
        return new BaselineReport
        {
            BenchmarkId = benchmark.Id,
            Benchmark = benchmark.Name,
            Source = benchmark.Source,
            Results = results,
            UnreadableGpoCount = policy.UnreadableGpoCount
        };
    }

    /// <summary>A setting with an active exception that does not meet the baseline is shown as an accepted risk.</summary>
    private static BaselineResult Accept(BaselineResult result, IReadOnlyDictionary<string, ADSecurityScanner.Core.Exceptions.RiskException> accepted)
    {
        if (result.Status is not (BaselineStatus.Deviates or BaselineStatus.NotConfigured) || !accepted.TryGetValue(result.Setting.Id, out var exception))
        {
            return result;
        }

        var until = exception.Expires is { } end ? $", until {end:yyyy-MM-dd}" : string.Empty;
        var owner = string.IsNullOrWhiteSpace(exception.Owner) ? string.Empty : $", {exception.Owner}";
        return result with { Status = BaselineStatus.Accepted, Source = $"Accepted risk: {exception.Reason}{owner}{until}" };
    }

    private static BaselineResult EvaluateOne(BaselineSetting setting, PolicySettingsSnapshot policy, DomainInfo domain, IReadOnlyList<string> chain)
    {
        var expected = DescribeExpected(setting);
        if (!policy.HasData)
        {
            return new BaselineResult(setting, BaselineStatus.NotAssessable, expected, "Group Policy settings could not be read", null);
        }

        return setting.Group switch
        {
            BaselineGroup.UserRight => EvaluateUserRight(setting, policy, domain, chain, expected),
            BaselineGroup.AuditPolicy => EvaluateAudit(setting, policy, chain, expected),
            _ => EvaluateValue(setting, policy, chain, expected)
        };
    }

    // ---------------------------------------------------------------- registry, account policy, security options

    private static BaselineResult EvaluateValue(BaselineSetting setting, PolicySettingsSnapshot policy, IReadOnlyList<string> chain, string expected)
    {
        var hive = setting.Hive.Equals("User", StringComparison.OrdinalIgnoreCase) ? PolicyHive.User : PolicyHive.Machine;
        var value = setting.Group == BaselineGroup.AccountPolicy
            ? policy.ForDomain(hive, setting.Key, setting.Name)
            : policy.Resolve(chain, hive, setting.Key, setting.Name);
        if (value is null)
        {
            // the recommendation is "Not Configured": no policy may set the value
            if (setting.Operator.Equals("notConfigured", StringComparison.OrdinalIgnoreCase))
            {
                return new BaselineResult(setting, BaselineStatus.Compliant, expected, "not configured", null);
            }

            // nothing is configured: the Windows default decides
            if (BaselineDefaults.For(setting) is { } windowsDefault && Compare(setting, ToPolicyValue(windowsDefault.Value)))
            {
                return new BaselineResult(setting, BaselineStatus.DefaultCompliant, expected, $"not configured, Windows default {windowsDefault.Value.ToString()} meets the baseline", windowsDefault.Note);
            }

            return new BaselineResult(setting, BaselineStatus.NotConfigured, expected, "not configured", null);
        }

        if (setting.Operator.Equals("notConfigured", StringComparison.OrdinalIgnoreCase))
        {
            return new BaselineResult(setting, BaselineStatus.Deviates, expected, value.Value.Number?.ToString() ?? value.Value.Text ?? "set", PolicyValues.Source(value));
        }

        var actualText = value.Value.Number?.ToString() ?? value.Value.Text ?? string.Empty;
        var compliant = Compare(setting, value.Value);
        return new BaselineResult(setting, compliant ? BaselineStatus.Compliant : BaselineStatus.Deviates, expected, actualText, PolicyValues.Source(value));
    }

    private static PolicyValue ToPolicyValue(System.Text.Json.JsonElement element) =>
        element.ValueKind == System.Text.Json.JsonValueKind.Number ? new PolicyValue { Number = element.GetInt64() } : new PolicyValue { Text = element.GetString() };

    private static bool Compare(BaselineSetting setting, PolicyValue value)
    {
        var number = value.Number ?? (long.TryParse(value.Text, out var parsed) ? parsed : null);
        if (BaselineSpecialValues.Compare(setting, value, number) is { } special)
        {
            return special;
        }

        switch (setting.Operator.ToLowerInvariant())
        {
            case "containsall":
                var present = (value.Text ?? string.Empty).Split(new[] { ',', '|' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                return setting.ExpectedList.All(e => present.Contains(e, StringComparer.OrdinalIgnoreCase));
            case "oneof":
                return number is { } chosen && setting.ExpectedList.Any(e => long.TryParse(e, out var allowed) && allowed == chosen);
            case "matches":
                return System.Text.RegularExpressions.Regex.IsMatch(value.Text ?? number?.ToString() ?? string.Empty, setting.ExpectedText ?? string.Empty, System.Text.RegularExpressions.RegexOptions.IgnoreCase, TimeSpan.FromSeconds(1));
            case "sameset":
                var actualSet = (value.Text ?? string.Empty).Split('|', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToHashSet(StringComparer.OrdinalIgnoreCase);
                return actualSet.SetEquals(setting.ExpectedList);
            case "ne":
                return setting.ExpectedNumber is { } notExpected ? number != notExpected : !MatchesText(setting, value, number);
            case "ge":
                return number is { } ge && setting.ExpectedNumber is { } min && ge >= min;
            case "le":
                return number is { } le && setting.ExpectedNumber is { } max && le <= max;
            case var op when op.StartsWith("range:", StringComparison.Ordinal):
                var bounds = op["range:".Length..].Split('-');
                return number is { } n && n >= long.Parse(bounds[0]) && n <= long.Parse(bounds[1]);
            default:
                return setting.ExpectedNumber is { } equal
                    ? number == equal
                    : MatchesText(setting, value, number);
        }
    }

    // a text expectation such as "1" is met by the number 1 as well: the baseline does not know whether the policy writes REG_SZ or REG_DWORD
    private static bool MatchesText(BaselineSetting setting, PolicyValue value, long? number)
    {
        var expectedText = setting.ExpectedText?.Trim();
        if (string.Equals(value.Text?.Trim(), expectedText, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return number is { } actual && long.TryParse(expectedText, out var expectedNumber) && actual == expectedNumber;
    }

    // ---------------------------------------------------------------- user rights

    private static BaselineResult EvaluateUserRight(BaselineSetting setting, PolicySettingsSnapshot policy, DomainInfo domain, IReadOnlyList<string> chain, string expected)
    {
        var value = policy.Resolve(chain, PolicyHive.Machine, PolicyValue.UserRightsKey, setting.Name.ToLowerInvariant());
        if (value is null)
        {
            return new BaselineResult(setting, BaselineStatus.NotConfigured, expected, "not configured", null);
        }

        var actual = SplitAccounts(value.Value.Text).Select(a => Normalize(a, domain)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var wanted = setting.ExpectedList.Select(a => Normalize(a, domain)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        // domain controllers hold some rights through Enterprise Domain Controllers by design
        // "accountsInclude" (CIS "to include"): further accounts are allowed, only the named ones must hold the right
        var include = setting.Operator.Equals("accountsInclude", StringComparison.OrdinalIgnoreCase);
        var unexpected = include ? new List<string>() : actual.Where(a => !wanted.Contains(a) && !a.Equals(EnterpriseDomainControllers, StringComparison.OrdinalIgnoreCase)).OrderBy(a => a).ToList();
        var missing = wanted.Where(a => !actual.Contains(a)).OrderBy(a => a).ToList();
        var text = actual.Count == 0 ? "no accounts" : string.Join(", ", actual.OrderBy(a => a).Select(Display));
        if (unexpected.Count == 0 && missing.Count == 0)
        {
            return new BaselineResult(setting, BaselineStatus.Compliant, expected, text, PolicyValues.Source(value));
        }

        var detail = new List<string>();
        if (unexpected.Count > 0)
        {
            detail.Add("unexpected: " + string.Join(", ", unexpected.Select(Display)));
        }

        if (missing.Count > 0)
        {
            detail.Add("missing: " + string.Join(", ", missing.Select(Display)));
        }

        return new BaselineResult(setting, BaselineStatus.Deviates, expected, $"{text} ({string.Join("; ", detail)})", PolicyValues.Source(value));
    }

    private static IEnumerable<string> SplitAccounts(string? text) =>
        (text ?? string.Empty).Split('|', ',').Select(a => a.Trim().Trim('"').TrimStart('*')).Where(a => a.Length > 0);

    private static string Normalize(string account, DomainInfo domain)
    {
        var trimmed = account.Trim().TrimStart('*');
        if (KnownAccounts.TryGetValue(trimmed, out var sid))
        {
            return sid;
        }

        var name = trimmed.Contains('\\') ? trimmed[(trimmed.LastIndexOf('\\') + 1)..] : trimmed;
        if (name.Equals("Domain Admins", StringComparison.OrdinalIgnoreCase) && domain.DomainSid.Length > 0)
        {
            return domain.DomainSid + "-512";
        }

        if (name.Equals("Enterprise Admins", StringComparison.OrdinalIgnoreCase) && (domain.ForestRootSid.Length > 0 || domain.DomainSid.Length > 0))
        {
            return (domain.ForestRootSid.Length > 0 ? domain.ForestRootSid : domain.DomainSid) + "-519";
        }

        return trimmed;
    }

    private static string Display(string account) =>
        PrivilegedSids.TryDescribe(account, out var name) ? name : account;

    // ---------------------------------------------------------------- advanced audit policy

    private static BaselineResult EvaluateAudit(BaselineSetting setting, PolicySettingsSnapshot policy, IReadOnlyList<string> chain, string expected)
    {
        var effective = AuditPolicy.EffectiveFor(policy, chain, setting.Name, setting.SubcategoryGuid ?? string.Empty, string.Empty);
        if (effective is null)
        {
            return new BaselineResult(setting, BaselineStatus.NotConfigured, expected, "not configured", null);
        }

        var wanted = (int)(setting.ExpectedNumber ?? 0);
        var actualText = AuditPolicy.Describe(effective.Value);
        return new BaselineResult(setting, (effective.Value & wanted) == wanted ? BaselineStatus.Compliant : BaselineStatus.Deviates, expected, actualText, "Group Policy");
    }

    // ---------------------------------------------------------------- display

    public static string DescribeExpected(BaselineSetting setting)
    {
        switch (setting.Operator.ToLowerInvariant())
        {
            case "ge": return $"at least {setting.ExpectedNumber}";
            case "le": return $"at most {setting.ExpectedNumber}";
            case "ne": return $"not {(setting.ExpectedNumber?.ToString() ?? setting.ExpectedText)}";
            case "containsall": return string.Join(", ", setting.ExpectedList);
            case "sameset": return "exactly " + string.Join(", ", setting.ExpectedList);
            case "oneof": return string.Join(" or ", setting.ExpectedList);
            case "matches": return setting.ExpectedText == ".+" ? "any non-empty value" : $"matches {setting.ExpectedText}";
            case "notconfigured": return "not configured (no policy sets the value)";
            case "accountsexactly": return setting.ExpectedList.Count == 0 ? "no accounts" : string.Join(", ", setting.ExpectedList.Select(a => PrivilegedSids.TryDescribe(a, out var n) ? n : a));
            case "accountsinclude": return "at least " + string.Join(", ", setting.ExpectedList.Select(a => PrivilegedSids.TryDescribe(a, out var n) ? n : a));
            case "auditflags": return AuditPolicy.Describe((int)(setting.ExpectedNumber ?? 0));
            case var op when op.StartsWith("range:", StringComparison.Ordinal): return op["range:".Length..].Replace("-", " to ", StringComparison.Ordinal);
            default: return setting.ExpectedNumber?.ToString() ?? setting.ExpectedText ?? string.Empty;
        }
    }
}
