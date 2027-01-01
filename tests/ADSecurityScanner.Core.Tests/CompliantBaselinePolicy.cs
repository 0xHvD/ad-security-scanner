using System.Globalization;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Tests;

/// <summary>
/// Adds to a policy snapshot the Group Policy that makes baselines of the catalog compliant: one of the two server baselines (Microsoft
/// or CIS Windows Server 2022, they ask for different values in several places and cannot both be met) for the domain and its domain
/// controllers, and the CIS Windows 11 baseline for the workstations. The values are derived from the catalog itself, so the fixture
/// follows the catalog; a setting that two sources want differently is reported in <see cref="Conflicts"/> instead of being silently
/// resolved.
/// </summary>
internal sealed class CompliantBaselinePolicy
{
    public static readonly Guid DomainGpoId = new("bbbbbbbb-0000-0000-0000-000000000001");
    public static readonly Guid DomainControllersGpoId = new("bbbbbbbb-0000-0000-0000-000000000002");
    public static readonly Guid WorkstationsGpoId = new("bbbbbbbb-0000-0000-0000-000000000003");

    private readonly Dictionary<string, (BaselineSetting Setting, PolicyValue Value)> _domain = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, (BaselineSetting Setting, PolicyValue Value)> _domainControllers = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, (BaselineSetting Setting, PolicyValue Value)> _workstations = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<string> _conflicts = new();

    /// <param name="serverBenchmark">The server baseline that the domain is made compliant with.</param>
    public CompliantBaselinePolicy(BaselineBenchmark serverBenchmark)
    {
        Collect(serverBenchmark, _domainControllers);
        Collect(BaselineCatalog.CisWindows11, _workstations);
        Collect(BaselineCatalog.CisDefender, _workstations);
        if (serverBenchmark.Id == BaselineCatalog.CisId)
        {
            Collect(BaselineCatalog.CisDefender, _domainControllers);
        }
    }

    /// <summary>Settings that two baselines want with different values in the same place.</summary>
    public IReadOnlyList<string> Conflicts => _conflicts;

    private void Collect(BaselineBenchmark benchmark, Dictionary<string, (BaselineSetting Setting, PolicyValue Value)> target)
    {
        foreach (var setting in benchmark.Settings.Where(s => s.Applicable))
        {
            if (ValueFor(setting) is not { } value)
            {
                continue;
            }

            // account policy applies to the whole domain, everything else to the computers of the benchmark's scope
            var place = setting.Group == BaselineGroup.AccountPolicy ? _domain : target;
            var id = $"{value.Hive}|{value.Key}|{value.Name}";
            if (place.TryGetValue(id, out var existing))
            {
                if (!Same(existing.Value, value))
                {
                    _conflicts.Add($"{existing.Setting.Id} and {setting.Id} want different values for {id}: {Show(existing.Value)} / {Show(value)}");
                }

                continue;
            }

            place[id] = (setting, value);
        }
    }

    private static bool Same(PolicyValue a, PolicyValue b) => a.Number == b.Number && string.Equals(a.Text, b.Text, StringComparison.OrdinalIgnoreCase);

    private static string Show(PolicyValue value) => value.Number?.ToString(CultureInfo.InvariantCulture) ?? $"\"{value.Text}\"";

    /// <summary>A value that meets the setting, or <c>null</c> when the baseline wants the setting absent.</summary>
    private static PolicyValue? ValueFor(BaselineSetting setting)
    {
        var hive = setting.Hive.Equals("User", StringComparison.OrdinalIgnoreCase) ? PolicyHive.User : PolicyHive.Machine;
        PolicyValue Make(string key, string name, long? number = null, string? text = null) =>
            new() { Hive = hive, Key = PolicyValue.NormalizeKey(key), Name = name.ToLowerInvariant(), Number = number, Text = text };

        switch (setting.Group)
        {
            case BaselineGroup.AuditPolicy:
                return Make(PolicyValue.AdvancedAuditKey, setting.SubcategoryGuid ?? setting.Name, setting.ExpectedNumber ?? 0);
            case BaselineGroup.UserRight:
                return Make(PolicyValue.UserRightsKey, setting.Name, text: string.Join('|', setting.ExpectedList));
        }

        var op = setting.Operator.ToLowerInvariant();
        if (op == "notconfigured")
        {
            return null;
        }

        if (op.StartsWith("range:", StringComparison.Ordinal))
        {
            return Make(setting.Key, setting.Name, long.Parse(op["range:".Length..].Split('-')[0], CultureInfo.InvariantCulture));
        }

        return op switch
        {
            // the audit readiness check wants a security log of at least 1 GB, which also meets the "at least" of the benchmarks
            "ge" when setting.Key.EndsWith(@"eventlog\security", StringComparison.OrdinalIgnoreCase) && setting.Name.Equals("MaxSize", StringComparison.OrdinalIgnoreCase)
                => Make(setting.Key, setting.Name, Math.Max(setting.ExpectedNumber ?? 0, 1048576)),
            "ge" or "le" => Make(setting.Key, setting.Name, setting.ExpectedNumber),
            "ne" => setting.ExpectedNumber is { } n ? Make(setting.Key, setting.Name, n + 1) : Make(setting.Key, setting.Name, text: "other"),
            "oneof" => Make(setting.Key, setting.Name, long.Parse(setting.ExpectedList[0], CultureInfo.InvariantCulture)),
            "containsall" => Make(setting.Key, setting.Name, text: string.Join(',', setting.ExpectedList)),
            "sameset" => Make(setting.Key, setting.Name, text: string.Join('|', setting.ExpectedList)),
            "matches" => MatchingValue(setting, Make),
            _ => setting.ExpectedNumber is { } number
                ? Make(setting.Key, setting.Name, number)
                : Make(setting.Key, setting.Name, text: setting.ExpectedText)
        };
    }

    /// <summary>A value for the few "matches" settings: any text, or the smallest digit the pattern allows.</summary>
    private static PolicyValue MatchingValue(BaselineSetting setting, Func<string, string, long?, string?, PolicyValue> make)
    {
        var pattern = setting.ExpectedText ?? ".+";
        foreach (var candidate in new[] { "1", "2", "3", "0", "text" })
        {
            if (System.Text.RegularExpressions.Regex.IsMatch(candidate, pattern))
            {
                return long.TryParse(candidate, out var number) ? make(setting.Key, setting.Name, number, null) : make(setting.Key, setting.Name, null, candidate);
            }
        }

        throw new InvalidOperationException($"No sample value for {setting.Id} with the pattern {pattern}.");
    }

    /// <summary>
    /// The snapshot with the baseline GPOs added and linked last (highest precedence): the account policy at the domain root, the server
    /// baseline on the Domain Controllers OU (where it belongs: several of its values, such as Credential Guard off, are meant for domain
    /// controllers only), the Windows 11 baseline on the Workstations OU.
    /// </summary>
    public PolicySettingsSnapshot Apply(PolicySettingsSnapshot seed, string workstationsOuDn, string? serversOuDn = null)
    {
        GpoPolicySettings Gpo(Guid id, string name, IEnumerable<PolicyValue> values) => new() { Id = id, Name = name, Values = values.ToList() };

        var gpos = seed.Gpos.Concat(new[]
        {
            Gpo(DomainGpoId, "Baseline: account policy", _domain.Values.Select(v => v.Value)),
            Gpo(DomainControllersGpoId, "Baseline: domain controllers", _domainControllers.Values.Select(v => v.Value)),
            Gpo(WorkstationsGpoId, "Baseline: Windows 11", _workstations.Values.Select(v => v.Value))
        }).ToList();

        var containers = seed.Containers.ToList();
        void Link(string dn, Guid id)
        {
            var index = containers.FindIndex(c => string.Equals(c.DistinguishedName, dn, StringComparison.OrdinalIgnoreCase));
            if (index < 0)
            {
                containers.Add(new GpoContainer { DistinguishedName = dn, Links = new[] { new GpoLink(id) } });
            }
            else
            {
                containers[index] = containers[index] with { Links = containers[index].Links.Append(new GpoLink(id)).ToList() };
            }
        }

        Link(seed.DomainDn, DomainGpoId);
        Link(seed.DomainControllersOuDn, DomainControllersGpoId);
        Link(workstationsOuDn, WorkstationsGpoId);
        if (serversOuDn is not null)
        {
            // the member servers get the server baseline as well
            Link(serversOuDn, DomainControllersGpoId);
        }

        return seed with { Gpos = gpos, Containers = containers };
    }
}
