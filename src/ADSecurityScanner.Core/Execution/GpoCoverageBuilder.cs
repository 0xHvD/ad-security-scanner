using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Execution;

/// <summary>
/// Works out which GPOs reach which computers, and where policy is missing. Pure function over data that was collected anyway (the
/// computers, the links of the domain and the OUs, the GPOs and their permissions), so it runs without a directory.
/// <para>
/// Per enabled computer: (1) the path from the domain root to the container of the computer; (2) the links on that path in the order in
/// which Group Policy processes them (non-enforced links from the domain down, then enforced links from the bottom up; a link that comes
/// later wins; an OU that blocks inheritance discards the non-enforced links of the containers above it; a disabled link does not count);
/// (3) for each linked GPO whether it reaches the computer: the object exists, the computer configuration is on, the computer holds the
/// right to apply it (security filtering, with group membership from the server), and a WMI filter makes it conditional; (4) computers
/// with the same result are grouped; (5) gaps are named; (6) the baseline that fits the kind of computer is evaluated with only the GPOs
/// that reach the group, so "configured" means configured by something that really applies.
/// </para>
/// Not evaluated: GPOs linked to sites (the site of a computer is not known), local policy, loopback processing, and the content of a WMI
/// filter. The result says so where it matters.
/// </summary>
public static class GpoCoverageBuilder
{
    private const int LowCoveragePercent = 20;

    private sealed record Link(Guid GpoId, bool Enforced, string Container);

    private sealed record Path(List<AppliedGpo> Entries, bool Blocked, string BlockedAt);

    public static GpoCoverage Build(
        IReadOnlyCollection<ComputerAccountInfo> computers,
        IReadOnlyCollection<GroupPolicyObject> gpos,
        PolicySettingsSnapshot policy,
        GpoFilterMembership membership,
        DomainInfo domain)
    {
        if (!policy.HasData)
        {
            return new GpoCoverage { HasData = false, Detail = "The GPO links and settings could not be read." };
        }

        var gpoById = gpos.GroupBy(g => g.Id).ToDictionary(g => g.Key, g => g.First());
        var settingsById = policy.Gpos.GroupBy(g => g.Id).ToDictionary(g => g.Key, g => g.First());
        var containers = policy.Containers.GroupBy(c => c.DistinguishedName, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        var active = computers.Where(c => c.Enabled && !c.IsReplicationConflict).ToList();
        // an account that never authenticated and has no operating system is not a system: the Seamless SSO account, a pre-created account
        var ignored = active.Where(c => !c.IsDomainController && c.LastLogon is null && string.IsNullOrWhiteSpace(c.OperatingSystem)).ToList();
        var inScope = active.Except(ignored).ToList();

        var perComputer = new List<(ComputerAccountInfo Computer, string Container, string Kind, Path Path)>();
        foreach (var computer in inScope)
        {
            var container = ClientBaselineBuilder.ContainerOf(computer.DistinguishedName, policy.DomainDn);
            var path = Walk(policy, containers, container);
            Evaluate(path, computer, gpoById, settingsById, membership);
            perComputer.Add((computer, container, KindOf(computer), path));
        }

        var cache = new Dictionary<string, (string Baseline, int Configured, int Total)>(StringComparer.Ordinal);
        var groups = new List<SystemGroup>();
        foreach (var bucket in perComputer.GroupBy(x => $"{x.Container}|{x.Kind}|{Signature(x.Path)}", StringComparer.OrdinalIgnoreCase))
        {
            var first = bucket.First();
            var coverage = BaselineCoverage(first.Computer, first.Kind, first.Container, first.Path, policy, domain, cache);
            var defaultContainer = !first.Container.StartsWith("OU=", StringComparison.OrdinalIgnoreCase)
                                   && !first.Container.Equals(policy.DomainDn, StringComparison.OrdinalIgnoreCase);
            var group = new SystemGroup
            {
                ContainerDn = first.Container,
                Label = ClientBaselineBuilder.ShortName(first.Container),
                Kind = first.Kind,
                Computers = bucket.Select(x => x.Computer.Name.Split('\n')[0]).OrderBy(n => n, StringComparer.OrdinalIgnoreCase).ToList(),
                DefaultContainer = defaultContainer,
                InheritanceBlocked = first.Path.Blocked,
                Gpos = first.Path.Entries,
                Baseline = coverage.Baseline,
                BaselineConfigured = coverage.Configured,
                BaselineTotal = coverage.Total
            };
            groups.Add(group with { Gaps = GapsOf(group, first.Path, policy) });
        }

        var ordered = groups
            .OrderByDescending(g => g.Gaps.Count(x => x.Level == GpoIssueLevel.Fail))
            .ThenByDescending(g => g.Gaps.Count)
            .ThenByDescending(g => g.Computers.Count)
            .ThenBy(g => g.Label, StringComparer.OrdinalIgnoreCase)
            .ToList();

        return new GpoCoverage
        {
            HasData = true,
            Detail = $"{inScope.Count} computers in {ordered.Count} groups.",
            ComputersAssessed = inScope.Count,
            IgnoredAccounts = ignored.Select(c => c.Name.Split('\n')[0]).OrderBy(n => n, StringComparer.OrdinalIgnoreCase).ToList(),
            Groups = ordered,
            Gpos = ReachOf(gpos, policy, ordered),
            FilterMembershipKnown = membership.HasData
        };
    }

    // ---- the path ----

    private static Path Walk(PolicySettingsSnapshot policy, IReadOnlyDictionary<string, GpoContainer> containers, string containerDn)
    {
        var nonEnforced = new List<Link>();
        var enforcedByContainer = new List<List<Link>>();
        var dropped = new List<AppliedGpo>();
        var disabled = new List<AppliedGpo>();
        var blocked = false;
        var blockedAt = string.Empty;

        foreach (var dn in policy.ChainTo(containerDn))
        {
            if (!containers.TryGetValue(dn, out var container))
            {
                continue;
            }

            // blocking is for what comes from above; the domain root has nothing above it (sites are not resolved)
            if (container.BlocksInheritance && !dn.Equals(policy.DomainDn, StringComparison.OrdinalIgnoreCase))
            {
                var aboveNonEnforced = nonEnforced.ToList();
                blocked = true;
                blockedAt = dn;

                dropped.AddRange(aboveNonEnforced.Select(l => new AppliedGpo
                {
                    GpoId = l.GpoId, LinkedAt = l.Container, Reach = GpoReach.NotApplied,
                    Reason = $"inheritance is blocked at {ClientBaselineBuilder.ShortName(dn)}"
                }));
                nonEnforced.Clear();
            }

            var enforced = new List<Link>();
            foreach (var link in container.Links)
            {
                if (!link.Enabled)
                {
                    disabled.Add(new AppliedGpo { GpoId = link.GpoId, LinkedAt = dn, Reach = GpoReach.NotApplied, Reason = "the link is disabled" });
                }
                else if (link.Enforced)
                {
                    enforced.Add(new Link(link.GpoId, true, dn));
                }
                else
                {
                    nonEnforced.Add(new Link(link.GpoId, false, dn));
                }
            }

            if (enforced.Count > 0)
            {
                enforcedByContainer.Add(enforced);
            }
        }

        // processing order: non-enforced from the top down, then enforced from the bottom up; the last one processed wins
        var sequence = nonEnforced
            .Concat(Enumerable.Reverse(enforcedByContainer).SelectMany(e => e))
            .Select(l => new AppliedGpo { GpoId = l.GpoId, LinkedAt = l.Container, Enforced = l.Enforced, Reach = GpoReach.Applies })
            .ToList();

        // a GPO that arrives twice (linked at two levels): the later link is the effective one
        var seen = new HashSet<Guid>();
        var effective = new List<AppliedGpo>();
        foreach (var entry in Enumerable.Reverse(sequence))
        {
            if (seen.Add(entry.GpoId))
            {
                effective.Add(entry);
            }
        }

        effective.Reverse();
        var entries = effective.Concat(dropped).Concat(disabled).ToList();
        return new Path(entries, blocked, blockedAt);
    }

    /// <summary>Fills in names, reach and precedence of the entries of a path.</summary>
    private static void Evaluate(
        Path path, ComputerAccountInfo computer,
        IReadOnlyDictionary<Guid, GroupPolicyObject> gpoById, IReadOnlyDictionary<Guid, GpoPolicySettings> settingsById, GpoFilterMembership membership)
    {
        for (var i = 0; i < path.Entries.Count; i++)
        {
            var entry = path.Entries[i];
            gpoById.TryGetValue(entry.GpoId, out var gpo);
            settingsById.TryGetValue(entry.GpoId, out var settings);
            var name = gpo?.Name ?? settings?.Name ?? entry.GpoId.ToString("B");
            var reach = entry.Reach;
            var reason = entry.Reason;

            if (reach != GpoReach.NotApplied)
            {
                if (gpo is null && settings is null)
                {
                    (reach, reason) = (GpoReach.NotApplied, "the GPO does not exist any more (broken link)");
                }
                else if (settings is { ComputerConfigurationEnabled: false })
                {
                    (reach, reason) = (GpoReach.NotApplied, "its computer configuration is disabled");
                }
                else
                {
                    (reach, reason) = Filter(gpo, computer, membership);
                    if (reach != GpoReach.NotApplied && !string.IsNullOrWhiteSpace(gpo?.WmiFilter))
                    {
                        (reach, reason) = (GpoReach.Conditional, $"WMI filter \"{gpo.WmiFilter}\" (the query is not evaluated)" + (reason.Length > 0 ? "; " + reason : string.Empty));
                    }
                }
            }

            path.Entries[i] = entry with { Name = name, Reach = reach, Reason = reason };
        }

        // precedence: 1 is the GPO that wins; the entries that apply come first, in that order, the others follow
        var applying = path.Entries.Where(e => e.Reach != GpoReach.NotApplied).ToList();
        var ranked = applying.Select((e, index) => e with { Precedence = applying.Count - index }).ToList();
        ranked.Reverse();
        var rest = path.Entries.Where(e => e.Reach == GpoReach.NotApplied).ToList();
        path.Entries.Clear();
        path.Entries.AddRange(ranked);
        path.Entries.AddRange(rest);
    }

    /// <summary>Security filtering: does the computer hold the right to apply the GPO?</summary>
    private static (GpoReach Reach, string Reason) Filter(GroupPolicyObject? gpo, ComputerAccountInfo computer, GpoFilterMembership membership)
    {
        // nothing is known about the permissions (the security descriptor was not read): no statement is made
        if (gpo is null || gpo.DirectoryPermissions.Count == 0)
        {
            return (GpoReach.Applies, string.Empty);
        }

        var holders = gpo.DirectoryPermissions.Where(p => p.Permission == GpoPermissionType.Apply).ToList();
        if (holders.Count == 0)
        {
            return (GpoReach.NotApplied, "no principal holds the right to apply it");
        }

        var primary = computer.PrimaryGroupId != 0 ? computer.PrimaryGroupId : computer.IsDomainController ? 516 : 515;
        bool Matches(GpoPermissionEntry holder)
        {
            if (holder.PrincipalSid is "S-1-5-11" or "S-1-1-0")
            {
                return true;
            }

            if (holder.PrincipalSid == "S-1-5-9")
            {
                return computer.IsDomainController;
            }

            if (computer.Sid.Length > 0 && holder.PrincipalSid.Equals(computer.Sid, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (AclAnalysis.TryGetDomainRid(holder.PrincipalSid, out var rid) && rid == primary)
            {
                return true;
            }

            return membership.ComputersByGroup.TryGetValue(holder.PrincipalSid, out var members)
                   && computer.DistinguishedName is { Length: > 0 } dn && members.Contains(dn, StringComparer.OrdinalIgnoreCase);
        }

        if (holders.Any(Matches))
        {
            return (GpoReach.Applies, string.Empty);
        }

        // the groups the computer would have to belong to: if the members of every one of them are known, the computer is in none of them
        var names = string.Join(", ", holders.Select(h => string.IsNullOrWhiteSpace(h.Principal) ? h.PrincipalSid : h.Principal).Distinct(StringComparer.OrdinalIgnoreCase));
        var resolved = membership.HasData && holders.All(h => membership.ComputersByGroup.ContainsKey(h.PrincipalSid) || MembersKnownWithoutQuery(h));
        return resolved
            ? (GpoReach.NotApplied, $"security filter: the computer is not in {names}")
            : (GpoReach.Conditional, $"security filter {names}: the membership of the computer could not be resolved");
    }

    /// <summary>Principals whose computer members need no query: built-in groups and the groups that follow from the primary group id.</summary>
    private static bool MembersKnownWithoutQuery(GpoPermissionEntry holder) =>
        !holder.PrincipalSid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase)
        || (AclAnalysis.TryGetDomainRid(holder.PrincipalSid, out var rid) && rid is 513 or 515 or 516 or 521);

    private static string Signature(Path path) => string.Join(',', path.Entries.Select(e => $"{e.GpoId:N}:{e.Reach}:{e.Precedence}"));

    // ---- kinds, baselines ----

    private static string KindOf(ComputerAccountInfo computer)
    {
        if (computer.IsDomainController)
        {
            return "Domain controllers";
        }

        if (ClientBaselineBuilder.IsWindows11(computer))
        {
            return "Windows 11 computers";
        }

        return computer.OperatingSystem is { } os && os.Contains("Server", StringComparison.OrdinalIgnoreCase) ? "Member servers" : "Other computers";
    }

    private static (string Baseline, int Configured, int Total) BaselineCoverage(
        ComputerAccountInfo computer, string kind, string container, Path path, PolicySettingsSnapshot policy, DomainInfo domain,
        Dictionary<string, (string Baseline, int Configured, int Total)> cache)
    {
        var benchmark = kind switch
        {
            "Domain controllers" => BaselineCatalog.Microsoft,
            "Windows 11 computers" => BaselineCatalog.CisWindows11,
            "Member servers" => BaselineCatalog.Cis,
            _ => null
        };
        if (benchmark is null)
        {
            return (string.Empty, 0, 0);
        }

        var applying = path.Entries.Where(e => e.Reach != GpoReach.NotApplied).Select(e => e.GpoId).ToHashSet();
        var key = $"{benchmark.Id}|{container}|{string.Join(',', applying.OrderBy(g => g))}";
        if (cache.TryGetValue(key, out var known))
        {
            return known;
        }

        // only the GPOs that reach the computers: a GPO that is filtered out configures nothing for them
        var reaching = policy with { Gpos = policy.Gpos.Where(g => applying.Contains(g.Id)).ToList() };
        var chain = kind == "Domain controllers" ? policy.DomainControllerChain : policy.ChainTo(container);
        var report = BaselineEvaluator.Evaluate(benchmark, reaching, domain, chain);
        var results = report.Assessed.Where(r => r.Status != BaselineStatus.NotAssessable
            && (kind != "Member servers" || !string.Equals(r.Setting.AppliesTo, "DC", StringComparison.OrdinalIgnoreCase))).ToList();
        var configured = results.Count(r => r.Status is BaselineStatus.Compliant or BaselineStatus.Deviates or BaselineStatus.Accepted);
        return cache[key] = (benchmark.Name, configured, results.Count);
    }

    // ---- gaps ----

    private static IReadOnlyList<CoverageGap> GapsOf(SystemGroup group, Path path, PolicySettingsSnapshot policy)
    {
        var gaps = new List<CoverageGap>();
        var applying = group.Gpos.Where(g => g.Reach != GpoReach.NotApplied).ToList();

        if (applying.Count == 0)
        {
            gaps.Add(new CoverageGap("no-gpo", GpoIssueLevel.Fail, "No GPO applies to these systems: they run on local policy only."));
        }

        if (group.DefaultContainer && group.Kind != "Domain controllers")
        {
            gaps.Add(new CoverageGap("default-container", GpoIssueLevel.Warning,
                $"The systems are in the default container {group.Label}: no policy can be linked to it, so only GPOs linked to the domain apply. Move them to an OU."));
        }
        else if (applying.Count > 0 && group.Kind != "Domain controllers" && applying.All(g => g.LinkedAt.Equals(policy.DomainDn, StringComparison.OrdinalIgnoreCase)))
        {
            gaps.Add(new CoverageGap("no-ou-policy", GpoIssueLevel.Warning, $"None of the GPOs that reach these systems is linked below the domain: only GPOs linked to the domain apply to {group.Label}."));
        }

        if (group.InheritanceBlocked)
        {
            var lost = group.Gpos.Where(g => g.Reason.StartsWith("inheritance is blocked", StringComparison.Ordinal)).Select(g => g.Name).Distinct().ToList();
            gaps.Add(new CoverageGap("blocked", GpoIssueLevel.Warning,
                lost.Count > 0
                    ? $"Inheritance is blocked at {ClientBaselineBuilder.ShortName(path.BlockedAt)}: {string.Join(", ", lost)} no longer reach these systems (only enforced GPOs get through)."
                    : $"Inheritance is blocked at {ClientBaselineBuilder.ShortName(path.BlockedAt)}."));
        }

        var filtered = group.Gpos.Where(g => g.Reach == GpoReach.NotApplied && g.Reason.StartsWith("security filter", StringComparison.Ordinal)).Select(g => g.Name).ToList();
        if (filtered.Count > 0)
        {
            gaps.Add(new CoverageGap("filtered-out", GpoIssueLevel.Warning, $"Linked on the way but filtered out by security filtering: {string.Join(", ", filtered)}."));
        }

        var broken = group.Gpos.Where(g => g.Reason.Contains("broken link", StringComparison.Ordinal)).Select(g => g.Name).ToList();
        if (broken.Count > 0)
        {
            gaps.Add(new CoverageGap("broken-link", GpoIssueLevel.Warning, $"A link points to a GPO that does not exist: {string.Join(", ", broken)}."));
        }

        var computerOff = group.Gpos.Where(g => g.Reason.StartsWith("its computer configuration is disabled", StringComparison.Ordinal)).Select(g => g.Name).ToList();
        if (computerOff.Count > 0)
        {
            gaps.Add(new CoverageGap("computer-config-off", GpoIssueLevel.Warning, $"The computer configuration is disabled in: {string.Join(", ", computerOff)}."));
        }

        if (group.BaselineTotal > 0)
        {
            var percent = group.BaselineConfigured * 100 / group.BaselineTotal;
            if (group.BaselineConfigured == 0)
            {
                gaps.Add(new CoverageGap("baseline-none", GpoIssueLevel.Fail, $"No GPO that applies configures any of the {group.BaselineTotal} settings of the {group.Baseline}."));
            }
            else if (percent < LowCoveragePercent)
            {
                gaps.Add(new CoverageGap("baseline-low", GpoIssueLevel.Warning, $"Only {group.BaselineConfigured} of {group.BaselineTotal} settings of the {group.Baseline} ({percent} %) are configured by a GPO that applies."));
            }
        }

        return gaps;
    }

    // ---- what each GPO reaches ----

    private static IReadOnlyList<GpoReachRow> ReachOf(IReadOnlyCollection<GroupPolicyObject> gpos, PolicySettingsSnapshot policy, IReadOnlyList<SystemGroup> groups)
    {
        var rows = new List<GpoReachRow>();
        foreach (var gpo in gpos.OrderBy(g => g.Name, StringComparer.OrdinalIgnoreCase))
        {
            int Count(Func<AppliedGpo, bool> test) => groups.Sum(g => g.Gpos.Any(e => e.GpoId == gpo.Id && test(e)) ? g.Computers.Count : 0);
            rows.Add(new GpoReachRow
            {
                GpoId = gpo.Id,
                Name = gpo.Name,
                LinkedTargets = gpo.LinkedTargets.ToList(),
                Reached = Count(e => e.Reach != GpoReach.NotApplied),
                Conditional = Count(e => e.Reach == GpoReach.Conditional),
                NotReached = Count(e => e.Reach == GpoReach.NotApplied),
                EnabledLinks = policy.Containers.SelectMany(c => c.Links).Count(l => l.GpoId == gpo.Id && l.Enabled)
            });
        }

        return rows;
    }
}
