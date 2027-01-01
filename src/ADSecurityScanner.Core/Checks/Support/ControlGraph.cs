using System.Text.RegularExpressions;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Support;

/// <summary>
/// A node of the exported graph; an edge names it by its position in <see cref="ControlGraph.Nodes"/>. <paramref name="Takeover"/> says why control of the
/// object is control of the domain; it is <c>null</c> for every other object.
/// </summary>
public sealed record ControlNode(string Name, string Kind, IReadOnlyList<string> Flags, string? Takeover = null);

/// <summary>Who controls what: <paramref name="Label"/> is the short technical name of the right, <paramref name="Relation"/> its text.</summary>
public sealed record ControlEdge(int From, int To, string Kind, string Label, string Relation);

/// <summary>
/// The part of the attack path graph that the dashboard explores (<c>check.data.controlGraph</c> of AD-1301): every object that reaches Tier 0 and every
/// account that can be roasted or is trusted for delegation. Memberships in groups that hold every account are left out, they would add the whole domain.
/// </summary>
public sealed partial record ControlGraph(IReadOnlyList<ControlNode> Nodes, IReadOnlyList<ControlEdge> Edges, int OmittedNodes)
{
    internal const int MaxNodes = 5000;

    [GeneratedRegex(@"\((GenericAll|GenericWrite)\)|^(WriteDacl|WriteOwner)\b|^write (\S+)$")]
    private static partial Regex RightName();

    internal static ControlGraph Of(
        AttackPathGraph graph,
        IReadOnlyCollection<UserAccountInfo> users,
        IReadOnlyCollection<ComputerAccountInfo> computers,
        IReadOnlySet<string> tierZeroPrincipals,
        Func<AttackNodeKind, string> kindName,
        int maxNodes = MaxNodes)
    {
        var flags = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        void Flag(string key, bool condition, string flag)
        {
            if (condition)
            {
                (flags.TryGetValue(key, out var list) ? list : flags[key] = new List<string>()).Add(flag);
            }
        }

        var edges = graph.Edges.Where(e => !(e.Kind == AttackEdgeKind.MemberOf && e.To.Kind == AttackNodeKind.Broad)).ToList();
        var delegation = edges.Where(e => e.Kind == AttackEdgeKind.Delegation).Select(e => e.From.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var user in users)
        {
            var key = AttackPathGraph.Plain(user.SamAccountName);
            Flag(key, !user.Enabled, "disabled");
            Flag(key, user.Enabled && user.ServicePrincipalNames.Count > 0 && !key.Equals("krbtgt", StringComparison.OrdinalIgnoreCase), "kerberoastable");
            Flag(key, user.Enabled && user.DoNotRequirePreAuthentication, "asrep");
            Flag(key, user.Enabled && user.TrustedForDelegation, "unconstrained");
            Flag(key, delegation.Contains(key) && user.DelegationTargets.Count > 0 && ReachesDomainController(user.DelegationTargets, computers), "constrained");
        }

        foreach (var computer in computers)
        {
            var key = AttackPathGraph.Plain(computer.Name);
            Flag(key, !computer.Enabled, "disabled");
            Flag(key, computer.IsDomainController, "dc");
            Flag(key, computer.Enabled && !computer.IsDomainController && computer.TrustedForDelegation, "unconstrained");
            Flag(key, delegation.Contains(key) && computer.DelegationTargets.Count > 0 && ReachesDomainController(computer.DelegationTargets, computers), "constrained");
        }

        foreach (var key in tierZeroPrincipals)
        {
            Flag(key, true, "tier0");
        }

        foreach (var node in graph.Nodes)
        {
            Flag(node.Key, node.Key.StartsWith("obj:gpo:", StringComparison.OrdinalIgnoreCase) || node.Key.StartsWith("obj:sysvol:", StringComparison.OrdinalIgnoreCase), "policy");
        }

        // what reaches Tier 0, walked backwards
        var incoming = edges.ToLookup(e => e.To.Key, StringComparer.OrdinalIgnoreCase);
        var chosen = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { AttackPathGraph.TierZeroKey };
        var queue = new Queue<string>(chosen);
        while (queue.Count > 0)
        {
            foreach (var edge in incoming[queue.Dequeue()])
            {
                if (chosen.Add(edge.From.Key))
                {
                    queue.Enqueue(edge.From.Key);
                }
            }
        }

        bool Weak(string key) => flags.TryGetValue(key, out var list) && list.Any(f => f is "kerberoastable" or "asrep" or "unconstrained" or "constrained");

        // Accounts that are only members of a group are left out first. The groups and objects stay, and so does every account on a shortest path of them.
        static bool IsAccount(AttackNode node) => node.Kind is AttackNodeKind.User or AttackNodeKind.Computer;
        var kinds = graph.Nodes.ToDictionary(n => n.Key, n => n, StringComparer.OrdinalIgnoreCase);
        var steps = graph.ShortestPathsToTierZero()
            .Where(p => !IsAccount(kinds[p.Key]) || Weak(p.Key))
            .SelectMany(p => p.Value.Select(e => e.To.Key))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var takeover = edges.Where(e => e.Kind == AttackEdgeKind.TierZero).DistinctBy(e => e.From.Key, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(e => e.From.Key, e => e.Relation, StringComparer.OrdinalIgnoreCase);
        var candidates = graph.Nodes.Where(n => n.Kind != AttackNodeKind.TierZero && (chosen.Contains(n.Key) || Weak(n.Key)))
            .OrderBy(n => takeover.ContainsKey(n.Key) ? 0 : !IsAccount(n) || steps.Contains(n.Key) ? 1 : Weak(n.Key) ? 2 : 3)
            .ThenBy(n => n.Key, StringComparer.OrdinalIgnoreCase)
            .ToList();
        var nodes = candidates.Take(maxNodes).ToList();
        var index = nodes.Select((n, i) => (n.Key, i)).ToDictionary(x => x.Key, x => x.i, StringComparer.OrdinalIgnoreCase);

        return new ControlGraph(
            nodes.Select(n => new ControlNode(n.Name, kindName(n.Kind), flags.TryGetValue(n.Key, out var list) ? list : Array.Empty<string>(), takeover.GetValueOrDefault(n.Key))).ToList(),
            edges.Where(e => index.ContainsKey(e.From.Key) && index.ContainsKey(e.To.Key))
                .Select(e => new ControlEdge(index[e.From.Key], index[e.To.Key], char.ToLowerInvariant(e.Kind.ToString()[0]) + e.Kind.ToString()[1..], LabelOf(e), e.Relation))
                .OrderBy(e => e.From).ThenBy(e => e.To).ThenBy(e => e.Kind, StringComparer.Ordinal)
                .ToList(),
            candidates.Count - nodes.Count);
    }

    /// <summary>The names administrators know from the directory and from other graph tools; they are the same in every language.</summary>
    private static string LabelOf(AttackEdge edge) => edge.Kind switch
    {
        AttackEdgeKind.MemberOf => "MemberOf",
        AttackEdgeKind.Contains => "Contains",
        AttackEdgeKind.Delegation => edge.Relation.StartsWith("unconstrained", StringComparison.Ordinal) ? "Unconstrained" : "AllowedToDelegate",
        AttackEdgeKind.Credential => edge.Relation.StartsWith("DCSync", StringComparison.Ordinal) ? "DCSync" : "ReadGMSAPassword",
        _ => ControlLabel(edge.Relation)
    };

    /// <summary>The same name for a step of a written path, which has only the relation.</summary>
    internal static string LabelOf(string relation) => relation switch
    {
        PrivilegedAccess.AttackPathAnalysisCheck.RelMember => "MemberOf",
        PrivilegedAccess.AttackPathAnalysisCheck.RelContains => "Contains",
        PrivilegedAccess.AttackPathAnalysisCheck.RelUnconstrained => "Unconstrained",
        PrivilegedAccess.AttackPathAnalysisCheck.RelConstrainedToDc => "AllowedToDelegate",
        PrivilegedAccess.AttackPathAnalysisCheck.RelDcSync => "DCSync",
        PrivilegedAccess.AttackPathAnalysisCheck.RelGmsaReader => "ReadGMSAPassword",
        PrivilegedAccess.AttackPathAnalysisCheck.RelSysvolWrite => "WriteFolder",
        _ => ControlLabel(relation)
    };

    private static string ControlLabel(string relation)
    {
        if (relation.StartsWith("reset password", StringComparison.Ordinal))
        {
            return "ResetPassword";
        }

        if (relation.Contains("(member)", StringComparison.Ordinal) || relation.StartsWith("add itself", StringComparison.Ordinal))
        {
            return "AddMember";
        }

        if (relation.Contains("the owner", StringComparison.Ordinal))
        {
            return "Owns";
        }

        if (relation.Contains("GPO", StringComparison.Ordinal))
        {
            return "EditGPO";
        }

        var match = RightName().Match(relation);
        return !match.Success ? "Write"
            : match.Groups[1].Success ? match.Groups[1].Value
            : match.Groups[2].Success ? match.Groups[2].Value
            : "Write " + match.Groups[3].Value;
    }

    private static bool ReachesDomainController(IEnumerable<string> targets, IEnumerable<ComputerAccountInfo> computers)
    {
        var hosts = computers.Where(c => c.IsDomainController).SelectMany(c => new[] { c.Name, c.DnsHostName ?? string.Empty })
            .Where(n => n.Length > 0).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return targets.Any(t => AttackPathGraph.TargetsDomainController(t, hosts));
    }
}
