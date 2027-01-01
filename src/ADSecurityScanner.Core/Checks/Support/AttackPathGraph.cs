namespace ADSecurityScanner.Core.Checks.Support;

/// <summary>Kind of a node of the attack path graph.</summary>
internal enum AttackNodeKind
{
    /// <summary>Everyone, Authenticated Users, Domain Users, Domain Computers: every account of the domain.</summary>
    Broad,
    User,
    Group,
    Computer,

    /// <summary>A principal of an ACL that could not be resolved (deleted account, unreachable domain).</summary>
    Principal,

    /// <summary>A directory object, GPO or SYSVOL folder that is a step on the way.</summary>
    Object,

    /// <summary>Control over the domain. Only used to compute the paths: what is shown ends at the object before it (Domain Admins, the domain root, a DC).</summary>
    TierZero
}

/// <summary>Kind of an edge: membership is not an attack step of its own, every other relation is.</summary>
internal enum AttackEdgeKind
{
    MemberOf,
    Control,
    Contains,
    Credential,
    Delegation,
    TierZero
}

internal sealed record AttackNode(string Key, string Name, AttackNodeKind Kind);

internal sealed record AttackEdge(AttackNode From, AttackNode To, AttackEdgeKind Kind, string Relation);

/// <summary>One step of a path as written into the findings JSON.</summary>
public sealed record AttackPathStep(string From, string FromKind, string Relation, string To, string ToKind);

/// <summary>
/// An attack path from an entry principal to Tier 0. <see cref="ExposedUsers"/> counts the enabled user accounts that reach the entry
/// principal through group membership (for a broad entry: every user).
/// </summary>
public sealed record AttackPath(
    string Entry,
    string EntryKind,
    int Length,
    IReadOnlyList<AttackPathStep> Steps,
    int ExposedUsers,
    IReadOnlyList<string> ExposedUserSample)
{
    /// <summary>The texts of the path as a finding; the exporter writes them in the language of the file.</summary>
    public string? Title { get; init; }

    public string? Summary { get; init; }

    public string? Recommendation { get; init; }

    public string? Risk { get; init; }

    public string? Mitigation { get; init; }
}

/// <summary>
/// Directed graph of "who controls what" built from the collected directory data. A path from a principal to the
/// <see cref="AttackNodeKind.TierZero"/> node is a chain of permissions, memberships, delegations and credentials that ends in control
/// over the domain. Node keys are case-insensitive account names without the domain part.
/// </summary>
internal sealed class AttackPathGraph
{
    public const string TierZeroKey = "<tier0>";

    private readonly Dictionary<string, AttackNode> _nodes = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, List<AttackEdge>> _outgoing = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _edgeKeys = new(StringComparer.OrdinalIgnoreCase);

    private readonly IReadOnlyDictionary<string, AttackNodeKind> _kinds;

    /// <param name="kinds">What the principals are, by plain name: a permission entry has only a name.</param>
    public AttackPathGraph(IReadOnlyDictionary<string, AttackNodeKind>? kinds = null)
    {
        _kinds = kinds ?? new Dictionary<string, AttackNodeKind>();
        TierZero = Node(TierZeroKey, "Tier 0 (control of the domain)", AttackNodeKind.TierZero);
    }

    public AttackNode TierZero { get; }

    public int NodeCount => _nodes.Count;

    public int EdgeCount => _edgeKeys.Count;

    public IEnumerable<AttackNode> Nodes => _nodes.Values;

    public IEnumerable<AttackEdge> Edges => _outgoing.Values.SelectMany(e => e);

    /// <summary>The account name without the domain part and the <c>$</c> of a computer: <c>LAB\SRV01$</c> → <c>SRV01</c>.</summary>
    public static string Plain(string name) => name[(name.LastIndexOf('\\') + 1)..].Trim().TrimEnd('$');

    /// <summary>Returns the node with the key, creating it when it does not exist; a more specific kind replaces <see cref="AttackNodeKind.Principal"/>.</summary>
    public AttackNode Node(string key, string name, AttackNodeKind kind)
    {
        if (_nodes.TryGetValue(key, out var existing))
        {
            // a broad group (Domain Users) may first appear as an ordinary group through the memberships of the users
            if ((existing.Kind == AttackNodeKind.Principal && kind is not AttackNodeKind.Principal)
                || (kind == AttackNodeKind.Broad && existing.Kind is AttackNodeKind.Group or AttackNodeKind.Principal))
            {
                var upgraded = existing with { Kind = kind };
                _nodes[key] = upgraded;
                return upgraded;
            }

            return existing;
        }

        var node = new AttackNode(key, name, kind == AttackNodeKind.Principal && _kinds.TryGetValue(key, out var known) ? known : kind);
        _nodes[key] = node;
        return node;
    }

    public AttackNode Principal(string name, AttackNodeKind kind = AttackNodeKind.Principal) => Node(Plain(name), Plain(name), kind);

    public AttackNode Object(string key, string name) => Node("obj:" + key, name, AttackNodeKind.Object);

    public void Add(AttackNode from, AttackNode to, AttackEdgeKind kind, string relation)
    {
        if (string.Equals(from.Key, to.Key, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        if (!_edgeKeys.Add($"{from.Key}\u0001{to.Key}\u0001{kind}"))
        {
            return;
        }

        if (!_outgoing.TryGetValue(from.Key, out var list))
        {
            _outgoing[from.Key] = list = new List<AttackEdge>();
        }

        list.Add(new AttackEdge(from, to, kind, relation));
    }

    /// <summary>
    /// Shortest path (fewest edges) from every node to Tier 0, computed by a breadth-first search on the reversed graph. Edges are
    /// visited in a fixed order, so the result is deterministic.
    /// </summary>
    public IReadOnlyDictionary<string, IReadOnlyList<AttackEdge>> ShortestPathsToTierZero()
    {
        var incoming = new Dictionary<string, List<AttackEdge>>(StringComparer.OrdinalIgnoreCase);
        foreach (var edge in _outgoing.Values.SelectMany(e => e)
                     .OrderBy(e => e.From.Key, StringComparer.OrdinalIgnoreCase)
                     .ThenBy(e => e.To.Key, StringComparer.OrdinalIgnoreCase)
                     .ThenBy(e => e.Kind))
        {
            if (!incoming.TryGetValue(edge.To.Key, out var list))
            {
                incoming[edge.To.Key] = list = new List<AttackEdge>();
            }

            list.Add(edge);
        }

        // next[x] = the first edge of the shortest path from x to Tier 0
        var next = new Dictionary<string, AttackEdge>(StringComparer.OrdinalIgnoreCase);
        var queue = new Queue<string>();
        queue.Enqueue(TierZeroKey);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { TierZeroKey };
        while (queue.Count > 0)
        {
            var current = queue.Dequeue();
            if (!incoming.TryGetValue(current, out var edges))
            {
                continue;
            }

            foreach (var edge in edges)
            {
                if (seen.Add(edge.From.Key))
                {
                    next[edge.From.Key] = edge;
                    queue.Enqueue(edge.From.Key);
                }
            }
        }

        var paths = new Dictionary<string, IReadOnlyList<AttackEdge>>(StringComparer.OrdinalIgnoreCase);
        foreach (var start in next.Keys)
        {
            var path = new List<AttackEdge>();
            var key = start;
            while (next.TryGetValue(key, out var edge))
            {
                path.Add(edge);
                key = edge.To.Key;
            }

            paths[start] = path;
        }

        return paths;
    }

    /// <summary><c>true</c> when a delegation target (<c>service/host[:port][/name]</c>) names a domain controller.</summary>
    public static bool TargetsDomainController(string target, IReadOnlySet<string> dcHosts)
    {
        var parts = target.Split('/');
        if (parts.Length < 2)
        {
            return false;
        }

        var host = parts[1].Split(':')[0];
        return dcHosts.Contains(host) || dcHosts.Contains(host.Split('.')[0]);
    }
}
