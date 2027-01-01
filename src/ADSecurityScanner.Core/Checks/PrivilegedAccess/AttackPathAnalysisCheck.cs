using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-1301 – attack path analysis. Builds a graph from group memberships, the ACLs of the Tier 0 objects and organizational units,
/// the permissions of the GPOs that reach the domain controllers, SYSVOL write access, replication rights, Kerberos delegation and the
/// readers of managed service account passwords, and reports every non-privileged principal that reaches control of the domain through
/// a chain of these relations. The single relations are findings of the ACL, GPO and delegation checks; this check chains them and shows
/// how many accounts can walk each path.
/// </summary>
public sealed class AttackPathAnalysisCheck : IHealthCheck
{
    public const string CheckId = "AD-1301";

    /// <summary>Paths written into the details; the findings JSON carries all of them.</summary>
    private const int MaxDetailPaths = 25;

    private static readonly string[] CoreTierZeroGroups =
    {
        "Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators", "Account Operators", "Backup Operators",
        "Server Operators", "Print Operators", "Domain Controllers", "Enterprise Domain Controllers", "Key Admins", "Enterprise Key Admins"
    };

    private static readonly string[] PrivilegedEditors =
    {
        "domain admins", "enterprise admins", "administrators", "system", "group policy creator owners", "creator owner", "enterprise domain controllers"
    };

    // relations of the graph; each is a fragment of templates-de.json so that a path line is translated piece by piece
    internal const string RelMember = "group membership";
    internal const string RelContains = "contains the object";
    internal const string RelTierZeroGroup = "group with control of the domain";
    internal const string RelDomainRoot = "domain object: control of the domain";
    internal const string RelAdminSdHolder = "AdminSDHolder: its ACL is copied to all protected accounts";
    internal const string RelDcOu = "contains the domain controllers";
    internal const string RelDcObject = "is a domain controller";
    internal const string RelPolicies = "holds all Group Policy objects";
    internal const string RelProtectedOu = "contains protected accounts";
    internal const string RelPki = "AD CS object: certificates for any account";
    internal const string RelAdfs = "AD FS key: tokens for any account";
    internal const string RelDcGpo = "applies to the domain controllers";
    internal const string RelSysvol = "SYSVOL: policies and scripts of the domain controllers";
    internal const string RelDcSync = "DCSync (replication rights on the domain)";
    internal const string RelUnconstrained = "unconstrained delegation: captures the TGT of a coerced domain controller";
    internal const string RelConstrainedToDc = "constrained delegation to a service of a domain controller";
    internal const string RelGmsaReader = "can read the managed password";
    internal const string RelGpoEdit = "can edit the GPO";
    internal const string RelSysvolWrite = "can write to the folder";

    public CheckDefinition Definition { get; } = new(
        Id: CheckId,
        Title: "Attack Paths From Non-Privileged Principals to Domain Takeover",
        Category: "Privileged Access",
        Description: "Chains group memberships, ACLs on critical objects and OUs, GPO and SYSVOL write access, replication rights, Kerberos delegation and managed password readers into a graph and reports every non-privileged principal that reaches control of the domain.",
        Severity: CheckSeverity.Critical)
    {
        CvssScore = 9.0m,
        CvssVector = "AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H",
        MitreAttackTechniques = new[] { "T1484", "T1098", "T1003.006", "T1558", "T1222.001" },
        ExtendedDescription = "Attackers do not look at single misconfigurations, they look for paths: a helpdesk group may reset the password of a service account, the service account may write an OU, the OU contains an administrator. Each step on its own looks like an ordinary delegation, together they hand over the domain. Attackers think in paths like this as a matter of course. This check builds the same kind of graph from the data ad-security-scanner collects anyway: memberships of users and groups, the ACLs of the domain object, AdminSDHolder, the Domain Controllers OU, the privileged groups, the domain controller objects, the Policies container, the AD CS objects and the organizational units, the edit rights on the GPOs that apply to domain controllers, write access to SYSVOL, replication rights (DCSync), unconstrained and constrained delegation and the readers of the passwords of privileged managed service accounts. A breadth-first search finds the shortest path from every non-privileged principal to control of the domain. Paths that start at a broad group such as Domain Users mean that every account of the domain, and so every phished user, can take over the domain.",
        DetectionGuidance = "Data used: memberOf of the users, member of the privileged groups, nTSecurityDescriptor of the critical objects and OUs, the GPO permissions and gPLink targets, the NTFS ACLs of SYSVOL, userAccountControl (TRUSTED_FOR_DELEGATION), msDS-AllowedToDelegateTo and msDS-GroupMSAMembership. Expected principals (SYSTEM, Administrators, Domain and Enterprise Admins, domain controllers) are not starting points. Paths that consist only of memberships in privileged groups are reported by the membership checks, not here.\n\nFor a full graph that also contains sessions and local administrator rights on member servers, collect and analyse the sessions and local administrators separately.",
        RiskAndImpact = "Every path is a way for an attacker who controls the entry principal, by phishing, a stolen password or a compromised workstation, to gain Domain Admin equivalent rights. A path from a broad group is reachable for every user of the domain.",
        ValidationSteps = "1. Open the findings JSON (findings[].data.attackPaths) and follow each step.\n2. Confirm each ACL step with (Get-Acl 'AD:<distinguished name>').Access or dsacls <distinguished name>.\n3. Confirm the result independently: shortest paths from the entry principal to Domain Admins.",
        MitigationGuidance = "1. Break each path at the last step before the domain takeover: remove the ACL entry, the GPO edit right, the replication right or the delegation that leads to the privileged object.\n2. Remove broad groups (Everyone, Authenticated Users, Domain Users) from every step first: these paths are open to every account.\n3. Move privileged accounts and computers into OUs that only domain administrators control.\n4. Repeat the analysis after every change and regularly, for example monthly, with an attack path analysis.",
        TierImpact = "Tier 0",
        AdditionalReferences = new[]
        {
            "https://learn.microsoft.com/security/privileged-access-workstations/privileged-access-access-model",
            "https://attack.mitre.org/techniques/T1484/"
        }
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var users = await adapter.GetUserAccountsAsync(cancellationToken);
        var computers = await adapter.GetComputerAccountsAsync(cancellationToken);
        var groups = await adapter.GetPrivilegedGroupsAsync(cancellationToken);
        var acls = await adapter.GetDirectoryAclsAsync(cancellationToken);
        var gpos = await adapter.GetGroupPolicyObjectsAsync(cancellationToken);
        var sysvol = await adapter.GetSysvolAclsAsync(cancellationToken);
        var managed = await adapter.GetManagedServiceAccountsAsync(cancellationToken);
        var domain = await adapter.GetDomainInfoAsync(cancellationToken);

        var result = new CheckResult(Definition)
        {
            Remediation = "Break every attack path at the last step before the domain takeover, starting with the paths that begin at broad groups, and move privileged accounts and domain controllers into OUs that only domain administrators control.",
            TechnicalBackground = "Single delegations that look harmless can be chained: control of an OU gives control of the accounts in it, control of an account gives its group memberships and rights. The analysis follows these chains up to control of the domain.",
            BestPracticeReference = "https://learn.microsoft.com/security/privileged-access-workstations/privileged-access-access-model"
        };

        if (groups.Count == 0 && acls.Count == 0)
        {
            return result.NoData("group membership or ACL data");
        }

        var kinds = await KindsAsync(adapter, users, computers, groups, acls, gpos, sysvol, managed, cancellationToken);
        var graph = Build(users, computers, groups, acls, gpos, sysvol, managed, domain, out var tierZeroPrincipals, kinds);
        var shortest = graph.ShortestPathsToTierZero();

        // entry principal: the first node of a path whose next step is an attack step and not a membership
        var entries = new Dictionary<string, (AttackNode Node, IReadOnlyList<AttackEdge> Path)>(StringComparer.OrdinalIgnoreCase);
        var exposed = new Dictionary<string, SortedSet<string>>(StringComparer.OrdinalIgnoreCase);
        var disabledUsers = users.Where(u => !u.Enabled).Select(u => AttackPathGraph.Plain(u.SamAccountName)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var enabledUsers = users.Where(u => u.Enabled).Select(u => AttackPathGraph.Plain(u.SamAccountName)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var node in graph.Nodes.Where(n => n.Kind is not (AttackNodeKind.Object or AttackNodeKind.TierZero)).OrderBy(n => n.Key, StringComparer.OrdinalIgnoreCase))
        {
            if (tierZeroPrincipals.Contains(node.Key) || !shortest.TryGetValue(node.Key, out var path) || path.All(e => e.Kind is AttackEdgeKind.MemberOf or AttackEdgeKind.TierZero))
            {
                continue;
            }

            if (node.Kind == AttackNodeKind.User && disabledUsers.Contains(node.Key))
            {
                continue;
            }

            var index = path.TakeWhile(e => e.Kind == AttackEdgeKind.MemberOf).Count();
            var entry = index == 0 ? node : path[index - 1].To;
            if (tierZeroPrincipals.Contains(entry.Key))
            {
                continue;
            }

            entries.TryAdd(entry.Key, (entry, path.Skip(index).ToList()));
            if (enabledUsers.Contains(node.Key))
            {
                if (!exposed.TryGetValue(entry.Key, out var set))
                {
                    exposed[entry.Key] = set = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
                }

                set.Add(node.Name);
            }
        }

        var paths = entries.Values
            .Select(e =>
            {
                var exposedCount = e.Node.Kind == AttackNodeKind.Broad ? enabledUsers.Count : exposed.TryGetValue(e.Node.Key, out var set) ? set.Count : 0;
                var sample = e.Node.Kind == AttackNodeKind.Broad ? Array.Empty<string>() : exposed.TryGetValue(e.Node.Key, out var s) ? s.Take(10).ToArray() : Array.Empty<string>();
                // the last edge only says why the object gives control of the domain; the path ends at that object
                var steps = e.Path.Where(step => step.Kind != AttackEdgeKind.TierZero).ToList();
                return new AttackPath(
                    e.Node.Name,
                    KindName(e.Node.Kind),
                    steps.Count,
                    steps.Select(step => new AttackPathStep(step.From.Name, KindName(step.From.Kind), step.Relation, step.To.Name, KindName(step.To.Kind))).ToList(),
                    exposedCount,
                    sample);
            })
            .OrderBy(p => p.EntryKind == "broad" ? 0 : 1)
            .ThenByDescending(p => p.ExposedUsers)
            .ThenBy(p => p.Length)
            .ThenBy(p => p.Entry, StringComparer.OrdinalIgnoreCase)
            .ToList();

        result.Data["attackPaths"] = paths;
        result.Data["controlGraph"] = ControlGraph.Of(graph, users, computers, tierZeroPrincipals, KindName);
        result.Data["graph"] = new { nodes = graph.NodeCount, edges = graph.EdgeCount, tierZeroPrincipals = tierZeroPrincipals.Count };

        if (paths.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = $"No non-privileged principal reaches control of the domain through the analysed relations ({graph.NodeCount} nodes, {graph.EdgeCount} edges).";
            return result;
        }

        foreach (var path in paths.Take(MaxDetailPaths))
        {
            result.AddFindingDetail(Format(path));
        }

        if (paths.Count > MaxDetailPaths)
        {
            result.AddFindingDetail($"... {paths.Count - MaxDetailPaths} additional entries truncated");
        }

        var broad = paths.Count(p => p.EntryKind == "broad");
        result.AffectedCount = paths.Count;
        result.Outcome = CheckOutcome.Fail;
        result.RiskScore = CheckHelpers.CvssRisk(Definition, 90);
        static string Step(AttackPathStep step) => step.Relation.Contains(" (", StringComparison.Ordinal) ? step.Relation[..step.Relation.IndexOf(" (", StringComparison.Ordinal)] : step.Relation;
        result.Summary = (paths.Count, broad) switch
        {
            (1, 1) => "1 attack path leads to control of the domain; it starts from a broad group that every account belongs to.",
            (1, _) when paths[0].Steps.Count == 1 => $"1 attack path leads from a non-privileged principal to control of the domain (entry: {paths[0].Entry}, step: {Step(paths[0].Steps[0])}).",
            (1, _) => $"1 attack path leads from a non-privileged principal to control of the domain (entry: {paths[0].Entry}, steps: {string.Join(" → ", paths[0].Steps.Select(Step))}).",
            (_, 0) => $"{paths.Count} attack paths lead from non-privileged principals to control of the domain.",
            (_, 1) => $"{paths.Count} attack paths lead to control of the domain, 1 of them from a broad group that every account belongs to.",
            _ => $"{paths.Count} attack paths lead to control of the domain, {broad} of them from broad groups that every account belongs to."
        };
        return result;
    }

    private static string Format(AttackPath path)
    {
        var who = path.EntryKind switch
        {
            "broad" => "every account of the domain",
            "group" => path.ExposedUsers switch
            {
                0 => "group",
                1 => "group, 1 user through membership",
                _ => $"group, {path.ExposedUsers} users through membership"
            },
            "user" => "user",
            "computer" => "computer",
            _ => "principal"
        };
        var chain = string.Join(" → ", path.Steps.Select(s => $"{s.Relation} → {s.To}"));
        return $"{path.Entry} ({who}): {chain}";
    }

    private static string KindName(AttackNodeKind kind) => kind switch
    {
        AttackNodeKind.Broad => "broad",
        AttackNodeKind.User => "user",
        AttackNodeKind.Group => "group",
        AttackNodeKind.Computer => "computer",
        AttackNodeKind.Object => "object",
        AttackNodeKind.TierZero => "tier0",
        _ => "principal"
    };

    /// <summary>User, group or computer for every principal by plain name: from the collected objects, and for the rest from a lookup of its SID.</summary>
    private static async Task<IReadOnlyDictionary<string, AttackNodeKind>> KindsAsync(
        IActiveDirectoryAdapter adapter,
        IReadOnlyCollection<UserAccountInfo> users,
        IReadOnlyCollection<ComputerAccountInfo> computers,
        IReadOnlyCollection<PrivilegedGroupInfo> groups,
        IReadOnlyCollection<DirectoryObjectAcl> acls,
        IReadOnlyCollection<GroupPolicyObject> gpos,
        IReadOnlyCollection<FileSystemAclInfo> sysvol,
        ManagedServiceAccountScan managed,
        CancellationToken cancellationToken)
    {
        var kinds = new Dictionary<string, AttackNodeKind>(StringComparer.OrdinalIgnoreCase);
        void Add(IEnumerable<string> names, AttackNodeKind kind)
        {
            foreach (var name in names)
            {
                kinds.TryAdd(AttackPathGraph.Plain(name), kind);
            }
        }

        Add(users.Select(u => u.SamAccountName).Concat(managed.Accounts.Select(a => a.Name)).Concat(groups.SelectMany(g => g.EffectiveUsers).Select(u => u.SamAccountName)), AttackNodeKind.User);
        Add(computers.Select(c => c.Name).Concat(groups.SelectMany(g => g.ComputerMembers)), AttackNodeKind.Computer);
        Add(groups.SelectMany(g => g.NestedGroups.Append(g.Name)).Concat(users.SelectMany(u => u.GroupMembership).Select(CheckHelpers.GroupName)), AttackNodeKind.Group);

        // the other direct members are users; a member of another domain has only its SID as the name
        Add(groups.SelectMany(g => g.DirectMembers).Where(m => !m.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase)), AttackNodeKind.User);

        var open = acls.SelectMany(a => a.Entries).Select(e => (Name: e.Principal, Sid: e.PrincipalSid))
            .Concat(acls.Select(a => (Name: a.OwnerName, Sid: a.OwnerSid)))
            .Concat(gpos.SelectMany(g => g.DirectoryPermissions.Concat(g.SysvolPermissions)).Select(e => (Name: e.Principal, Sid: e.PrincipalSid)))
            .Concat(sysvol.SelectMany(f => f.Entries).Select(e => (Name: e.Principal, Sid: e.PrincipalSid)))
            .Concat(managed.Accounts.SelectMany(a => a.PasswordReaders).Select(r => (r.Name, r.Sid)))
            .Where(p => !string.IsNullOrWhiteSpace(p.Sid) && !kinds.ContainsKey(AttackPathGraph.Plain(string.IsNullOrWhiteSpace(p.Name) ? p.Sid : p.Name)))
            .DistinctBy(p => p.Sid, StringComparer.OrdinalIgnoreCase)
            .ToList();
        var resolved = open.Count == 0 ? new Dictionary<string, PrincipalKind>() : await adapter.GetPrincipalKindsAsync(open.Select(p => p.Sid).ToList(), cancellationToken);
        foreach (var principal in open)
        {
            if (resolved.TryGetValue(principal.Sid, out var kind))
            {
                Add(new[] { string.IsNullOrWhiteSpace(principal.Name) ? principal.Sid : principal.Name }, kind switch
                {
                    PrincipalKind.User => AttackNodeKind.User,
                    PrincipalKind.Computer => AttackNodeKind.Computer,
                    _ => AttackNodeKind.Group
                });
            }
        }

        return kinds;
    }

    internal static AttackPathGraph Build(
        IReadOnlyCollection<UserAccountInfo> users,
        IReadOnlyCollection<ComputerAccountInfo> computers,
        IReadOnlyCollection<PrivilegedGroupInfo> groups,
        IReadOnlyCollection<DirectoryObjectAcl> acls,
        IReadOnlyCollection<GroupPolicyObject> gpos,
        IReadOnlyCollection<FileSystemAclInfo> sysvol,
        ManagedServiceAccountScan managed,
        DomainInfo domain,
        out HashSet<string> tierZeroPrincipals,
        IReadOnlyDictionary<string, AttackNodeKind>? kinds = null)
    {
        var graph = new AttackPathGraph(kinds);
        var knownDomains = AclAnalysis.KnownDomains(domain);

        // ---- Tier 0 groups and their members
        var tierZeroGroups = CoreTierZeroGroups
            .Concat(groups.Where(g => !g.IsInformational).Select(g => g.Name))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        tierZeroPrincipals = new HashSet<string>(tierZeroGroups, StringComparer.OrdinalIgnoreCase);
        foreach (var name in tierZeroGroups.OrderBy(n => n, StringComparer.OrdinalIgnoreCase))
        {
            graph.Add(graph.Principal(name, AttackNodeKind.Group), graph.TierZero, AttackEdgeKind.TierZero, RelTierZeroGroup);
        }

        foreach (var group in groups)
        {
            var target = graph.Principal(group.Name, AttackNodeKind.Group);
            foreach (var nested in group.NestedGroups)
            {
                graph.Add(graph.Principal(nested, AttackNodeKind.Group), target, AttackEdgeKind.MemberOf, RelMember);
            }

            foreach (var member in group.DirectMembers.Except(group.NestedGroups, StringComparer.OrdinalIgnoreCase))
            {
                graph.Add(graph.Principal(member), target, AttackEdgeKind.MemberOf, RelMember);
            }

            foreach (var computer in group.ComputerMembers)
            {
                graph.Add(graph.Principal(computer.TrimEnd('$'), AttackNodeKind.Computer), target, AttackEdgeKind.MemberOf, RelMember);
            }

            if (!group.IsInformational && tierZeroGroups.Contains(group.Name))
            {
                tierZeroPrincipals.UnionWith(group.DirectMembers.Select(AttackPathGraph.Plain));
                tierZeroPrincipals.UnionWith(group.NestedGroups.Select(AttackPathGraph.Plain));
                tierZeroPrincipals.UnionWith(group.EffectiveUsers.Select(u => AttackPathGraph.Plain(u.SamAccountName)));
                tierZeroPrincipals.UnionWith(group.ComputerMembers.Select(c => AttackPathGraph.Plain(c).TrimEnd('$')));
            }
        }

        foreach (var broad in new[] { "Everyone", "Authenticated Users", "Domain Users", "Domain Computers", "Users" })
        {
            graph.Principal(broad, AttackNodeKind.Broad);
        }

        foreach (var user in users)
        {
            var node = graph.Principal(user.SamAccountName, AttackNodeKind.User);
            foreach (var group in user.GroupMembership)
            {
                graph.Add(node, graph.Principal(CheckHelpers.GroupName(group), AttackNodeKind.Group), AttackEdgeKind.MemberOf, RelMember);
            }

            if (user.GroupMembership.Any(g => tierZeroGroups.Contains(CheckHelpers.GroupName(g))))
            {
                tierZeroPrincipals.Add(node.Key);
            }
        }

        foreach (var computer in computers.Where(c => c.IsDomainController))
        {
            var node = graph.Principal(computer.Name, AttackNodeKind.Computer);
            tierZeroPrincipals.Add(node.Key);
            graph.Add(node, graph.TierZero, AttackEdgeKind.TierZero, RelDcObject);
        }

        // ---- ACLs of the critical objects and OUs
        var accountsByDn = users.Where(u => !string.IsNullOrWhiteSpace(u.DistinguishedName))
            .Select(u => (Dn: u.DistinguishedName!, Node: graph.Principal(u.SamAccountName, AttackNodeKind.User)))
            .Concat(computers.Where(c => !string.IsNullOrWhiteSpace(c.DistinguishedName))
                .Select(c => (Dn: c.DistinguishedName!, Node: graph.Principal(c.Name, AttackNodeKind.Computer))))
            .ToList();

        foreach (var acl in acls.OrderBy(a => a.DistinguishedName, StringComparer.OrdinalIgnoreCase))
        {
            var target = TargetOf(graph, acl, accountsByDn);
            if (target is null)
            {
                continue;
            }

            var includeChildren = acl.Kind is DirectoryAclKind.OrganizationalUnit or DirectoryAclKind.DomainControllersOu or DirectoryAclKind.DomainRoot;
            foreach (var finding in AclAnalysis.FindExcessiveControl(acl, includeChildren, knownDomains))
            {
                var from = finding.Class == PrincipalClass.Broad ? graph.Principal(finding.Principal, AttackNodeKind.Broad) : graph.Principal(finding.Principal);
                graph.Add(from, target, AttackEdgeKind.Control, finding.Reason);
            }

            if (acl.Kind == DirectoryAclKind.DomainRoot)
            {
                foreach (var principal in acl.Entries
                             .Where(AclAnalysis.GrantsReplication)
                             .GroupBy(e => e.PrincipalSid, StringComparer.OrdinalIgnoreCase)
                             .Where(g => AclAnalysis.Classify(g.Key, acl.Kind, knownDomains) != PrincipalClass.Expected)
                             .Where(g => g.Any(e => e.ObjectType is null || AclAnalysis.HasFullControl(e.Rights) || e.ObjectType == AclAnalysis.ReplicationGetChangesAll)))
                {
                    var entry = principal.First();
                    var from = AclAnalysis.Classify(principal.Key, acl.Kind, knownDomains) == PrincipalClass.Broad
                        ? graph.Principal(entry.Principal, AttackNodeKind.Broad)
                        : graph.Principal(string.IsNullOrWhiteSpace(entry.Principal) ? entry.PrincipalSid : entry.Principal);
                    graph.Add(from, target, AttackEdgeKind.Credential, RelDcSync);
                }
            }
        }

        // ---- GPOs that apply to the domain controllers and SYSVOL
        foreach (var gpo in gpos.OrderBy(g => g.Name, StringComparer.OrdinalIgnoreCase))
        {
            var reachesDcs = gpo.IsTierZero || gpo.LinkedTargets.Any(t =>
                t.Contains("OU=Domain Controllers", StringComparison.OrdinalIgnoreCase)
                || (t.StartsWith("DC=", StringComparison.OrdinalIgnoreCase) && !t.Contains("OU=", StringComparison.OrdinalIgnoreCase)));
            if (!reachesDcs)
            {
                continue;
            }

            var node = graph.Object("gpo:" + gpo.Id, "GPO " + gpo.Name);
            graph.Add(node, graph.TierZero, AttackEdgeKind.TierZero, RelDcGpo);
            foreach (var entry in gpo.DirectoryPermissions.Concat(gpo.SysvolPermissions).Where(e => e.HasWriteAccess))
            {
                var plain = AttackPathGraph.Plain(entry.Principal);
                if (string.IsNullOrWhiteSpace(plain) || PrivilegedEditors.Contains(plain, StringComparer.OrdinalIgnoreCase)
                    || (!string.IsNullOrWhiteSpace(entry.PrincipalSid) && AclAnalysis.Classify(entry.PrincipalSid, DirectoryAclKind.GroupPolicyContainer, knownDomains) == PrincipalClass.Expected))
                {
                    continue;
                }

                var from = PolicyAccounts.IsBroad(entry.Principal) ? graph.Principal(entry.Principal, AttackNodeKind.Broad) : graph.Principal(entry.Principal);
                graph.Add(from, node, AttackEdgeKind.Control, RelGpoEdit);
            }
        }

        foreach (var folder in sysvol)
        {
            var node = graph.Object("sysvol:" + folder.Path, folder.Path);
            graph.Add(node, graph.TierZero, AttackEdgeKind.TierZero, RelSysvol);
            foreach (var entry in folder.Entries.Where(e => e.IsAllow && e.CanWrite))
            {
                var plain = AttackPathGraph.Plain(entry.Principal);
                var expected = string.IsNullOrWhiteSpace(entry.PrincipalSid)
                    ? PrivilegedEditors.Contains(plain, StringComparer.OrdinalIgnoreCase)
                    : AclAnalysis.ClassifyForSysvol(entry.PrincipalSid) == PrincipalClass.Expected;
                if (expected || string.IsNullOrWhiteSpace(plain))
                {
                    continue;
                }

                var broad = !string.IsNullOrWhiteSpace(entry.PrincipalSid) ? AclAnalysis.ClassifyForSysvol(entry.PrincipalSid) == PrincipalClass.Broad : PolicyAccounts.IsBroad(entry.Principal);
                graph.Add(broad ? graph.Principal(entry.Principal, AttackNodeKind.Broad) : graph.Principal(entry.Principal), node, AttackEdgeKind.Control, RelSysvolWrite);
            }
        }

        // ---- Kerberos delegation
        var controllers = computers.Where(c => c.IsDomainController)
            .Select(c => (Node: graph.Principal(c.Name, AttackNodeKind.Computer), Hosts: new[] { c.Name, c.DnsHostName ?? string.Empty }.Where(n => !string.IsNullOrWhiteSpace(n)).ToHashSet(StringComparer.OrdinalIgnoreCase)))
            .ToList();
        void Delegation(AttackNode node, bool unconstrained, IReadOnlyCollection<string> targets)
        {
            if (unconstrained)
            {
                graph.Add(node, graph.Principal("Domain Controllers", AttackNodeKind.Group), AttackEdgeKind.Delegation, RelUnconstrained);
            }

            foreach (var controller in controllers.Where(c => targets.Any(t => AttackPathGraph.TargetsDomainController(t, c.Hosts))))
            {
                graph.Add(node, controller.Node, AttackEdgeKind.Delegation, RelConstrainedToDc);
            }
        }

        foreach (var computer in computers.Where(c => c.Enabled && !c.IsDomainController))
        {
            Delegation(graph.Principal(computer.Name, AttackNodeKind.Computer), computer.TrustedForDelegation, computer.DelegationTargets);
        }

        foreach (var user in users.Where(u => u.Enabled))
        {
            Delegation(graph.Principal(user.SamAccountName, AttackNodeKind.User), user.TrustedForDelegation, user.DelegationTargets);
        }

        // ---- readers of the passwords of privileged managed service accounts
        foreach (var account in managed.Accounts.Where(a => a.Enabled && a.PrivilegedGroups.Count > 0))
        {
            var node = graph.Principal(account.Name.TrimEnd('$'), AttackNodeKind.User);
            foreach (var group in account.PrivilegedGroups)
            {
                graph.Add(node, graph.Principal(group, AttackNodeKind.Group), AttackEdgeKind.MemberOf, RelMember);
            }

            tierZeroPrincipals.Add(node.Key);
            foreach (var reader in account.PasswordReaders.Where(r => string.IsNullOrWhiteSpace(r.Sid) || AclAnalysis.Classify(r.Sid, null, knownDomains) != PrincipalClass.Expected))
            {
                var broad = !string.IsNullOrWhiteSpace(reader.Sid) && AclAnalysis.Classify(reader.Sid, null, knownDomains) == PrincipalClass.Broad;
                graph.Add(broad ? graph.Principal(reader.Name, AttackNodeKind.Broad) : graph.Principal(reader.Name), node, AttackEdgeKind.Credential, RelGmsaReader);
            }
        }

        // an OU with protected accounts leads on to these accounts; only when none of them is known it is the end of the path itself
        var reached = graph.ShortestPathsToTierZero();
        foreach (var ou in acls.Where(a => a.Kind == DirectoryAclKind.OrganizationalUnit && a.ContainsProtectedObjects)
                     .Select(a => graph.Object(a.DistinguishedName, CheckHelpers.ShortDn(a.DistinguishedName))).Where(n => !reached.ContainsKey(n.Key)))
        {
            graph.Add(ou, graph.TierZero, AttackEdgeKind.TierZero, RelProtectedOu);
        }

        return graph;
    }

    /// <summary>The node an ACL protects, with its edge into Tier 0 or to the accounts it contains; <c>null</c> for objects without a path to Tier 0.</summary>
    private static AttackNode? TargetOf(AttackPathGraph graph, DirectoryObjectAcl acl, IReadOnlyList<(string Dn, AttackNode Node)> accounts)
    {
        var dn = acl.DistinguishedName;
        var shortName = CheckHelpers.ShortDn(dn);
        AttackNode node;
        switch (acl.Kind)
        {
            case DirectoryAclKind.PrivilegedGroup:
                return graph.Principal(CheckHelpers.GroupName(dn), AttackNodeKind.Group);
            case DirectoryAclKind.DomainRoot:
                node = graph.Object(dn, shortName);
                graph.Add(node, graph.TierZero, AttackEdgeKind.TierZero, RelDomainRoot);
                return node;
            case DirectoryAclKind.AdminSdHolder:
                node = graph.Object(dn, shortName);
                graph.Add(node, graph.TierZero, AttackEdgeKind.TierZero, RelAdminSdHolder);
                return node;
            case DirectoryAclKind.DomainControllersOu:
                node = graph.Object(dn, shortName);
                graph.Add(node, graph.TierZero, AttackEdgeKind.TierZero, RelDcOu);
                return node;
            case DirectoryAclKind.DomainControllerObject:
                node = graph.Principal(CheckHelpers.GroupName(dn), AttackNodeKind.Computer);
                graph.Add(node, graph.TierZero, AttackEdgeKind.TierZero, RelDcObject);
                return node;
            case DirectoryAclKind.GroupPolicyContainer:
                node = graph.Object(dn, shortName);
                graph.Add(node, graph.TierZero, AttackEdgeKind.TierZero, RelPolicies);
                return node;
            case DirectoryAclKind.CertificateTemplate or DirectoryAclKind.PublicKeyInfrastructure:
                node = graph.Object(dn, shortName);
                graph.Add(node, graph.TierZero, AttackEdgeKind.TierZero, RelPki);
                return node;
            case DirectoryAclKind.FederationKey:
                node = graph.Object(dn, shortName);
                graph.Add(node, graph.TierZero, AttackEdgeKind.TierZero, RelAdfs);
                return node;
            case DirectoryAclKind.OrganizationalUnit:
                node = graph.Object(dn, shortName);
                foreach (var account in accounts.Where(a => a.Dn.EndsWith("," + dn, StringComparison.OrdinalIgnoreCase)))
                {
                    graph.Add(node, account.Node, AttackEdgeKind.Contains, RelContains);
                }

                return node;
            default:
                return null;
        }
    }
}
