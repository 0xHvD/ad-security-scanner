using ADSecurityScanner.Core.Checks.AccountSecurity;
using ADSecurityScanner.Core.Checks.PrivilegedAccess;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>Fine-grained password policies, separation of administrative accounts and attack paths: AD-0204, AD-0321 and AD-1301.</summary>
public class AccountAndAttackPathCheckTests
{
    private const string DomainSid = "S-1-5-21-1-2-3";
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;
    private static readonly AssessmentContext Context = AssessmentContext.FromCommandLine(new[] { "--simulate" });

    private static UserAccountInfo User(string name, params string[] groups) =>
        new(name, true, false, false, false, Now.AddDays(-1), groups) { DistinguishedName = $"CN={name},OU=Staff,DC=lab,DC=local" };

    private sealed class Adapter : ForwardingAdapter
    {
        public PasswordPolicyInfo Domain { get; init; } = new(12, 24, TimeSpan.FromDays(365), TimeSpan.FromDays(1), true, false);
        public IReadOnlyCollection<FinePasswordPolicyInfo> Policies { get; init; } = Array.Empty<FinePasswordPolicyInfo>();
        public IReadOnlyCollection<UserAccountInfo> Users { get; init; } = Array.Empty<UserAccountInfo>();
        public IReadOnlyCollection<ComputerAccountInfo> Computers { get; init; } = Array.Empty<ComputerAccountInfo>();
        public IReadOnlyCollection<PrivilegedGroupInfo> Groups { get; init; } = Array.Empty<PrivilegedGroupInfo>();
        public IReadOnlyCollection<DirectoryObjectAcl> Acls { get; init; } = Array.Empty<DirectoryObjectAcl>();

        public override Task<PasswordPolicyInfo> GetPasswordPolicyAsync(CancellationToken cancellationToken = default) => Task.FromResult(Domain);
        public override Task<IReadOnlyCollection<FinePasswordPolicyInfo>> GetFineGrainedPasswordPoliciesAsync(CancellationToken cancellationToken = default) => Task.FromResult(Policies);
        public override Task<IReadOnlyCollection<UserAccountInfo>> GetUserAccountsAsync(CancellationToken cancellationToken = default) => Task.FromResult(Users);
        public override Task<IReadOnlyCollection<ComputerAccountInfo>> GetComputerAccountsAsync(CancellationToken cancellationToken = default) => Task.FromResult(Computers);
        public override Task<IReadOnlyCollection<PrivilegedGroupInfo>> GetPrivilegedGroupsAsync(CancellationToken cancellationToken = default) => Task.FromResult(Groups);
        public override Task<IReadOnlyCollection<DirectoryObjectAcl>> GetDirectoryAclsAsync(CancellationToken cancellationToken = default) => Task.FromResult(Acls);
        public override Task<IReadOnlyCollection<GroupPolicyObject>> GetGroupPolicyObjectsAsync(CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyCollection<GroupPolicyObject>>(Array.Empty<GroupPolicyObject>());
        public override Task<IReadOnlyCollection<FileSystemAclInfo>> GetSysvolAclsAsync(CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyCollection<FileSystemAclInfo>>(Array.Empty<FileSystemAclInfo>());
        public override Task<ManagedServiceAccountScan> GetManagedServiceAccountsAsync(CancellationToken cancellationToken = default) => Task.FromResult(new ManagedServiceAccountScan());
        public override Task<DomainInfo> GetDomainInfoAsync(CancellationToken cancellationToken = default) => Task.FromResult(new DomainInfo());
    }

    // ---- AD-0204

    [Fact]
    public async Task A_weaker_policy_for_a_privileged_group_fails()
    {
        var result = await new FineGrainedPasswordPolicyCheck().ExecuteAsync(Context, new Adapter
        {
            Policies = new[] { new FinePasswordPolicyInfo { Name = "PSO-Admins", Precedence = 1, MinimumPasswordLength = 10, ComplexityEnabled = true, PasswordHistory = 24, AppliesTo = new[] { "Domain Admins" } } }
        });

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.Contains("minimum length 10 instead of 12") && d.Contains("including the privileged Domain Admins"));
    }

    [Fact]
    public async Task A_weaker_policy_for_ordinary_users_warns_and_a_stricter_one_passes()
    {
        var weaker = await new FineGrainedPasswordPolicyCheck().ExecuteAsync(Context, new Adapter
        {
            Policies = new[] { new FinePasswordPolicyInfo { Name = "PSO-Kiosk", Precedence = 5, MinimumPasswordLength = 10, ComplexityEnabled = false, PasswordHistory = 24, AppliesTo = new[] { "Kiosk Users" } } }
        });
        var stricter = await new FineGrainedPasswordPolicyCheck().ExecuteAsync(Context, new Adapter
        {
            Policies = new[] { new FinePasswordPolicyInfo { Name = "PSO-Admins", Precedence = 1, MinimumPasswordLength = 16, ComplexityEnabled = true, PasswordHistory = 24, AppliesTo = new[] { "Domain Admins" } } }
        });

        Assert.Equal(CheckOutcome.Warning, weaker.Outcome);
        Assert.Contains(weaker.FindingDetails, d => d.Contains("complexity disabled"));
        Assert.Equal(CheckOutcome.Pass, stricter.Outcome);
    }

    [Fact]
    public async Task A_policy_without_targets_and_a_shared_precedence_are_warnings()
    {
        var result = await new FineGrainedPasswordPolicyCheck().ExecuteAsync(Context, new Adapter
        {
            Policies = new[]
            {
                new FinePasswordPolicyInfo { Name = "PSO-A", Precedence = 3, MinimumPasswordLength = 16, ComplexityEnabled = true, PasswordHistory = 24, AppliesTo = new[] { "Domain Admins" } },
                new FinePasswordPolicyInfo { Name = "PSO-B", Precedence = 3, MinimumPasswordLength = 16, ComplexityEnabled = true, PasswordHistory = 24 }
            }
        });

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("PSO-B: applies to no user or group"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("Precedence 3 is shared by PSO-A, PSO-B"));
    }

    [Fact]
    public async Task Without_fine_grained_policies_the_check_cannot_tell_none_from_not_readable()
    {
        var result = await new FineGrainedPasswordPolicyCheck().ExecuteAsync(Context, new Adapter());
        Assert.Equal(CheckOutcome.NotApplicable, result.Outcome);
        Assert.Contains("Password Settings Container", result.Summary);
    }

    // ---- AD-0321

    [Fact]
    public async Task A_privileged_account_with_a_mailbox_fails()
    {
        var result = await new AdministrativeAccountSeparationCheck().ExecuteAsync(Context, new Adapter
        {
            Users = new[] { User("jdoe", "Domain Admins") with { HasMailbox = true, Mail = "jdoe@lab.local" }, User("adm-mmuster", "Domain Admins") with { DistinguishedName = "CN=adm-mmuster,OU=Admins,DC=lab,DC=local" } }
        });

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains("jdoe: privileged account with a mailbox", result.FindingDetails);
        Assert.Equal(1, result.Data["withMailbox"]);
    }

    [Fact]
    public async Task Privileged_accounts_next_to_standard_accounts_are_a_warning_and_a_separate_ou_passes()
    {
        var shared = await new AdministrativeAccountSeparationCheck().ExecuteAsync(Context, new Adapter
        {
            Users = new[] { User("jdoe", "Domain Admins"), User("alice", "Domain Users") }
        });
        var separate = await new AdministrativeAccountSeparationCheck().ExecuteAsync(Context, new Adapter
        {
            Users = new[] { User("adm-alice", "Domain Admins") with { DistinguishedName = "CN=adm-alice,OU=Tier0,DC=lab,DC=local" }, User("alice", "Domain Users") }
        });

        Assert.Equal(CheckOutcome.Warning, shared.Outcome);
        Assert.Contains(shared.FindingDetails, d => d.StartsWith("OU=Staff: 1 privileged account (jdoe)"));
        Assert.Equal(CheckOutcome.Pass, separate.Outcome);
        Assert.Equal(1, separate.Data["separatedByNamingConvention"]);
    }

    // ---- AD-1301

    private static DirectoryAclEntry Ace(string principal, string sid, DirectoryAccessRights rights, Guid? objectType = null) =>
        new() { Principal = principal, PrincipalSid = sid, Rights = rights, ObjectType = objectType };

    private static readonly PrivilegedGroupInfo DomainAdmins = new() { Name = "Domain Admins", DirectMembers = new[] { "tier0-admin" }, EffectiveUsers = new[] { new PrivilegedGroupMember { SamAccountName = "tier0-admin" } } };

    [Fact]
    public async Task A_chain_over_an_ou_and_a_replication_right_is_found_with_the_users_that_can_walk_it()
    {
        // helpdesk members control OU=Service; svc_repl lives there and may replicate the domain (DCSync)
        var adapter = new Adapter
        {
            Users = new[]
            {
                User("hd1", "Helpdesk"), User("hd2", "Helpdesk"), User("tier0-admin", "Domain Admins"),
                User("svc_repl") with { DistinguishedName = "CN=svc_repl,OU=Service,DC=lab,DC=local" }
            },
            Groups = new[] { DomainAdmins },
            Acls = new[]
            {
                new DirectoryObjectAcl { DistinguishedName = "OU=Service,DC=lab,DC=local", Kind = DirectoryAclKind.OrganizationalUnit, Entries = new[] { Ace("LAB\\Helpdesk", DomainSid + "-1105", DirectoryAccessRights.GenericAll) } },
                new DirectoryObjectAcl
                {
                    DistinguishedName = "DC=lab,DC=local", Kind = DirectoryAclKind.DomainRoot, OwnerSid = DomainSid + "-512",
                    Entries = new[]
                    {
                        Ace("LAB\\svc_repl", DomainSid + "-1200", DirectoryAccessRights.ExtendedRight, AclAnalysis.ReplicationGetChanges),
                        Ace("LAB\\svc_repl", DomainSid + "-1200", DirectoryAccessRights.ExtendedRight, AclAnalysis.ReplicationGetChangesAll)
                    }
                }
            }
        };

        var result = await new AttackPathAnalysisCheck().ExecuteAsync(Context, adapter);

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        var paths = Assert.IsAssignableFrom<IReadOnlyList<AttackPath>>(result.Data["attackPaths"]);
        var helpdesk = Assert.Single(paths, p => p.Entry == "Helpdesk");
        Assert.Equal(3, helpdesk.Steps.Count);
        Assert.Equal(new[] { "OU=Service", "svc_repl", "Domain root" }, helpdesk.Steps.Select(s => s.To));
        Assert.Equal(AttackPathAnalysisCheck.RelDcSync, helpdesk.Steps[^1].Relation);
        Assert.Equal(2, helpdesk.ExposedUsers);
        Assert.Equal(new[] { "hd1", "hd2" }, helpdesk.ExposedUserSample);
        Assert.Contains(paths, p => p.Entry == "svc_repl" && p.Length == 1);
        Assert.DoesNotContain(paths, p => p.Entry == "tier0-admin");   // members of Tier 0 are no attack path
    }

    [Fact]
    public async Task A_path_from_a_broad_group_comes_first_and_counts_every_user()
    {
        var adapter = new Adapter
        {
            Users = new[] { User("alice", "Domain Users"), User("bob", "Domain Users") },
            Groups = new[] { DomainAdmins },
            Acls = new[] { new DirectoryObjectAcl { DistinguishedName = "CN=AdminSDHolder,CN=System,DC=lab,DC=local", Kind = DirectoryAclKind.AdminSdHolder, OwnerSid = DomainSid + "-512", Entries = new[] { Ace("LAB\\Domain Users", DomainSid + "-513", DirectoryAccessRights.WriteDacl) } } }
        };

        var result = await new AttackPathAnalysisCheck().ExecuteAsync(Context, adapter);

        var paths = Assert.IsAssignableFrom<IReadOnlyList<AttackPath>>(result.Data["attackPaths"]);
        Assert.Equal("Domain Users", paths[0].Entry);
        Assert.Equal("broad", paths[0].EntryKind);
        Assert.Equal(2, paths[0].ExposedUsers);
        Assert.Contains("from a broad group", result.Summary);
    }

    [Fact]
    public async Task Without_a_path_the_check_passes()
    {
        var result = await new AttackPathAnalysisCheck().ExecuteAsync(Context, new Adapter
        {
            Users = new[] { User("alice", "Domain Users"), User("tier0-admin", "Domain Admins") },
            Groups = new[] { DomainAdmins },
            Acls = new[] { new DirectoryObjectAcl { DistinguishedName = "DC=lab,DC=local", Kind = DirectoryAclKind.DomainRoot, OwnerSid = DomainSid + "-512", Entries = new[] { Ace("LAB\\Domain Admins", DomainSid + "-512", DirectoryAccessRights.GenericAll) } } }
        });

        Assert.Equal(CheckOutcome.Pass, result.Outcome);
    }

    [Fact]
    public async Task The_control_graph_has_the_paths_the_weak_accounts_and_the_names_of_the_rights()
    {
        var result = await new AttackPathAnalysisCheck().ExecuteAsync(Context, new ForwardingAdapter());
        var graph = Assert.IsType<ControlGraph>(result.Data["controlGraph"]);
        ControlNode Node(string name) => Assert.Single(graph.Nodes, n => n.Name == name);
        IEnumerable<string> Labels(string from, string to) => graph.Edges.Where(e => graph.Nodes[e.From].Name == from && graph.Nodes[e.To].Name == to).Select(e => e.Label);

        Assert.DoesNotContain(graph.Nodes, n => n.Kind == "tier0");
        Assert.Equal(AttackPathAnalysisCheck.RelTierZeroGroup, Node("Domain Admins").Takeover);
        Assert.Equal(AttackPathAnalysisCheck.RelDomainRoot, Node("Domain root").Takeover);
        Assert.Null(Node("Helpdesk").Takeover);
        Assert.Contains("Unconstrained", Labels("SRV-OLD01", "Domain Controllers"));
        Assert.Equal(0, graph.OmittedNodes);
        Assert.Contains("unconstrained", Node("SRV-OLD01").Flags);
        Assert.Contains("tier0", Node("Domain Admins").Flags);
        Assert.Contains("DCSync", Labels("MSOL_4f2a91c3", "Domain root"));
        Assert.Contains("GenericWrite", Labels("Domain Users", "OU=Servers"));
        Assert.Contains("Owns", Labels("Helpdesk Tier2", "Domain Admins"));
        Assert.Contains(graph.Nodes, n => n.Flags.Contains("kerberoastable"));
        Assert.Contains(graph.Nodes, n => n.Flags.Contains("asrep"));
        Assert.Equal("group", Node("Helpdesk").Kind);
        Assert.Equal("user", Node("svc_backup_sync").Kind);
        Assert.Equal("computer", Node("PRINT-GW01").Kind);
        Assert.DoesNotContain(graph.Nodes, n => n.Kind == "principal");
        Assert.DoesNotContain(graph.Edges, e => e.Kind == "memberOf" && graph.Nodes[e.To].Kind == "broad");

        // every entry of the paths is in the graph, so the first query of the dashboard is complete
        var paths = (IReadOnlyList<AttackPath>)result.Data["attackPaths"];
        Assert.All(paths, p => Assert.Contains(graph.Nodes, n => n.Name == p.Entry));
        Assert.All(paths, p => Assert.NotNull(graph.Nodes.First(n => n.Name == p.Steps[^1].To).Takeover));   // every path ends at a real object
    }

    [Fact]
    public void A_large_graph_loses_group_members_but_no_step_of_a_path()
    {
        var graph = new AttackPathGraph();
        var ou = graph.Object("OU=Staff", "OU=Staff");
        var helpdesk = graph.Principal("Helpdesk", AttackNodeKind.Group);
        var step = graph.Principal("zz_step", AttackNodeKind.User);
        for (var n = 0; n < 50; n++)
        {
            var member = graph.Principal($"a{n:00}", AttackNodeKind.User);
            graph.Add(member, helpdesk, AttackEdgeKind.MemberOf, "group membership");
            graph.Add(ou, member, AttackEdgeKind.Contains, "contains the object");
        }

        graph.Add(helpdesk, step, AttackEdgeKind.Control, "reset password");
        var domain = graph.Object("DC=lab", "Domain root");
        graph.Add(step, domain, AttackEdgeKind.Credential, "DCSync (replication rights on the domain)");
        graph.Add(domain, graph.TierZero, AttackEdgeKind.TierZero, "domain object: control of the domain");
        var users = new[] { new UserAccountInfo("a49", true, false, false, false, Now, new[] { "Helpdesk" }, servicePrincipalNames: new[] { "http/a49" }) };

        var control = ControlGraph.Of(graph, users, Array.Empty<ComputerAccountInfo>(), new HashSet<string>(), k => k.ToString(), maxNodes: 7);

        Assert.Equal(7, control.Nodes.Count);
        Assert.Equal(47, control.OmittedNodes);
        Assert.All(new[] { "Helpdesk", "zz_step", "OU=Staff", "a49", "Domain root" }, name => Assert.Contains(control.Nodes, n => n.Name == name));
        Assert.Contains(control.Edges, e => e.Label == "ResetPassword");
    }

    [Fact]
    public async Task The_simulated_domain_shows_the_known_paths()
    {
        var result = await new AttackPathAnalysisCheck().ExecuteAsync(Context, new ForwardingAdapter());
        var paths = Assert.IsAssignableFrom<IReadOnlyList<AttackPath>>(result.Data["attackPaths"]);

        Assert.Contains(paths, p => p.Entry == "Domain Users" && p.EntryKind == "broad" && p.Steps[0].To == "OU=Servers");
        Assert.Contains(paths, p => p.Entry == "Helpdesk Tier2" && p.Steps[0].To == "Domain Admins");
        Assert.Contains(paths, p => p.Entry == "MSOL_4f2a91c3" && p.Steps.Single().Relation == AttackPathAnalysisCheck.RelDcSync);
        Assert.Contains(paths, p => p.Entry == "SRV-OLD01" && p.Steps.Single().Relation == AttackPathAnalysisCheck.RelUnconstrained);
        Assert.DoesNotContain(paths, p => p.Entry is "svc_sql" or "shadowadmin" or "tier0-admin");
    }
}
