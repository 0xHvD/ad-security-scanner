using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.PrivilegedAccess;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

public class ConfigurationManagerCheckTests
{
    private const string DomainSid = "S-1-5-21-1-2-3";
    private const string Container = "CN=System Management,CN=System,DC=x";

    private sealed class Adapter : ForwardingAdapter
    {
        public IReadOnlyCollection<DirectoryObjectAcl> Acls { get; init; } = Array.Empty<DirectoryObjectAcl>();
        public IReadOnlyCollection<ComputerAccountInfo> Computers { get; init; } = Array.Empty<ComputerAccountInfo>();
        public IReadOnlyCollection<UserAccountInfo> Users { get; init; } = Array.Empty<UserAccountInfo>();
        public IReadOnlyCollection<PrivilegedGroupInfo> Groups { get; init; } = Array.Empty<PrivilegedGroupInfo>();

        public Adapter() : base(null)
        {
        }

        public override Task<IReadOnlyCollection<DirectoryObjectAcl>> GetDirectoryAclsAsync(CancellationToken cancellationToken = default) => Task.FromResult(Acls);
        public override Task<IReadOnlyCollection<ComputerAccountInfo>> GetComputerAccountsAsync(CancellationToken cancellationToken = default) => Task.FromResult(Computers);
        public override Task<IReadOnlyCollection<UserAccountInfo>> GetUserAccountsAsync(CancellationToken cancellationToken = default) => Task.FromResult(Users);
        public override Task<IReadOnlyCollection<PrivilegedGroupInfo>> GetPrivilegedGroupsAsync(CancellationToken cancellationToken = default) => Task.FromResult(Groups);
        public override Task<DomainInfo> GetDomainInfoAsync(CancellationToken cancellationToken = default) => Task.FromResult(new DomainInfo { HasData = true, DomainSid = DomainSid });
    }

    private static DirectoryAclEntry Full(string name, int rid) =>
        new() { Principal = "LAB\\" + name, PrincipalSid = $"{DomainSid}-{rid}", Rights = DirectoryAccessRights.GenericAll };

    private static DirectoryObjectAcl Object(string dn, DirectoryAclKind kind, params DirectoryAclEntry[] entries) =>
        new() { DistinguishedName = dn, Kind = kind, OwnerSid = DomainSid + "-512", OwnerName = "LAB\\Domain Admins", Entries = entries };

    private static DirectoryObjectAcl ManagementPoint(string host) =>
        Object("CN=SMS-MP-1," + Container, DirectoryAclKind.ConfigurationManager) with { HostName = host };

    private static ComputerAccountInfo Computer(string name) => new() { Name = name, DistinguishedName = $"CN={name},OU=CM,DC=x" };

    private static Task<CheckResult> RunAsync(IHealthCheck check, IActiveDirectoryAdapter adapter) =>
        check.ExecuteAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }), adapter);

    [Fact]
    public async Task A_domain_without_the_container_has_no_Configuration_Manager_and_an_unreadable_container_is_not_assessed()
    {
        foreach (var check in new IHealthCheck[] { new ConfigurationManagerContainerCheck(), new ConfigurationManagerServerCheck() })
        {
            var absent = await RunAsync(check, new Adapter { Acls = new[] { Object("DC=x", DirectoryAclKind.DomainRoot) } });
            Assert.Equal(CheckAssessment.NotPresent, absent.EffectiveAssessment);

            var unreadable = await RunAsync(check, new Adapter { Acls = new[] { new DirectoryObjectAcl { DistinguishedName = Container, Kind = DirectoryAclKind.ConfigurationManager } } });
            Assert.Equal(CheckAssessment.NotReadable, unreadable.EffectiveAssessment);
        }
    }

    [Fact]
    public async Task Only_site_servers_and_administrators_may_control_the_container()
    {
        var servers = Object(Container, DirectoryAclKind.ConfigurationManager, Full("Domain Admins", 512), Full("SCCM01$", 1201));
        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new ConfigurationManagerContainerCheck(), new Adapter { Acls = new[] { servers }, Computers = new[] { Computer("SCCM01") } })).Outcome);

        var result = await RunAsync(new ConfigurationManagerContainerCheck(), new Adapter
        {
            Acls = new[] { Object(Container, DirectoryAclKind.ConfigurationManager, Full("SCCM01$", 1201), Full("OLDCM$", 1202), Full("Domain Computers", 515), Full("alice", 1203), Full("CM Servers", 1204)) },
            Computers = new[] { Computer("SCCM01"), Computer("OLDCM") with { Enabled = false } },
            Users = new[] { new UserAccountInfo("alice", true, false, false, false, null) }
        });

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Equal(4, result.AffectedCount);
        Assert.Contains(result.FindingDetails, d => d.Contains("Domain Computers (broad group)"));
        Assert.Contains(result.FindingDetails, d => d.Contains("alice"));
        Assert.Contains(result.FindingDetails, d => d.Contains("CM Servers") && d.Contains("verify"));
        Assert.Contains(result.FindingDetails, d => d.Contains("OLDCM$") && d.Contains("disabled"));
        Assert.DoesNotContain(result.FindingDetails, d => d.Contains("SCCM01"));
    }

    [Fact]
    public async Task Servers_are_found_by_the_container_and_by_the_published_management_points()
    {
        var container = Object(Container, DirectoryAclKind.ConfigurationManager, Full("SCCM01$", 1201));
        var clean = await RunAsync(new ConfigurationManagerServerCheck(), new Adapter { Acls = new[] { container }, Computers = new[] { Computer("SCCM01") } });
        Assert.Equal(CheckOutcome.Pass, clean.Outcome);

        var result = await RunAsync(new ConfigurationManagerServerCheck(), new Adapter
        {
            Acls = new[] { container, ManagementPoint("dc01.x"), ManagementPoint("mp-other.y"), Object("OU=CM,DC=x", DirectoryAclKind.OrganizationalUnit, Full("Helpdesk", 1205)) },
            Computers = new[] { Computer("SCCM01") with { TrustedForDelegation = true }, Computer("DC01") with { IsDomainController = true } },
            Groups = new[] { new PrivilegedGroupInfo { Name = "Domain Admins", ComputerMembers = new[] { "SCCM01$" } } },
            Users = new[] { new UserAccountInfo("svc_sccm_push", true, false, false, false, null, new[] { "CN=Domain Admins,CN=Users,DC=x" }) }
        });

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Equal(CheckAssessment.Partial, result.EffectiveAssessment);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("SCCM01") && d.Contains("member of Domain Admins"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("SCCM01") && d.Contains("unconstrained delegation"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("SCCM01") && d.Contains("Helpdesk"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("DC01") && d.Contains("domain controller"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("svc_sccm_push"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("Not assessed") && d.Contains("mp-other"));
    }

    [Fact]
    public async Task Servers_of_another_domain_only_are_not_assessed()
    {
        var result = await RunAsync(new ConfigurationManagerServerCheck(), new Adapter { Acls = new[] { Object(Container, DirectoryAclKind.ConfigurationManager), ManagementPoint("cm.y") } });
        Assert.Equal(CheckAssessment.NotReadable, result.EffectiveAssessment);
    }
}
