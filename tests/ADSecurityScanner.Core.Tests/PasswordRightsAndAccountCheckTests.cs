using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.AccountSecurity;
using ADSecurityScanner.Core.Checks.PrivilegedAccess;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>AD-0808 to AD-0307: password read rights, BadSuccessor, Exchange, pre-created computers, passwords in text, computers in groups.</summary>
public class PasswordRightsAndAccountCheckTests
{
    private const string DomainSid = "S-1-5-21-1-2-3";
    private static readonly Guid LapsGuid = Guid.NewGuid();
    private static readonly Guid DmsaGuid = Guid.NewGuid();

    private sealed class Adapter : ForwardingAdapter
    {
        public DomainInfo Domain { get; init; } = new() { HasData = true, DomainSid = DomainSid };
        public IReadOnlyCollection<DirectoryObjectAcl> Acls { get; init; } = Array.Empty<DirectoryObjectAcl>();
        public ManagedServiceAccountScan Managed { get; init; } = new() { HasData = true };
        public IReadOnlyCollection<ComputerAccountInfo> Computers { get; init; } = Array.Empty<ComputerAccountInfo>();
        public IReadOnlyCollection<UserAccountInfo> Users { get; init; } = Array.Empty<UserAccountInfo>();
        public IReadOnlyCollection<PrivilegedGroupInfo> Groups { get; init; } = Array.Empty<PrivilegedGroupInfo>();

        public override Task<DomainInfo> GetDomainInfoAsync(CancellationToken cancellationToken = default) => Task.FromResult(Domain);
        public override Task<IReadOnlyCollection<DirectoryObjectAcl>> GetDirectoryAclsAsync(CancellationToken cancellationToken = default) => Task.FromResult(Acls);
        public override Task<ManagedServiceAccountScan> GetManagedServiceAccountsAsync(CancellationToken cancellationToken = default) => Task.FromResult(Managed);
        public override Task<IReadOnlyCollection<ComputerAccountInfo>> GetComputerAccountsAsync(CancellationToken cancellationToken = default) => Task.FromResult(Computers);
        public override Task<IReadOnlyCollection<UserAccountInfo>> GetUserAccountsAsync(CancellationToken cancellationToken = default) => Task.FromResult(Users);
        public override Task<IReadOnlyCollection<PrivilegedGroupInfo>> GetPrivilegedGroupsAsync(CancellationToken cancellationToken = default) => Task.FromResult(Groups);
    }

    private static Task<CheckResult> RunAsync(IHealthCheck check, Adapter adapter) =>
        check.ExecuteAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }), adapter);

    private static DirectoryObjectAcl Acl(string dn, DirectoryAclKind kind, params DirectoryAclEntry[] entries) =>
        new() { DistinguishedName = dn, Kind = kind, OwnerSid = DomainSid + "-512", Entries = entries };

    private static DirectoryAclEntry Ace(string name, string sid, DirectoryAccessRights rights, Guid? type = null, bool inherited = false) =>
        new() { Principal = name, PrincipalSid = sid, Rights = rights, ObjectType = type, IsInherited = inherited };

    private static DomainInfo DomainWith(params (string Name, Guid Id)[] guids) =>
        new() { HasData = true, DomainSid = DomainSid, SchemaGuids = guids.ToDictionary(g => g.Name, g => g.Id) };

    // ---- AD-0808 ----

    [Fact]
    public async Task Laps_read_rights_of_broad_groups_and_the_domain_root_fail_and_a_helpdesk_on_an_ou_warns()
    {
        var read = DirectoryAccessRights.ReadProperty | DirectoryAccessRights.ExtendedRight;
        var adapter = new Adapter
        {
            Domain = DomainWith((SchemaObjects.LapsLegacyPassword, LapsGuid)),
            Acls = new[]
            {
                Acl("OU=Workstations,DC=x", DirectoryAclKind.OrganizationalUnit,
                    Ace("LAB\\Helpdesk", DomainSid + "-1105", read, LapsGuid),
                    Ace("LAB\\Domain Admins", DomainSid + "-512", read, LapsGuid),                       // expected
                    Ace("LAB\\Inherited", DomainSid + "-1106", read, LapsGuid, inherited: true)),        // reported where it is set
                Acl("OU=Staff,DC=x", DirectoryAclKind.OrganizationalUnit, Ace("LAB\\Domain Users", DomainSid + "-513", read, LapsGuid)),
                Acl("DC=x", DirectoryAclKind.DomainRoot, Ace("LAB\\Tools", DomainSid + "-1107", DirectoryAccessRights.ExtendedRight))
            }
        };

        var result = await RunAsync(new PasswordReadRightsCheck(), adapter);

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("OU=Staff") && d.Contains("Domain Users (broad group)") && d.Contains("ms-Mcs-AdmPwd"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("OU=Workstations") && d.Contains("Helpdesk"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("Domain root") && d.Contains("all extended rights"));
        Assert.DoesNotContain(result.FindingDetails, d => d.Contains("Domain Admins") || d.Contains("Inherited"));
        Assert.Equal(3, result.AffectedCount);
    }

    [Fact]
    public async Task A_privileged_gmsa_is_judged_by_who_may_retrieve_its_password_and_an_unprivileged_one_is_ignored()
    {
        ManagedServiceAccountInfo Gmsa(string name, string[] groups, params ManagedPasswordReader[] readers) =>
            new() { Name = name, PrivilegedGroups = groups, PasswordReaders = readers, PasswordReadersCollected = true };

        var adapter = new Adapter
        {
            Managed = new ManagedServiceAccountScan
            {
                HasData = true,
                Accounts = new[]
                {
                    Gmsa("tier0$", new[] { "Domain Admins" }, new ManagedPasswordReader("LAB\\Domain Computers", DomainSid + "-515")),
                    Gmsa("backup$", new[] { "Backup Operators" }, new ManagedPasswordReader("LAB\\Backup Servers", DomainSid + "-1301")),
                    Gmsa("dcs$", new[] { "Domain Admins" }, new ManagedPasswordReader("LAB\\Domain Controllers", DomainSid + "-516")),
                    Gmsa("web$", Array.Empty<string>(), new ManagedPasswordReader("LAB\\Web Servers", DomainSid + "-1302"))
                }
            }
        };

        var result = await RunAsync(new PasswordReadRightsCheck(), adapter);

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        // the LAPS half was not assessed (no schema extension), and a failing result says so
        Assert.Contains(result.FindingDetails, d => d.StartsWith("Not assessed: the LAPS schema extension is not installed"));
        Assert.Equal(new[] { "tier0$", "backup$" }, result.FindingDetails.Where(d => !d.StartsWith("Not assessed")).Select(d => d.Split(':')[0]));
        Assert.Contains("(broad group)", result.FindingDetails.First());
        Assert.DoesNotContain(result.FindingDetails, d => d.StartsWith("dcs$") || d.StartsWith("web$"));
    }

    [Fact]
    public async Task Nothing_to_assess_is_not_applicable_and_a_missing_laps_schema_is_named_in_the_pass()
    {
        var none = await RunAsync(new PasswordReadRightsCheck(), new Adapter { Managed = new ManagedServiceAccountScan { HasData = false } });
        Assert.Equal(CheckOutcome.NotApplicable, none.Outcome);

        var pass = await RunAsync(new PasswordReadRightsCheck(), new Adapter());
        Assert.Equal(CheckOutcome.Pass, pass.Outcome);
        Assert.Contains("LAPS schema extension is not installed", pass.Summary);
        Assert.Empty(pass.FindingDetails);
    }

    // ---- AD-0809 ----

    [Fact]
    public async Task Without_the_dmsa_class_in_the_schema_badsuccessor_is_not_applicable()
    {
        var result = await RunAsync(new DelegatedManagedServiceAccountCheck(), new Adapter());

        Assert.Equal(CheckOutcome.NotApplicable, result.Outcome);
        Assert.Contains("Windows Server 2025", result.Summary);
    }

    [Fact]
    public async Task The_right_to_create_dmsas_outside_tier_0_fails_whether_it_names_the_class_or_all_classes()
    {
        var create = DirectoryAccessRights.CreateChild;
        var adapter = new Adapter
        {
            Domain = DomainWith((SchemaObjects.DelegatedManagedServiceAccount, DmsaGuid)),
            Acls = new[]
            {
                Acl("OU=A,DC=x", DirectoryAclKind.OrganizationalUnit, Ace("LAB\\OuAdmins", DomainSid + "-1105", create, DmsaGuid)),
                Acl("OU=B,DC=x", DirectoryAclKind.OrganizationalUnit, Ace("LAB\\AllChildren", DomainSid + "-1106", create)),
                Acl("OU=C,DC=x", DirectoryAclKind.OrganizationalUnit,
                    Ace("LAB\\ComputerJoiners", DomainSid + "-1107", create, Guid.NewGuid()),                 // creates computers only
                    Ace("LAB\\Domain Admins", DomainSid + "-512", create)),                                   // expected
                Acl("OU=D,DC=x", DirectoryAclKind.OrganizationalUnit, Ace("LAB\\Inherited", DomainSid + "-1108", create, inherited: true))
            }
        };

        var result = await RunAsync(new DelegatedManagedServiceAccountCheck(), adapter);

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Equal(2, result.AffectedCount);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("OU=A") && d.Contains("OuAdmins"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("OU=B") && d.Contains("any class"));
    }

    [Fact]
    public async Task A_dmsa_that_took_over_a_privileged_account_fails_and_a_plain_migration_warns()
    {
        var adapter = new Adapter
        {
            Domain = DomainWith((SchemaObjects.DelegatedManagedServiceAccount, DmsaGuid)),
            Managed = new ManagedServiceAccountScan
            {
                HasData = true,
                Accounts = new[]
                {
                    new ManagedServiceAccountInfo { Name = "evil$", Kind = ManagedServiceAccountKind.Delegated, PrecededByDn = "CN=Administrator,CN=Users,DC=x", PredecessorPrivilegedGroups = new[] { "Domain Admins" } },
                    new ManagedServiceAccountInfo { Name = "sql$", Kind = ManagedServiceAccountKind.Delegated, PrecededByDn = "CN=svc_sql,CN=Users,DC=x" }
                }
            }
        };

        var result = await RunAsync(new DelegatedManagedServiceAccountCheck(), adapter);

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("evil$") && d.Contains("Domain Admins"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("sql$") && d.Contains("svc_sql"));
    }

    // ---- AD-0806 ----

    [Fact]
    public async Task Exchange_groups_with_control_over_the_domain_root_or_in_privileged_groups_are_reported()
    {
        var adapter = new Adapter
        {
            Acls = new[]
            {
                Acl("DC=x", DirectoryAclKind.DomainRoot,
                    Ace("LAB\\Exchange Windows Permissions", DomainSid + "-1121", DirectoryAccessRights.WriteDacl),
                    Ace("LAB\\Exchange Servers", DomainSid + "-1122", DirectoryAccessRights.ReadProperty),                 // harmless
                    Ace("LAB\\Exchange Trusted Subsystem", DomainSid + "-1123", DirectoryAccessRights.WriteDacl, inherited: true))
            },
            Groups = new[] { new PrivilegedGroupInfo { Name = "Account Operators", DirectMembers = new[] { "Exchange Trusted Subsystem", "alice" } } }
        };

        var result = await RunAsync(new ExchangePermissionsCheck(), adapter);

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.Contains("Exchange Windows Permissions holds WriteDacl"));
        Assert.Contains(result.FindingDetails, d => d.Contains("Exchange Trusted Subsystem is a member of Account Operators"));
        Assert.DoesNotContain(result.FindingDetails, d => d.Contains("Exchange Servers"));
        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new ExchangePermissionsCheck(), new Adapter
        {
            Acls = new[] { Acl("DC=x", DirectoryAclKind.DomainRoot) },
            Groups = new[] { new PrivilegedGroupInfo { Name = "Account Operators" } }
        })).Outcome);
    }

    // ---- AD-0211 ----

    [Fact]
    public async Task A_computer_that_never_authenticated_and_needs_no_password_fails_and_one_that_did_only_warns()
    {
        var now = DateTimeOffset.UtcNow;
        var adapter = new Adapter
        {
            Computers = new[]
            {
                new ComputerAccountInfo { Name = "PRE2K1", PasswordNotRequired = true, LastLogon = null },
                new ComputerAccountInfo { Name = "OLDFLAG", PasswordNotRequired = true, LastLogon = now.AddDays(-3) },
                new ComputerAccountInfo { Name = "DISABLED", PasswordNotRequired = true, Enabled = false },
                new ComputerAccountInfo { Name = "DC01", PasswordNotRequired = true, IsDomainController = true },
                new ComputerAccountInfo { Name = "NORMAL", LastLogon = null }
            }
        };

        var result = await RunAsync(new PreCreatedComputerAccountCheck(), adapter);

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Equal(2, result.AffectedCount);
        Assert.StartsWith("PRE2K1", result.FindingDetails.ElementAt(0));
        Assert.StartsWith("OLDFLAG", result.FindingDetails.ElementAt(1));
        Assert.Equal(CheckOutcome.NotApplicable, (await RunAsync(new PreCreatedComputerAccountCheck(), new Adapter())).Outcome);
    }

    // ---- AD-0209 ----

    [Fact]
    public async Task A_password_in_a_readable_attribute_is_reported_by_attribute_name_and_never_by_its_text()
    {
        UserAccountInfo User(string name, bool enabled, params string[] attributes) =>
            new(name, enabled, false, false, false, null, new[] { "Domain Admins" }) { PasswordHintAttributes = attributes };
        var adapter = new Adapter { Users = new[] { User("svc_sql", true, "description"), User("old.admin", false, "info", "description"), User("clean", true) } };

        var result = await RunAsync(new PasswordInDescriptionCheck(), adapter);

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("svc_sql") && d.Contains("description attribute") && d.Contains("privileged account"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("old.admin") && d.Contains("info and description") && d.Contains("account disabled"));
        Assert.DoesNotContain(result.FindingDetails, d => d.StartsWith("clean"));
    }

    // ---- AD-0307 ----

    [Fact]
    public async Task Computers_in_tier_0_groups_fail_other_privileged_groups_warn_and_managed_accounts_and_informational_groups_are_left_out()
    {
        var adapter = new Adapter
        {
            Groups = new[]
            {
                new PrivilegedGroupInfo { Name = "Domain Admins", ComputerMembers = new[] { "SRV01$" } },
                new PrivilegedGroupInfo { Name = "Print Operators", ComputerMembers = new[] { "PRINT01$", "gmsa_print$" } },
                new PrivilegedGroupInfo { Name = "Cert Publishers", IsInformational = true, ComputerMembers = new[] { "CA01$" } }
            },
            Managed = new ManagedServiceAccountScan { HasData = true, Accounts = new[] { new ManagedServiceAccountInfo { Name = "gmsa_print$" } } }
        };

        var result = await RunAsync(new ComputersInPrivilegedGroupsCheck(), adapter);

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Equal(new[] { "SRV01$ is a member of Domain Admins", "PRINT01$ is a member of Print Operators" }, result.FindingDetails);
    }
}
