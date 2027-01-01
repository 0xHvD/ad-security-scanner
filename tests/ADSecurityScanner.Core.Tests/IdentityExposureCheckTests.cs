using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.PrivilegedAccess;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>
/// Break-glass accounts, Entra Connect synchronisation accounts and the AD FS key container.
/// </summary>
public class IdentityExposureCheckTests
{
    private static DateTimeOffset Now => DateTimeOffset.UtcNow;   // read when used: a value fixed at class load drifts away from the clock of the check
    private const string DomainSid = "S-1-5-21-1-2-3";
    private const string DomainDn = "DC=x,DC=y";

    private sealed class StubAdapter : ForwardingAdapter
    {
        public IReadOnlyCollection<UserAccountInfo>? Users { get; init; }
        public IReadOnlyCollection<DirectoryObjectAcl>? Acls { get; init; }

        public override Task<IReadOnlyCollection<UserAccountInfo>> GetUserAccountsAsync(CancellationToken cancellationToken = default) =>
            Users is null ? base.GetUserAccountsAsync(cancellationToken) : Task.FromResult(Users);

        public override Task<IReadOnlyCollection<DirectoryObjectAcl>> GetDirectoryAclsAsync(CancellationToken cancellationToken = default) =>
            Acls is null ? base.GetDirectoryAclsAsync(cancellationToken) : Task.FromResult(Acls);
    }

    private static Task<CheckResult> RunAsync(IHealthCheck check, StubAdapter adapter) =>
        check.ExecuteAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }), adapter);

    private static UserAccountInfo User(string name, bool enabled = true, int? lastLogonDays = null, int? passwordDays = 30, bool neverExpires = false,
        params string[] groups) =>
        new(name, enabled, neverExpires, false, false, lastLogonDays is null ? null : Now.AddDays(-lastLogonDays.Value), groups,
            passwordLastSet: passwordDays is null ? null : Now.AddDays(-passwordDays.Value), isAdminCount: groups.Contains("Domain Admins"));

    // ---- AD-0316 ----

    [Theory]
    [InlineData("breakglass01")]
    [InlineData("Break-Glass-Admin")]
    [InlineData("svc.emergency")]
    [InlineData("notfall_admin")]
    [InlineData("firecall1")]
    [InlineData("BG-Admin")]
    public async Task Break_glass_accounts_are_recognised_by_their_names(string name)
    {
        var result = await RunAsync(new BreakGlassAccountCheck(), new StubAdapter { Users = new[] { User(name, lastLogonDays: 5, groups: "Domain Admins") } });

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
    }

    [Fact]
    public async Task Ordinary_accounts_are_not_taken_for_break_glass_accounts()
    {
        var result = await RunAsync(new BreakGlassAccountCheck(), new StubAdapter { Users = new[] { User("bgrunner"), User("alice"), User("bgadmin2") } });

        Assert.Equal(CheckOutcome.NotApplicable, result.Outcome);
    }

    [Fact]
    public async Task A_rarely_used_current_privileged_break_glass_account_passes()
    {
        var users = new[] { User("breakglass01", lastLogonDays: 400, passwordDays: 120, groups: "Domain Admins") };

        var result = await RunAsync(new BreakGlassAccountCheck(), new StubAdapter { Users = users });

        Assert.Equal(CheckOutcome.Pass, result.Outcome);
    }

    [Fact]
    public async Task Break_glass_accounts_with_old_passwords_or_without_privileges_warn_and_disabled_ones_are_left_alone()
    {
        var users = new[]
        {
            User("breakglass01", lastLogonDays: 400, passwordDays: 700, groups: "Domain Admins"),
            User("breakglass02", lastLogonDays: null, passwordDays: 10),
            User("breakglass03", enabled: false, lastLogonDays: 1, passwordDays: 3000)
        };

        var result = await RunAsync(new BreakGlassAccountCheck(), new StubAdapter { Users = users });

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("breakglass01") && d.Contains("700 days"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("breakglass02") && d.Contains("no privileged group"));
        Assert.DoesNotContain(result.FindingDetails, d => d.StartsWith("breakglass03"));
    }

    // ---- AD-0320 ----

    private static DirectoryObjectAcl Root(params DirectoryAclEntry[] entries) => new() { DistinguishedName = DomainDn, Kind = DirectoryAclKind.DomainRoot, Entries = entries };

    private static DirectoryAclEntry Ace(string name, DirectoryAccessRights rights, Guid? objectType = null) =>
        new() { Principal = name, PrincipalSid = DomainSid + "-1142", Rights = rights, ObjectType = objectType };

    [Theory]
    [InlineData("MSOL_4f2a91c3", true)]
    [InlineData("AAD_9b3c11", true)]
    [InlineData("Sync_SRV01_a1b2c3", true)]
    [InlineData("Sync_Admin", false)]
    [InlineData("MSOLdeveloper", false)]
    [InlineData("alice", false)]
    public void Synchronisation_accounts_are_recognised_by_name(string name, bool expected)
    {
        Assert.Equal(expected, EntraConnectAccountCheck.IsSyncAccount(name));
    }

    [Fact]
    public async Task A_synchronisation_account_with_replication_rights_only_passes()
    {
        var replication = Guid.Parse("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2");
        var adapter = new StubAdapter
        {
            Users = new[] { User("MSOL_1", lastLogonDays: 1, passwordDays: 100, neverExpires: true, groups: "Domain Users") },
            Acls = new[] { Root(Ace("X\\MSOL_1", DirectoryAccessRights.ExtendedRight, replication), Ace("X\\MSOL_1", DirectoryAccessRights.WriteProperty, Guid.NewGuid())) }
        };

        var result = await RunAsync(new EntraConnectAccountCheck(), adapter);

        Assert.Equal(CheckOutcome.Pass, result.Outcome);
    }

    [Fact]
    public async Task A_synchronisation_account_in_a_privileged_group_or_with_excess_rights_fails()
    {
        var adapter = new StubAdapter
        {
            Users = new[]
            {
                User("MSOL_1", lastLogonDays: 1, groups: "Domain Users"),
                User("AAD_2", lastLogonDays: 1, groups: new[] { "Domain Users", "Account Operators" })
            },
            Acls = new[] { Root(Ace("X\\MSOL_1", DirectoryAccessRights.GenericAll), Ace("X\\AAD_2", DirectoryAccessRights.WriteDacl)) }
        };

        var result = await RunAsync(new EntraConnectAccountCheck(), adapter);

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("MSOL_1") && d.Contains("full control"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("AAD_2") && d.Contains("WriteDACL"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("AAD_2") && d.Contains("Account Operators"));
    }

    [Fact]
    public async Task Stale_passwords_and_leftover_accounts_of_retired_servers_warn()
    {
        var adapter = new StubAdapter
        {
            Users = new[]
            {
                User("MSOL_1", lastLogonDays: 1, passwordDays: 800),
                User("MSOL_2", lastLogonDays: 500, passwordDays: 100)
            },
            Acls = Array.Empty<DirectoryObjectAcl>()
        };

        var result = await RunAsync(new EntraConnectAccountCheck(), adapter);

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("MSOL_1") && d.Contains("800 days"));
        Assert.Contains(result.FindingDetails, d => d.Contains("2 enabled synchronisation accounts") && d.Contains("MSOL_2"));
    }

    [Fact]
    public async Task Entra_connect_is_not_applicable_without_synchronisation_accounts()
    {
        var result = await RunAsync(new EntraConnectAccountCheck(), new StubAdapter { Users = new[] { User("alice") }, Acls = Array.Empty<DirectoryObjectAcl>() });

        Assert.Equal(CheckOutcome.NotApplicable, result.Outcome);
    }

    // ---- AD-0807 ----

    private const string Adfs = "CN=ADFS,CN=Microsoft,CN=Program Data," + DomainDn;
    private const string Dkm = "CN=a1b2,"  + Adfs;

    private static DirectoryAclEntry Reader(string name, string sid, DirectoryAccessRights rights = DirectoryAccessRights.GenericAll) =>
        new() { Principal = name, PrincipalSid = sid, Rights = rights };

    private static DirectoryObjectAcl FederationObject(string dn, params DirectoryAclEntry[] entries) =>
        new() { DistinguishedName = dn, Kind = DirectoryAclKind.FederationKey, Entries = entries };

    private static readonly DirectoryAclEntry Expected1 = Reader("NT AUTHORITY\\SYSTEM", "S-1-5-18");
    private static readonly DirectoryAclEntry Expected2 = Reader("X\\Domain Admins", DomainSid + "-512");

    [Fact]
    public async Task Adfs_is_not_applicable_without_the_key_container()
    {
        var result = await RunAsync(new FederationKeyProtectionCheck(), new StubAdapter { Acls = Array.Empty<DirectoryObjectAcl>(), Users = Array.Empty<UserAccountInfo>() });

        Assert.Equal(CheckOutcome.NotApplicable, result.Outcome);
    }

    [Fact]
    public async Task Only_the_service_account_and_administrators_may_read_the_key()
    {
        var adapter = new StubAdapter
        {
            Users = new[] { User("svc_adfs", lastLogonDays: 1, passwordDays: 100, groups: "Domain Users") },
            Acls = new[]
            {
                FederationObject(Adfs, Expected1, Expected2),
                FederationObject(Dkm, Expected1, Expected2, Reader("X\\svc_adfs", DomainSid + "-1188"))
            }
        };

        var result = await RunAsync(new FederationKeyProtectionCheck(), adapter);

        Assert.Equal(CheckOutcome.Pass, result.Outcome);
    }

    [Fact]
    public async Task A_broad_group_or_a_delegated_group_reading_the_key_fails()
    {
        var adapter = new StubAdapter
        {
            Users = Array.Empty<UserAccountInfo>(),
            Acls = new[]
            {
                FederationObject(Adfs, Expected1),
                FederationObject(Dkm, Expected1, Reader("NT AUTHORITY\\Authenticated Users", "S-1-5-11", DirectoryAccessRights.ReadProperty), Reader("X\\Helpdesk", DomainSid + "-1150", DirectoryAccessRights.GenericRead))
            }
        };

        var result = await RunAsync(new FederationKeyProtectionCheck(), adapter);

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.Contains("Authenticated Users") && d.Contains("broad group") && d.Contains("Golden SAML"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("X\\Helpdesk"));
    }

    [Fact]
    public async Task A_privileged_service_account_fails_and_a_static_password_warns()
    {
        var adapter = new StubAdapter
        {
            Users = new[]
            {
                User("svc_adfs", lastLogonDays: 1, passwordDays: 900, neverExpires: true, groups: "Domain Admins")
            },
            Acls = new[] { FederationObject(Adfs, Expected1), FederationObject(Dkm, Expected1, Reader("X\\svc_adfs", DomainSid + "-1188")) }
        };

        var result = await RunAsync(new FederationKeyProtectionCheck(), adapter);

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("svc_adfs") && d.Contains("privileged group"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("svc_adfs") && d.Contains("900 days"));
    }

    [Fact]
    public async Task A_container_without_readable_key_objects_only_warns()
    {
        var adapter = new StubAdapter { Users = Array.Empty<UserAccountInfo>(), Acls = new[] { FederationObject(Adfs, Expected1) } };

        var result = await RunAsync(new FederationKeyProtectionCheck(), adapter);

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
    }
}
