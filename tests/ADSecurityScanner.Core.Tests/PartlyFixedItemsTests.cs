using System.DirectoryServices;
using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Adapters.Helpers;
using ADSecurityScanner.Core.Checks.AccountSecurity;
using ADSecurityScanner.Core.Checks.PrivilegedAccess;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>
/// The items that the bug report had left "partly fixed": the scope of an ACE (D-18), nested Schema Admins (D-22),
/// a password check that read an empty source as clean (C-13) and the Apply Group Policy right (B-23).
/// </summary>
public class PartlyFixedItemsTests
{
    private const string DomainSid = "S-1-5-21-1-2-3";
    private static readonly Guid UserClass = Guid.Parse("bf967aba-0de6-11d0-a285-00aa003049e2");
    private static readonly Guid ContactClass = Guid.Parse("5cb41ed0-0e4c-11d0-a286-00aa003049e2");

    private static Task<CheckResult> RunAsync(IHealthCheck check, IActiveDirectoryAdapter adapter) =>
        check.ExecuteAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }), adapter);

    // D-18 ---------------------------------------------------------------------------------------------------------

    private static IReadOnlyList<AclFinding> Findings(DirectoryAclEntry entry, DirectoryAclKind kind = DirectoryAclKind.OrganizationalUnit) =>
        AclAnalysis.FindExcessiveControl(new DirectoryObjectAcl
        {
            DistinguishedName = "OU=Staff,DC=x", Kind = kind, OwnerSid = "S-1-5-32-544", Entries = new[] { entry }
        }).ToList();

    private static DirectoryAclEntry Delegation(Guid? inheritedObjectType, bool inheritOnly) => new()
    {
        Principal = "Helpdesk", PrincipalSid = DomainSid + "-1105", Rights = DirectoryAccessRights.WriteProperty,
        InheritOnly = inheritOnly, InheritedObjectType = inheritedObjectType
    };

    [Fact]
    public void An_inherit_only_entry_limited_to_a_class_without_authority_is_not_control()
    {
        Assert.Empty(Findings(Delegation(ContactClass, inheritOnly: true)));
    }

    [Fact]
    public void An_entry_limited_to_a_class_with_authority_is_reported_with_its_scope()
    {
        var finding = Assert.Single(Findings(Delegation(UserClass, inheritOnly: true)));

        Assert.Equal("write access to all properties (GenericWrite) on child objects of class user only", finding.Reason);
    }

    [Fact]
    public void An_unknown_class_is_kept_and_shown_by_its_guid_because_it_may_be_a_schema_extension()
    {
        var custom = Guid.NewGuid();

        var finding = Assert.Single(Findings(Delegation(custom, inheritOnly: true)));

        Assert.EndsWith($"on child objects of class {custom} only", finding.Reason);
    }

    [Fact]
    public void An_entry_that_also_covers_the_object_itself_is_reported_even_when_it_is_limited_to_a_harmless_class()
    {
        var finding = Assert.Single(Findings(Delegation(ContactClass, inheritOnly: false)));

        Assert.Contains("inherited by objects of class contact only", finding.Reason);
    }

    [Fact]
    public void An_inherit_only_entry_without_a_class_names_the_child_scope_and_a_plain_entry_names_none()
    {
        Assert.EndsWith("on child objects only", Assert.Single(Findings(Delegation(null, inheritOnly: true))).Reason);
        Assert.Equal("write access to all properties (GenericWrite)", Assert.Single(Findings(Delegation(null, inheritOnly: false))).Reason);
    }

    // D-22 ---------------------------------------------------------------------------------------------------------

    private sealed class DomainAdapter : ForwardingAdapter
    {
        private readonly DomainInfo _domain;

        public DomainAdapter(DomainInfo domain) => _domain = domain;

        public override Task<DomainInfo> GetDomainInfoAsync(CancellationToken cancellationToken = default) => Task.FromResult(_domain);
    }

    private static DomainInfo SchemaAdmins(string[] direct, string[] nested) =>
        new() { HasData = true, SchemaAdminMembers = direct, SchemaAdminNestedMembers = nested };

    [Fact]
    public async Task Schema_admins_reached_through_a_nested_group_fail_the_check()
    {
        var result = await RunAsync(new SchemaAdminsCheck(), new DomainAdapter(SchemaAdmins(new[] { "Schema Operators" }, new[] { "alice" })));

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Equal(new[] { "Schema Operators", "alice (through a nested group)" }, result.FindingDetails);
        Assert.Contains("1 of them through nested groups", result.Summary);
    }

    [Fact]
    public async Task A_member_that_is_listed_directly_is_not_counted_again_as_nested_and_an_empty_group_passes()
    {
        var twice = await RunAsync(new SchemaAdminsCheck(), new DomainAdapter(SchemaAdmins(new[] { "bob" }, new[] { "BOB" })));
        Assert.Equal(new[] { "bob" }, twice.FindingDetails);

        var empty = await RunAsync(new SchemaAdminsCheck(), new DomainAdapter(SchemaAdmins(Array.Empty<string>(), Array.Empty<string>())));
        Assert.Equal(CheckOutcome.Pass, empty.Outcome);
    }

    // C-13 ---------------------------------------------------------------------------------------------------------

    private sealed class PasswordSourcesAdapter : ForwardingAdapter
    {
        private readonly UserAccountInfo[] _users;
        private readonly GppScanResult _gpp;

        public PasswordSourcesAdapter(UserAccountInfo[] users, GppScanResult gpp)
        {
            _users = users;
            _gpp = gpp;
        }

        public override Task<IReadOnlyCollection<UserAccountInfo>> GetUserAccountsAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyCollection<UserAccountInfo>>(_users);

        public override Task<GppScanResult> GetGppCredentialsAsync(CancellationToken cancellationToken = default) => Task.FromResult(_gpp);
    }

    private static UserAccountInfo User(string name, params string[] passwordAttributes) =>
        new(name, true, false, false, false, null, passwordAttributes: passwordAttributes);

    private static readonly GppScanResult GppClean = new() { HasData = true, FilesScanned = 4 };
    private static readonly GppScanResult GppUnreadable = new() { HasData = false };

    [Fact]
    public async Task Clean_findings_from_one_source_do_not_pass_when_the_other_source_delivered_nothing()
    {
        var noUsers = await RunAsync(new PasswordRetrievalExposureCheck(), new PasswordSourcesAdapter(Array.Empty<UserAccountInfo>(), GppClean));
        var noSysvol = await RunAsync(new PasswordRetrievalExposureCheck(), new PasswordSourcesAdapter(new[] { User("alice") }, GppUnreadable));
        var neither = await RunAsync(new PasswordRetrievalExposureCheck(), new PasswordSourcesAdapter(Array.Empty<UserAccountInfo>(), GppUnreadable));

        Assert.Equal(CheckOutcome.NotApplicable, noUsers.Outcome);
        Assert.Contains("no user accounts were collected", noUsers.Summary);
        Assert.Equal(CheckOutcome.NotApplicable, noSysvol.Outcome);
        Assert.Contains("SYSVOL could not be scanned", noSysvol.Summary);
        Assert.Equal(CheckOutcome.NotApplicable, neither.Outcome);
        Assert.All(new[] { noUsers, noSysvol, neither }, r => Assert.Equal(0, r.RiskScore));
    }

    [Fact]
    public async Task Both_sources_clean_pass_and_a_finding_in_one_source_fails_and_names_the_source_that_was_not_assessed()
    {
        var clean = await RunAsync(new PasswordRetrievalExposureCheck(), new PasswordSourcesAdapter(new[] { User("alice") }, GppClean));
        Assert.Equal(CheckOutcome.Pass, clean.Outcome);

        var found = await RunAsync(new PasswordRetrievalExposureCheck(), new PasswordSourcesAdapter(new[] { User("legacyapp", "userPassword") }, GppUnreadable));
        Assert.Equal(CheckOutcome.Fail, found.Outcome);
        Assert.Contains("SYSVOL could not be scanned", found.Summary);
    }
}

/// <summary>B-23: the Apply Group Policy right of a GPO (the enum and the enumerator are Windows types; the mapping itself is plain logic).</summary>
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public class GpoApplyRightTests
{
    [Fact]
    public void The_apply_group_policy_right_is_recognised_by_its_guid_and_by_all_extended_rights()
    {
        Assert.True(GpoEnumerator.GrantsApply(ActiveDirectoryRights.ExtendedRight, GpoEnumerator.ApplyGroupPolicyRight));
        Assert.True(GpoEnumerator.GrantsApply(ActiveDirectoryRights.ExtendedRight, Guid.Empty));
        Assert.False(GpoEnumerator.GrantsApply(ActiveDirectoryRights.ExtendedRight, Guid.NewGuid()), "another extended right is not Apply");
        Assert.False(GpoEnumerator.GrantsApply(ActiveDirectoryRights.ReadProperty, GpoEnumerator.ApplyGroupPolicyRight), "the GUID alone is not a right");
    }

    [Fact]
    public void The_apply_right_does_not_change_the_permission_level_of_the_same_entry()
    {
        Assert.Equal(GpoPermissionType.Read, GpoEnumerator.MapActiveDirectoryRightsToPermissionType(ActiveDirectoryRights.ReadProperty | ActiveDirectoryRights.ExtendedRight));
        Assert.Equal(GpoPermissionType.Unknown, GpoEnumerator.MapActiveDirectoryRightsToPermissionType(ActiveDirectoryRights.ExtendedRight));
    }
}
