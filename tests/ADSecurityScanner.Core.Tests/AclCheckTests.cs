using ADSecurityScanner.Core.Adapters;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

public class AclCheckTests
{
    private const string DomainSid = "S-1-5-21-1-2-3";

    private static async Task<CheckResult> RunAsync(string id)
    {
        var context = AssessmentContext.FromCommandLine(new[] { "--simulate" });
        var engine = new AssessmentEngine(CheckRegistry.CreateDefaultChecks(), new ActiveDirectoryAdapterFactory());
        var report = await engine.RunAsync(context);
        return report.Results.Single(r => r.Definition.Id == id);
    }

    private static DirectoryAclEntry Ace(string sid, DirectoryAccessRights rights, Guid? objectType = null, bool allow = true) =>
        new() { Principal = sid, PrincipalSid = sid, Rights = rights, ObjectType = objectType, IsAllow = allow };

    [Theory]
    [InlineData("S-1-5-18", "Expected")]
    [InlineData("S-1-5-32-544", "Expected")]
    [InlineData(DomainSid + "-512", "Expected")]
    [InlineData(DomainSid + "-519", "Expected")]
    [InlineData(DomainSid + "-516", "Expected")]
    [InlineData("S-1-1-0", "Broad")]
    [InlineData("S-1-5-11", "Broad")]
    [InlineData(DomainSid + "-513", "Broad")]
    [InlineData(DomainSid + "-515", "Broad")]
    [InlineData(DomainSid + "-1105", "Delegated")]
    [InlineData("S-1-5-32-548", "Delegated")]
    public void Principals_are_classified_by_well_known_sids_and_rids(string sid, string expected)
    {
        Assert.Equal(expected, AclAnalysis.Classify(sid).ToString());
    }

    [Fact]
    public void Group_policy_creator_owners_are_only_expected_on_the_policies_container()
    {
        Assert.Equal("Expected", AclAnalysis.Classify(DomainSid + "-520", DirectoryAclKind.GroupPolicyContainer).ToString());
        Assert.Equal("Delegated", AclAnalysis.Classify(DomainSid + "-520", DirectoryAclKind.DomainRoot).ToString());
        Assert.Equal("Expected", AclAnalysis.ClassifyForSysvol(DomainSid + "-520").ToString());
    }

    [Fact]
    public void Control_rights_are_recognised_and_harmless_rights_are_ignored()
    {
        Assert.NotNull(AclAnalysis.DescribeControl(Ace("x", DirectoryAccessRights.GenericAll), true));
        Assert.NotNull(AclAnalysis.DescribeControl(Ace("x", DirectoryAccessRights.WriteDacl), true));
        Assert.NotNull(AclAnalysis.DescribeControl(Ace("x", DirectoryAccessRights.WriteOwner), true));
        Assert.NotNull(AclAnalysis.DescribeControl(Ace("x", DirectoryAccessRights.WriteProperty), true));
        Assert.NotNull(AclAnalysis.DescribeControl(Ace("x", DirectoryAccessRights.WriteProperty, Guid.Parse("bf9679c0-0de6-11d0-a285-00aa003049e2")), true));
        Assert.NotNull(AclAnalysis.DescribeControl(Ace("x", DirectoryAccessRights.ExtendedRight, Guid.Parse("00299570-246d-11d0-a768-00aa006e0529")), true));

        Assert.Null(AclAnalysis.DescribeControl(Ace("x", DirectoryAccessRights.GenericRead), true));
        Assert.Null(AclAnalysis.DescribeControl(Ace("x", DirectoryAccessRights.WriteProperty, Guid.NewGuid()), true));
        Assert.Null(AclAnalysis.DescribeControl(Ace("x", DirectoryAccessRights.GenericAll, allow: false), true));
        Assert.Null(AclAnalysis.DescribeControl(Ace("x", DirectoryAccessRights.ExtendedRight, AclAnalysis.ReplicationGetChanges), true));
    }

    [Fact]
    public void Writing_userCertificate_is_harmless_but_writing_unicodePwd_is_control()
    {
        // Cert Publishers hold write access to userCertificate (bf967a7f-...) so that CAs can publish certificates.
        var userCertificate = Guid.Parse("bf967a7f-0de6-11d0-a285-00aa003049e2");
        var unicodePwd = Guid.Parse("bf9679e1-0de6-11d0-a285-00aa003049e2");

        Assert.Null(AclAnalysis.DescribeControl(Ace("x", DirectoryAccessRights.WriteProperty, userCertificate), true));
        Assert.Equal("write unicodePwd", AclAnalysis.DescribeControl(Ace("x", DirectoryAccessRights.WriteProperty, unicodePwd), true));
    }

    [Fact]
    public void Replication_rights_include_the_three_guids_all_extended_rights_and_full_control()
    {
        Assert.True(AclAnalysis.GrantsReplication(Ace("x", DirectoryAccessRights.ExtendedRight, AclAnalysis.ReplicationGetChangesAll)));
        Assert.True(AclAnalysis.GrantsReplication(Ace("x", DirectoryAccessRights.ExtendedRight)));
        Assert.True(AclAnalysis.GrantsReplication(Ace("x", DirectoryAccessRights.GenericAll)));
        Assert.False(AclAnalysis.GrantsReplication(Ace("x", DirectoryAccessRights.ExtendedRight, Guid.NewGuid())));
        Assert.False(AclAnalysis.GrantsReplication(Ace("x", DirectoryAccessRights.ExtendedRight, AclAnalysis.ReplicationGetChanges, allow: false)));
    }

    [Fact]
    public void An_unexpected_owner_is_reported_as_excessive_control()
    {
        var acl = new DirectoryObjectAcl
        {
            DistinguishedName = "CN=Domain Admins,CN=Users,DC=x",
            Kind = DirectoryAclKind.PrivilegedGroup,
            OwnerSid = DomainSid + "-1105",
            OwnerName = "helpdesk"
        };

        var finding = Assert.Single(AclAnalysis.FindExcessiveControl(acl));
        Assert.Contains("owner", finding.Reason);
    }

    [Fact]
    public async Task Dcsync_check_separates_attackers_from_synchronisation_accounts_and_partial_rights()
    {
        var result = await RunAsync("AD-0801");

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("LAB\\svc_backup_sync") && d.Contains("DCSync") && !d.Contains("synchronisation account"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("LAB\\MSOL_4f2a91c3") && d.Contains("synchronisation account"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("LAB\\Reporting Tool") && d.Contains("one of the two"));
        Assert.DoesNotContain(result.FindingDetails, d => d.Contains("Domain Controllers") || d.Contains("ENTERPRISE DOMAIN CONTROLLERS"));
    }

    [Fact]
    public async Task AdminSdHolder_acl_check_reports_the_helpdesk_group()
    {
        var result = await RunAsync("AD-0803");

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.Contains("Helpdesk Tier2") && d.Contains("full control"));
    }

    [Fact]
    public async Task Sensitive_object_check_reports_writedacl_owner_and_dc_ou_delegation_but_not_replication()
    {
        var result = await RunAsync("AD-0802");

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.Contains("Exchange Windows Permissions") && d.Contains("WriteDacl"));
        Assert.Contains(result.FindingDetails, d => d.Contains("Server Admins") && d.Contains("OU=Domain Controllers"));
        Assert.Contains(result.FindingDetails, d => d.Contains("owner") && d.Contains("CN=Domain Admins"));
        Assert.DoesNotContain(result.FindingDetails, d => d.Contains("svc_backup_sync"));
        Assert.DoesNotContain(result.FindingDetails, d => d.Contains("Group Policy Creator Owners"));
        Assert.DoesNotContain(result.FindingDetails, d => d.Contains("Helpdesk Tier2") && d.Contains("AdminSDHolder"));
    }

    [Fact]
    public async Task Ou_delegation_check_flags_broad_groups_and_protected_ous_as_failures_and_full_control_as_warning()
    {
        var result = await RunAsync("AD-0804");

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.Contains("OU=Servers") && d.Contains("Domain Users") && d.Contains("broad"));
        Assert.Contains(result.FindingDetails, d => d.Contains("OU=Servers") && d.Contains("FileOps Team") && d.Contains("protected Tier 0"));
        Assert.Contains(result.FindingDetails, d => d.Contains("OU=Workstations") && d.Contains("Helpdesk Tier2") && !d.Contains("protected"));
    }

    [Fact]
    public async Task Sysvol_check_flags_authenticated_users_with_write_access_and_delegated_script_editors()
    {
        var result = await RunAsync("AD-0906");

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.Contains("Policies") && d.Contains("Authenticated Users") && d.Contains("broad"));
        Assert.Contains(result.FindingDetails, d => d.Contains("scripts") && d.Contains("Script Editors"));
        Assert.DoesNotContain(result.FindingDetails, d => d.Contains("Group Policy Creator Owners"));
        Assert.DoesNotContain(result.FindingDetails, d => d.Contains("NETLOGON"));
    }

    [Fact]
    public async Task Acl_checks_are_not_applicable_without_acl_data()
    {
        var adapter = new EmptyAclAdapter();
        var engine = new AssessmentEngine(
            new Core.Abstractions.IHealthCheck[]
            {
                new Core.Checks.PrivilegedAccess.ReplicationRightsCheck(),
                new Core.Checks.PrivilegedAccess.AdminSdHolderAclCheck(),
                new Core.Checks.PrivilegedAccess.SensitiveObjectAclCheck(),
                new Core.Checks.PrivilegedAccess.OuDelegationCheck(),
                new Core.Checks.Infrastructure.SysvolWritePermissionsCheck()
            },
            new FixedAdapterFactory(adapter));

        var report = await engine.RunAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }));

        Assert.All(report.Results, r => Assert.Equal(CheckOutcome.NotApplicable, r.Outcome));
    }

    private sealed class EmptyAclAdapter : ForwardingAdapter
    {
        public override Task<IReadOnlyCollection<DirectoryObjectAcl>> GetDirectoryAclsAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyCollection<DirectoryObjectAcl>>(Array.Empty<DirectoryObjectAcl>());

        public override Task<IReadOnlyCollection<FileSystemAclInfo>> GetSysvolAclsAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyCollection<FileSystemAclInfo>>(Array.Empty<FileSystemAclInfo>());
    }
}
