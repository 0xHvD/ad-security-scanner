using ADSecurityScanner.Core.Adapters.Helpers;
using ADSecurityScanner.Core.Checks.GroupPolicy;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>
/// The status objects of the first-generation checks, derived from the effective Group Policy.
/// </summary>
public class PolicyStatusBuilderTests
{
    private const string DomainDn = "DC=x,DC=y";
    private const string DcOu = "OU=Domain Controllers," + DomainDn;

    private static PolicyValue Dword(string key, string name, long value) => new() { Key = key, Name = name.ToLowerInvariant(), Number = value };

    private static PolicyValue Text(string key, string name, string value) => new() { Key = key, Name = name.ToLowerInvariant(), Text = value };

    private static PolicyValue Audit(string guid, int setting) => new() { Key = PolicyValue.AdvancedAuditKey, Name = guid, Number = setting };

    /// <summary>One GPO linked to the domain root with <paramref name="domainValues"/> and one linked to the Domain Controllers OU.</summary>
    private static PolicySettingsSnapshot Policy(PolicyValue[]? domainValues = null, PolicyValue[]? dcValues = null)
    {
        var domainGpo = Guid.NewGuid();
        var dcGpo = Guid.NewGuid();
        return new PolicySettingsSnapshot
        {
            HasData = true,
            DomainDn = DomainDn,
            DomainControllersOuDn = DcOu,
            Gpos = new[]
            {
                new GpoPolicySettings { Id = domainGpo, Name = "Domain policy", Values = domainValues ?? Array.Empty<PolicyValue>() },
                new GpoPolicySettings { Id = dcGpo, Name = "DC policy", Values = dcValues ?? Array.Empty<PolicyValue>() }
            },
            Containers = new[]
            {
                new GpoContainer { DistinguishedName = DomainDn, Links = new[] { new GpoLink(domainGpo) } },
                new GpoContainer { DistinguishedName = DcOu, Links = new[] { new GpoLink(dcGpo) } }
            }
        };
    }

    private static readonly PolicySettingsSnapshot Unreadable = new() { HasData = false, Detail = "no access" };

    // ---- audit ----

    private static DirectoryObjectAcl Watched(DirectoryAclKind kind, bool readable, bool logs) => new()
    {
        DistinguishedName = "CN=x," + DomainDn,
        Kind = kind,
        AuditCollected = readable,
        AuditEntries = logs
            ? new[] { new DirectoryAuditEntry { Principal = "Everyone", PrincipalSid = "S-1-1-0", Success = true, Rights = DirectoryAccessRights.WriteProperty } }
            : Array.Empty<DirectoryAuditEntry>()
    };

    [Fact]
    public void Audit_status_reads_subcategories_logging_values_and_sacl_coverage()
    {
        var dc = new[]
        {
            Audit("0cce923c-69ae-11d9-bed3-505054503030", 1),
            Audit("0cce9237-69ae-11d9-bed3-505054503030", 3),
            Audit("0cce922b-69ae-11d9-bed3-505054503030", 1),
            Dword(PolicyKeys.Lsa, "SCENoApplyLegacyAuditPolicy", 1),
            Dword(PolicyKeys.ProcessCreationAudit, "ProcessCreationIncludeCmdLine_Enabled", 1),
            Dword(PolicyKeys.ScriptBlockLogging, "EnableScriptBlockLogging", 1),
            Dword(PolicyKeys.ModuleLogging, "EnableModuleLogging", 1)
        };

        var status = PolicyStatusBuilder.Audit(Policy(dcValues: dc), new[] { Watched(DirectoryAclKind.DomainRoot, true, true), Watched(DirectoryAclKind.AdminSdHolder, true, true) });

        Assert.True(status.HasData);
        Assert.True(status.ForceAdvancedAuditPolicy);
        Assert.True(status.DirectoryServiceChangesEnabled);
        Assert.True(status.SecurityGroupManagementEnabled);
        Assert.True(status.ProcessCreationEnabled);
        Assert.True(status.CommandLineLoggingEnabled);
        Assert.True(status.ScriptBlockLoggingEnabled);
        Assert.True(status.ModuleLoggingEnabled);
        Assert.False(status.TranscriptionEnabled);
        Assert.True(status.SaclReadable);
        Assert.True(status.TierZeroSaclCoverage);
    }

    [Fact]
    public void Audit_status_separates_missing_sacl_entries_from_unreadable_sacls_and_unreadable_policy()
    {
        var missing = PolicyStatusBuilder.Audit(Policy(), new[] { Watched(DirectoryAclKind.DomainRoot, true, true), Watched(DirectoryAclKind.AdminSdHolder, true, false) });
        Assert.True(missing.SaclReadable);
        Assert.False(missing.TierZeroSaclCoverage);
        Assert.False(missing.DirectoryServiceChangesEnabled);

        var unreadable = PolicyStatusBuilder.Audit(Policy(), new[] { Watched(DirectoryAclKind.DomainRoot, false, false) });
        Assert.False(unreadable.SaclReadable);

        var noObjects = PolicyStatusBuilder.Audit(Policy(), Array.Empty<DirectoryObjectAcl>());
        Assert.False(noObjects.SaclReadable);

        var noPolicy = PolicyStatusBuilder.Audit(Unreadable, Array.Empty<DirectoryObjectAcl>());
        Assert.False(noPolicy.HasData);
        Assert.Contains("no access", noPolicy.Detail);
    }

    // ---- Remote Desktop ----

    [Fact]
    public void Rdp_that_no_policy_enables_is_not_a_tier_zero_finding()
    {
        var status = PolicyStatusBuilder.Rdp(Policy(), Array.Empty<GroupPolicyObject>());

        Assert.True(status.HasData);
        Assert.False(status.TierZeroRdpEnabled);
        Assert.True(status.NlaRequiredOnTierZero);
        Assert.True(status.NlaRequiredEverywhere);   // the default of Windows Server 2012 and later
        Assert.False(status.EncryptedRpcRequired);
        Assert.False(status.RemoteCredentialGuardRequired);
    }

    [Fact]
    public void Rdp_enabled_by_policy_needs_nla_and_domain_wide_settings_are_read_from_the_domain_gpo()
    {
        var domain = new[]
        {
            Dword(PolicyKeys.TerminalServices, "UserAuthentication", 1),
            Dword(PolicyKeys.TerminalServices, "fEncryptRPCTraffic", 1),
            Dword(PolicyKeys.TerminalServices, "fPromptForPassword", 1),
            Dword(@"software\policies\microsoft\windows\credentialsdelegation", "RestrictedRemoteAdministration", 1)
        };
        var enabledWithoutNla = PolicyStatusBuilder.Rdp(Policy(dcValues: new[] { Dword(PolicyKeys.TerminalServices, "fDenyTSConnections", 0) }), Array.Empty<GroupPolicyObject>());
        Assert.True(enabledWithoutNla.TierZeroRdpEnabled);
        Assert.True(enabledWithoutNla.NlaRequiredOnTierZero);   // not configured: the OS default requires NLA
        Assert.Contains("enables Remote Desktop", enabledWithoutNla.Detail);

        var nlaOff = PolicyStatusBuilder.Rdp(Policy(dcValues: new[] { Dword(PolicyKeys.TerminalServices, "fDenyTSConnections", 0), Dword(PolicyKeys.TerminalServices, "UserAuthentication", 0) }), Array.Empty<GroupPolicyObject>());
        Assert.False(nlaOff.NlaRequiredOnTierZero);   // only an explicit 0 turns it off

        var hardened = PolicyStatusBuilder.Rdp(Policy(domainValues: domain, dcValues: new[] { Dword(PolicyKeys.TerminalServices, "fDenyTSConnections", 0) }), Array.Empty<GroupPolicyObject>());
        Assert.True(hardened.TierZeroRdpEnabled);
        Assert.True(hardened.NlaRequiredOnTierZero);
        Assert.True(hardened.NlaRequiredEverywhere);
        Assert.True(hardened.EncryptedRpcRequired);
        Assert.True(hardened.PromptForPassword);
        Assert.True(hardened.RemoteCredentialGuardRequired);
    }

    [Fact]
    public void Broad_remote_desktop_users_come_from_group_policy_preferences()
    {
        var gpo = new GroupPolicyObject(Guid.NewGuid(), "Workstations", AdministrativeTier.Tier2, new[] { "OU=W" },
            Array.Empty<GpoPermissionEntry>(), Array.Empty<GpoPermissionEntry>(),
            new[] { new LocalGroupPolicyAction("Remote Desktop Users", LocalGroupActionType.Add, new[] { "Domain Users", "helpdesk" }, AdministrativeTier.Tier2, "all") });

        var status = PolicyStatusBuilder.Rdp(Policy(), new[] { gpo });

        Assert.True(status.TierOneBroadRdp);
        Assert.Equal(new[] { "Domain Users" }, status.BroadRdpPrincipals.OrderBy(p => p));   // a named support group is not a broad principal
        Assert.False(PolicyStatusBuilder.Rdp(Unreadable, new[] { gpo }).HasData);
    }

    [Fact]
    public void Only_broad_non_removed_remote_desktop_members_count_as_broad()
    {
        var named = new GroupPolicyObject(Guid.NewGuid(), "Support", AdministrativeTier.Tier2, new[] { "OU=W" },
            Array.Empty<GpoPermissionEntry>(), Array.Empty<GpoPermissionEntry>(),
            new[] { new LocalGroupPolicyAction("Remote Desktop Users", LocalGroupActionType.Add, new[] { @"CORP\Tier1-RDP-Admins" }, AdministrativeTier.Tier2, "all") });
        var removal = new GroupPolicyObject(Guid.NewGuid(), "Hardening", AdministrativeTier.Tier2, new[] { "OU=W" },
            Array.Empty<GpoPermissionEntry>(), Array.Empty<GpoPermissionEntry>(),
            new[] { new LocalGroupPolicyAction("Remote Desktop Users (built-in)", LocalGroupActionType.Remove, new[] { "Domain Users" }, AdministrativeTier.Tier2, "all") });

        var status = PolicyStatusBuilder.Rdp(Policy(), new[] { named, removal });

        Assert.False(status.TierOneBroadRdp);
        Assert.Empty(status.BroadRdpPrincipals);
    }

    // ---- hardened UNC paths and SMB signing ----

    [Fact]
    public void Unc_status_needs_both_hardening_flags_and_treats_the_dc_signing_default_as_required()
    {
        var domain = new[]
        {
            Text(@"software\policies\microsoft\windows\networkprovider\hardenedpaths", @"\\*\SYSVOL", "RequireMutualAuthentication=1, RequireIntegrity=1"),
            Text(@"software\policies\microsoft\windows\networkprovider\hardenedpaths", @"\\*\NETLOGON", "RequireMutualAuthentication=1"),
            Dword(PolicyKeys.LanmanWorkstation, "RequireSecuritySignature", 1)
        };

        var status = PolicyStatusBuilder.Unc(Policy(domainValues: domain));

        Assert.True(status.SysvolHardened);
        Assert.False(status.NetlogonHardened);
        Assert.True(status.ServerSmbSigningRequired);
        Assert.True(status.ClientSmbSigningRequired);
        Assert.Contains("NETLOGON", status.Detail);

        var off = PolicyStatusBuilder.Unc(Policy(dcValues: new[] { Dword(PolicyKeys.LanmanServer, "RequireSecuritySignature", 0) }));
        Assert.False(off.ServerSmbSigningRequired);
        Assert.False(off.ClientSmbSigningRequired);
        Assert.False(PolicyStatusBuilder.Unc(Unreadable).HasData);
    }

    // ---- script engines ----

    [Fact]
    public void Script_engine_status_leaves_egress_unknown_and_detects_application_control_policies()
    {
        var none = PolicyStatusBuilder.ScriptEngines(Policy(dcValues: new[] { Dword(PolicyKeys.ScriptBlockLogging, "EnableScriptBlockLogging", 1) }));
        Assert.True(none.PowerShellLoggingEnabled);
        Assert.Null(none.TierZeroInternetBlocked);
        Assert.Null(none.TierOneInternetBlocked);
        Assert.Null(none.AppControlEnforced);
        Assert.False(none.ProtectedEventLoggingEnabled);

        var appLocker = PolicyStatusBuilder.ScriptEngines(Policy(domainValues: new[] { Text(@"software\policies\microsoft\windows\srpv2\exe\1234", "Value", "<FilePathRule />"), Dword(@"software\policies\microsoft\windows\srpv2\exe", "EnforcementMode", 1) }));
        Assert.True(appLocker.AppControlEnforced);

        var auditOnly = PolicyStatusBuilder.ScriptEngines(Policy(domainValues: new[] { Dword(@"software\policies\microsoft\windows\srpv2\exe", "EnforcementMode", 0) }));
        Assert.Null(auditOnly.AppControlEnforced);   // AppLocker in audit mode enforces nothing

        var wdac = PolicyStatusBuilder.ScriptEngines(Policy(domainValues: new[] { Text(PolicyKeys.DeviceGuard, "ConfigCIPolicyFilePath", @"\\x\policy.p7b") }));
        Assert.True(wdac.AppControlEnforced);

        var protectedLog = PolicyStatusBuilder.ScriptEngines(Policy(dcValues: new[] { Dword(@"software\policies\microsoft\windows\eventlog\protectedeventlogging", "EnableProtectedEventLogging", 1) }));
        Assert.True(protectedLog.ProtectedEventLoggingEnabled);
        Assert.False(PolicyStatusBuilder.ScriptEngines(Unreadable).HasData);
    }

    [Fact]
    public void Application_control_in_a_gpo_that_is_not_linked_does_not_count()
    {
        var policy = Policy() with
        {
            Gpos = new[] { new GpoPolicySettings { Id = Guid.NewGuid(), Name = "unlinked", Values = new[] { Text(@"software\policies\microsoft\windows\srpv2\exe\1", "Value", "x") } } }
        };

        Assert.Null(PolicyStatusBuilder.ScriptEngines(policy).AppControlEnforced);
    }

    // ---- name resolution ----

    [Fact]
    public void Name_resolution_status_knows_llmnr_and_leaves_netbios_and_wpad_unknown()
    {
        var on = PolicyStatusBuilder.NameResolution(Policy());
        Assert.True(on.HasData);
        Assert.False(on.LlmnrDisabled);
        Assert.Null(on.NetbiosDisabled);
        Assert.Null(on.WpadHardened);

        var off = PolicyStatusBuilder.NameResolution(Policy(domainValues: new[] { Dword(@"software\policies\microsoft\windows nt\dnsclient", "EnableMulticast", 0) }));
        Assert.True(off.LlmnrDisabled);
        Assert.False(PolicyStatusBuilder.NameResolution(Unreadable).HasData);
    }

    // ---- protocols ----

    [Fact]
    public void Protocol_status_flags_only_what_is_configured_or_known_to_be_weak_by_default()
    {
        var unconfigured = PolicyStatusBuilder.Protocols(Policy());
        Assert.True(unconfigured.HasData);
        Assert.False(unconfigured.LmHashEnabled);
        Assert.True(unconfigured.NtlmV1Enabled);
        Assert.False(unconfigured.Smb1Enabled);
        Assert.False(unconfigured.Tls10Enabled);
        Assert.Contains(unconfigured.AdditionalFindings, f => f.Contains("default of 3"));

        var hardened = PolicyStatusBuilder.Protocols(Policy(dcValues: new[] { Dword(PolicyKeys.Lsa, "LmCompatibilityLevel", 5), Dword(PolicyKeys.Lsa, "NoLMHash", 1) }));
        Assert.False(hardened.NtlmV1Enabled);
        Assert.False(hardened.LmHashEnabled);
        Assert.Empty(hardened.AdditionalFindings);
    }

    [Fact]
    public void Protocol_status_reports_explicit_weak_settings()
    {
        var dc = new[]
        {
            Dword(PolicyKeys.Lsa, "LmCompatibilityLevel", 1),
            Dword(PolicyKeys.Lsa, "NoLMHash", 0),
            Dword(PolicyKeys.LanmanServer, "SMB1", 1),
            Dword(@"system\currentcontrolset\control\securityproviders\schannel\protocols\tls 1.0\server", "Enabled", 1),
            Dword(@"system\currentcontrolset\control\securityproviders\schannel\protocols\tls 1.1\server", "Enabled", 0)
        };

        var status = PolicyStatusBuilder.Protocols(Policy(dcValues: dc));

        Assert.True(status.LmHashEnabled);
        Assert.True(status.NtlmV1Enabled);
        Assert.True(status.Smb1Enabled);
        Assert.True(status.Tls10Enabled);
        Assert.False(status.Tls11Enabled);
        Assert.Contains(status.AdditionalFindings, f => f.Contains("NoLMHash = 0"));
        Assert.Contains(status.AdditionalFindings, f => f.Contains("TLS 1.0"));
        Assert.False(PolicyStatusBuilder.Protocols(Unreadable).HasData);
    }
}
