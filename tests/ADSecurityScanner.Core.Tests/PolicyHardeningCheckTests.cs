using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Adapters.Helpers;
using ADSecurityScanner.Core.Checks.GroupPolicy;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>
/// Checks that evaluate the effective Group Policy of the domain: logging, Remote Desktop, Defender, secure channel, weak
/// credential options, user rights, restricted groups and tier separation.
/// </summary>
public class PolicyHardeningCheckTests : IDisposable
{
    private const string DomainDn = "DC=x,DC=y";
    private const string DcOu = "OU=Domain Controllers," + DomainDn;
    private const string DomainSid = "S-1-5-21-1-2-3";

    private readonly string _directory = Path.Combine(Path.GetTempPath(), "adsecscan-rights-" + Guid.NewGuid().ToString("N"));

    public PolicyHardeningCheckTests() => Directory.CreateDirectory(_directory);

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private sealed class PolicyAdapter : ForwardingAdapter
    {
        private readonly PolicySettingsSnapshot _policy;

        public PolicyAdapter(PolicySettingsSnapshot policy) => _policy = policy;

        public override Task<PolicySettingsSnapshot> GetPolicySettingsAsync(CancellationToken cancellationToken = default) => Task.FromResult(_policy);
    }

    /// <summary>One GPO with the given values, linked to the domain root or to the Domain Controllers OU.</summary>
    private static PolicySettingsSnapshot Policy(string linkedTo, params PolicyValue[] values)
    {
        var id = Guid.NewGuid();
        return new PolicySettingsSnapshot
        {
            HasData = true,
            DomainDn = DomainDn,
            DomainControllersOuDn = DcOu,
            Gpos = new[] { new GpoPolicySettings { Id = id, Name = "Test policy", Values = values } },
            Containers = new[] { new GpoContainer { DistinguishedName = linkedTo, Links = new[] { new GpoLink(id) } } }
        };
    }

    private static PolicyValue Dword(string key, string name, long value) => new() { Key = key, Name = name.ToLowerInvariant(), Number = value };

    private static PolicyValue Text(string key, string name, string value) => new() { Key = key, Name = name.ToLowerInvariant(), Text = value };

    private static PolicyValue Right(string right, params string[] accounts) => new() { Key = PolicyValue.UserRightsKey, Name = right, Text = string.Join('|', accounts) };

    private static PolicyValue Members(string sid, params string[] accounts) => new() { Key = PolicyValue.GroupMembershipKey, Name = sid.ToLowerInvariant() + "__members", Text = string.Join('|', accounts) };

    private static Task<CheckResult> RunAsync(IHealthCheck check, PolicySettingsSnapshot policy) =>
        check.ExecuteAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }), new PolicyAdapter(policy));

    private static Task<CheckResult> RunSimulatedAsync(IHealthCheck check) =>
        check.ExecuteAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }), new ForwardingAdapter());

    public static IEnumerable<object[]> PolicyChecks() => new[]
    {
        new object[] { new PowerShellLoggingPolicyCheck() }, new object[] { new RdpSessionPolicyCheck() }, new object[] { new DefenderAttackSurfacePolicyCheck() },
        new object[] { new SecureChannelPolicyCheck() }, new object[] { new WeakCredentialOptionsCheck() }, new object[] { new DangerousUserRightsCheck() },
        new object[] { new RestrictedGroupMembershipCheck() }, new object[] { new TierSeparationLogonPolicyCheck() }
    };

    [Theory]
    [MemberData(nameof(PolicyChecks))]
    public async Task Without_policy_data_the_check_is_not_applicable(IHealthCheck check)
    {
        var result = await RunAsync(check, new PolicySettingsSnapshot { HasData = false });

        Assert.Equal(CheckOutcome.NotApplicable, result.Outcome);
    }

    // ---- parsing ----

    [Fact]
    public void Privilege_rights_and_restricted_groups_are_read_from_the_security_template()
    {
        var path = Path.Combine(_directory, "GptTmpl.inf");
        File.WriteAllText(path, """
            [Privilege Rights]
            SeInteractiveLogonRight = *S-1-5-32-544,*S-1-5-32-551,Guest
            SeTrustedCredManAccessPrivilege =
            [Group Membership]
            *S-1-5-32-544__Members = *S-1-5-21-1-2-3-512,Administrator
            *S-1-5-32-544__Memberof =
            """);

        var template = GptTmplParser.Parse(path);
        var rights = UserRightsParser.FromPrivilegeRights(template.PrivilegeRights);
        var groups = UserRightsParser.FromGroupMembership(template.GroupMembership);

        var logon = Assert.Single(rights, v => v.Name == "seinteractivelogonright");
        Assert.Equal("S-1-5-32-544|S-1-5-32-551|Guest", logon.Text);
        Assert.Equal(string.Empty, Assert.Single(rights, v => v.Name == "setrustedcredmanaccessprivilege").Text);
        Assert.Contains(groups, v => v.Name == "s-1-5-32-544__members" && v.Text == "S-1-5-21-1-2-3-512|Administrator");
        Assert.All(rights, v => Assert.Equal(PolicyValue.UserRightsKey, v.Key));
    }

    [Theory]
    [InlineData("S-1-1-0", true)]
    [InlineData("S-1-5-11", true)]
    [InlineData("S-1-5-32-545", true)]
    [InlineData(DomainSid + "-513", true)]
    [InlineData(DomainSid + "-515", true)]
    [InlineData("Everyone", true)]
    [InlineData("NT AUTHORITY\\Authenticated Users", true)]
    [InlineData("BUILTIN\\Users", true)]
    [InlineData("S-1-5-32-544", false)]
    [InlineData(DomainSid + "-512", false)]
    [InlineData(DomainSid + "-1105", false)]
    [InlineData("Administrators", false)]
    [InlineData("CORP\\Helpdesk", false)]
    public void Everyone_like_accounts_are_recognised_by_sid_and_by_name(string account, bool expected)
    {
        Assert.Equal(expected, PolicyAccounts.IsBroad(account));
    }

    [Fact]
    public void Accounts_are_described_by_name_and_split_without_the_sid_marker()
    {
        Assert.Equal("Authenticated Users", PolicyAccounts.Describe("S-1-5-11"));
        Assert.Equal("Domain Admins", PolicyAccounts.Describe(DomainSid + "-512"));
        Assert.Equal("S-1-5-21-9-9-9-1105", PolicyAccounts.Describe("S-1-5-21-9-9-9-1105"));
        Assert.Equal(new[] { "S-1-5-32-544", "Guest" }, UserRightsParser.SplitAccounts("*S-1-5-32-544, \"Guest\" ,,"));
    }

    // ---- AD-0915 ----

    [Fact]
    public async Task Logging_is_enforced_when_all_three_settings_are_enabled_for_the_domain()
    {
        var policy = Policy(DomainDn,
            Dword(PolicyKeys.ScriptBlockLogging, "EnableScriptBlockLogging", 1), Dword(PolicyKeys.ModuleLogging, "EnableModuleLogging", 1),
            Dword(PolicyKeys.ProcessCreationAudit, "ProcessCreationIncludeCmdLine_Enabled", 1));

        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new PowerShellLoggingPolicyCheck(), policy)).Outcome);
    }

    [Fact]
    public async Task Missing_logging_warns_and_a_switched_off_setting_fails()
    {
        var none = await RunAsync(new PowerShellLoggingPolicyCheck(), Policy(DomainDn));
        Assert.Equal(CheckOutcome.Warning, none.Outcome);
        Assert.Equal(3, none.AffectedCount);

        var off = await RunAsync(new PowerShellLoggingPolicyCheck(), Policy(DomainDn, Dword(PolicyKeys.ScriptBlockLogging, "EnableScriptBlockLogging", 0)));
        Assert.Equal(CheckOutcome.Fail, off.Outcome);
        Assert.Contains(off.FindingDetails, d => d.Contains("Script block logging") && d.Contains("switched off"));
    }

    // ---- AD-0910 ----

    [Fact]
    public async Task Remote_desktop_policy_fails_for_disabled_nla_and_native_security_layer_and_warns_for_weaker_settings()
    {
        var failing = await RunAsync(new RdpSessionPolicyCheck(), Policy(DomainDn,
            Dword(PolicyKeys.TerminalServices, "UserAuthentication", 0), Dword(PolicyKeys.TerminalServices, "SecurityLayer", 0)));
        Assert.Equal(CheckOutcome.Fail, failing.Outcome);
        Assert.Equal(2, failing.AffectedCount);

        var warning = await RunAsync(new RdpSessionPolicyCheck(), Policy(DomainDn,
            Dword(PolicyKeys.TerminalServices, "SecurityLayer", 1), Dword(PolicyKeys.TerminalServices, "MinEncryptionLevel", 2)));
        Assert.Equal(CheckOutcome.Warning, warning.Outcome);

        var good = await RunAsync(new RdpSessionPolicyCheck(), Policy(DomainDn,
            Dword(PolicyKeys.TerminalServices, "UserAuthentication", 1), Dword(PolicyKeys.TerminalServices, "SecurityLayer", 2), Dword(PolicyKeys.TerminalServices, "MinEncryptionLevel", 3)));
        Assert.Equal(CheckOutcome.Pass, good.Outcome);
        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new RdpSessionPolicyCheck(), Policy(DomainDn))).Outcome);
    }

    [Fact]
    public async Task Enabling_remote_desktop_on_domain_controllers_by_policy_warns()
    {
        var result = await RunAsync(new RdpSessionPolicyCheck(), Policy(DcOu, Dword(PolicyKeys.TerminalServices, "fDenyTSConnections", 0)));

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.Contains("domain controllers"));
    }

    // ---- AD-0613: null session pipes ----

    private const string LanmanServerKey = @"system\currentcontrolset\services\lanmanserver\parameters";

    [Theory]
    [InlineData("LSARPC|NETLOGON|SAMR", CheckOutcome.Pass)]       // the three pipes of a domain controller (CIS 2.3.10.6)
    [InlineData("lsarpc|samr", CheckOutcome.Pass)]
    [InlineData("LSARPC|NETLOGON|SAMR|browser", CheckOutcome.Warning)]
    [InlineData("spoolss", CheckOutcome.Warning)]
    public async Task Only_null_session_pipes_beyond_the_three_of_a_domain_controller_are_questionable(string pipes, CheckOutcome expected)
    {
        var policy = Policy(DomainDn, Dword(PolicyKeys.Lsa, "RestrictAnonymous", 1), Dword(PolicyKeys.Lsa, "RestrictAnonymousSAM", 1),
            Dword(LanmanServerKey, "RestrictNullSessAccess", 1), Text(LanmanServerKey, "NullSessionPipes", pipes));

        var result = await RunAsync(new AnonymousAccessPolicyCheck(), policy);

        Assert.Equal(expected, result.Outcome);
        if (expected == CheckOutcome.Warning)
        {
            var detail = Assert.Single(result.FindingDetails);
            Assert.DoesNotContain("LSARPC", detail);
            Assert.DoesNotContain("SAMR", detail);
        }
    }

    // ---- AD-0908 ----

    private const string AsrLsass = "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2";
    private const string AsrPsExec = "d1e49aac-8f56-4280-b9ba-993a6d77406c";
    private const string AsrDriver = "56a863a9-875e-4185-98a7-b882c64b5ce5";

    [Theory]
    [InlineData("1", null)]                       // block: the LSASS rule is not mentioned at all
    [InlineData("2", "only in audit mode")]
    [InlineData("6", "only in warn mode")]
    [InlineData("5", "unknown mode (5)")]
    public async Task Asr_modes_other_than_block_are_reported_with_their_mode_on_the_lsass_rule(string mode, string? expectedState)
    {
        var policy = Policy(DomainDn,
            Text(PolicyKeys.DefenderAsrRules, AsrLsass, mode),
            Text(PolicyKeys.DefenderAsrRules, AsrPsExec, "1"),
            Text(PolicyKeys.DefenderAsrRules, AsrDriver, "1"));

        var result = await RunAsync(new DefenderAttackSurfacePolicyCheck(), policy);

        if (expectedState is null)
        {
            Assert.Equal(CheckOutcome.Pass, result.Outcome);
            Assert.Empty(result.FindingDetails);
            return;
        }

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        var detail = Assert.Single(result.FindingDetails);
        Assert.Contains("LSASS", detail);
        Assert.Contains(expectedState, detail);
    }

    [Fact]
    public async Task A_missing_asr_rule_is_not_configured_and_a_disabled_secondary_rule_only_warns()
    {
        var policy = Policy(DomainDn,
            Text(PolicyKeys.DefenderAsrRules, AsrLsass, "1"),
            Text(PolicyKeys.DefenderAsrRules, AsrPsExec, "0"));

        var result = await RunAsync(new DefenderAttackSurfacePolicyCheck(), policy);

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.Equal(2, result.FindingDetails.Count);
        Assert.Contains(result.FindingDetails, d => d.Contains("PsExec") && d.Contains("disabled by"));
        Assert.Contains(result.FindingDetails, d => d.Contains("vulnerable signed drivers") && d.Contains("not configured"));
    }

    [Fact]
    public async Task All_three_asr_rules_in_block_mode_pass_and_a_disabled_lsass_rule_fails()
    {
        var block = Policy(DomainDn,
            Text(PolicyKeys.DefenderAsrRules, "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2", "1"),
            Text(PolicyKeys.DefenderAsrRules, "d1e49aac-8f56-4280-b9ba-993a6d77406c", "1"),
            Text(PolicyKeys.DefenderAsrRules, "56a863a9-875e-4185-98a7-b882c64b5ce5", "1"));
        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new DefenderAttackSurfacePolicyCheck(), block)).Outcome);

        var disabled = await RunAsync(new DefenderAttackSurfacePolicyCheck(), Policy(DomainDn, Text(PolicyKeys.DefenderAsrRules, "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2", "0")));
        Assert.Equal(CheckOutcome.Fail, disabled.Outcome);
    }

    // ---- AD-0911 ----

    [Fact]
    public async Task Secure_channel_policy_fails_when_machine_password_changes_stop_and_warns_for_a_long_password_age()
    {
        var disabled = await RunAsync(new SecureChannelPolicyCheck(), Policy(DomainDn, Dword(PolicyKeys.NetlogonParameters, "DisablePasswordChange", 1)));
        Assert.Equal(CheckOutcome.Fail, disabled.Outcome);

        var refused = await RunAsync(new SecureChannelPolicyCheck(), Policy(DcOu, Dword(PolicyKeys.NetlogonParameters, "RefusePasswordChange", 1)));
        Assert.Equal(CheckOutcome.Fail, refused.Outcome);

        var aged = await RunAsync(new SecureChannelPolicyCheck(), Policy(DomainDn, Dword(PolicyKeys.NetlogonParameters, "MaximumPasswordAge", 180)));
        Assert.Equal(CheckOutcome.Warning, aged.Outcome);

        var good = await RunAsync(new SecureChannelPolicyCheck(), Policy(DomainDn,
            Dword(PolicyKeys.NetlogonParameters, "MaximumPasswordAge", 30), Dword(PolicyKeys.NetlogonParameters, "DisablePasswordChange", 0), Dword(PolicyKeys.NetlogonParameters, "SealSecureChannel", 1)));
        Assert.Equal(CheckOutcome.Pass, good.Outcome);
    }

    // ---- AD-0912 ----

    [Fact]
    public async Task Weak_credential_options_fail_and_the_recovery_console_only_fails_on_domain_controllers()
    {
        var blank = await RunAsync(new WeakCredentialOptionsCheck(), Policy(DomainDn, Dword(PolicyKeys.Lsa, "LimitBlankPasswordUse", 0), Dword(PolicyKeys.Lsa, "NoLMHash", 0)));
        Assert.Equal(CheckOutcome.Fail, blank.Outcome);
        Assert.Equal(2, blank.AffectedCount);

        var onDc = await RunAsync(new WeakCredentialOptionsCheck(), Policy(DcOu, Dword(PolicyKeys.RecoveryConsole, "SecurityLevel", 1)));
        Assert.Equal(CheckOutcome.Fail, onDc.Outcome);

        var elsewhere = await RunAsync(new WeakCredentialOptionsCheck(), Policy("OU=Workstations," + DomainDn, Dword(PolicyKeys.RecoveryConsole, "SecurityLevel", 1)));
        Assert.Equal(CheckOutcome.Warning, elsewhere.Outcome);

        var secure = await RunAsync(new WeakCredentialOptionsCheck(), Policy(DomainDn, Dword(PolicyKeys.Lsa, "LimitBlankPasswordUse", 1), Dword(PolicyKeys.Lsa, "NoLMHash", 1)));
        Assert.Equal(CheckOutcome.Pass, secure.Outcome);
    }

    // ---- AD-0913 ----

    [Fact]
    public async Task Powerful_rights_for_broad_groups_fail_and_named_administrative_groups_do_not()
    {
        var broad = await RunAsync(new DangerousUserRightsCheck(), Policy("OU=Servers," + DomainDn, Right("sedebugprivilege", "S-1-5-32-544", "S-1-5-11")));
        Assert.Equal(CheckOutcome.Fail, broad.Outcome);
        Assert.Contains(broad.FindingDetails, d => d.Contains("Debug programs") && d.Contains("Authenticated Users"));

        var admins = await RunAsync(new DangerousUserRightsCheck(), Policy(DomainDn, Right("sedebugprivilege", "S-1-5-32-544"), Right("seloaddriverprivilege", "S-1-5-32-544", "S-1-5-32-550")));
        Assert.Equal(CheckOutcome.Pass, admins.Outcome);
    }

    [Fact]
    public async Task Logon_rights_are_judged_for_domain_controllers_only()
    {
        var onDc = await RunAsync(new DangerousUserRightsCheck(), Policy(DcOu, Right("seinteractivelogonright", "S-1-5-32-544", "S-1-5-32-545")));
        Assert.Equal(CheckOutcome.Fail, onDc.Outcome);
        Assert.Contains(onDc.FindingDetails, d => d.Contains("log on locally") && d.Contains("Users"));

        var workstations = await RunAsync(new DangerousUserRightsCheck(), Policy("OU=Workstations," + DomainDn, Right("seinteractivelogonright", "S-1-5-32-545")));
        Assert.Equal(CheckOutcome.Pass, workstations.Outcome);
    }

    [Fact]
    public async Task The_credential_manager_right_warns_when_anybody_holds_it_and_an_empty_list_is_fine()
    {
        var held = await RunAsync(new DangerousUserRightsCheck(), Policy(DomainDn, Right("setrustedcredmanaccessprivilege", "S-1-5-21-1-2-3-1105")));
        Assert.Equal(CheckOutcome.Warning, held.Outcome);

        var empty = await RunAsync(new DangerousUserRightsCheck(), Policy(DomainDn, Right("setrustedcredmanaccessprivilege")));
        Assert.Equal(CheckOutcome.Pass, empty.Outcome);
    }

    // ---- AD-0914 ----

    [Fact]
    public async Task Everyone_like_members_in_local_administrators_fail_and_in_remote_desktop_users_warn()
    {
        var admins = await RunAsync(new RestrictedGroupMembershipCheck(), Policy("OU=Servers," + DomainDn, Members("S-1-5-32-544", DomainSid + "-512", DomainSid + "-513")));
        Assert.Equal(CheckOutcome.Fail, admins.Outcome);
        Assert.Contains(admins.FindingDetails, d => d.StartsWith("Administrators") && d.Contains("Domain Users"));

        var rdp = await RunAsync(new RestrictedGroupMembershipCheck(), Policy(DomainDn, Members("S-1-5-32-555", "S-1-5-11")));
        Assert.Equal(CheckOutcome.Warning, rdp.Outcome);

        var named = await RunAsync(new RestrictedGroupMembershipCheck(), Policy(DomainDn, Members("S-1-5-32-544", DomainSid + "-512", DomainSid + "-1105")));
        Assert.Equal(CheckOutcome.Pass, named.Outcome);
    }

    // ---- AD-1101 ----

    [Fact]
    public async Task Tier_separation_needs_both_groups_denied_for_both_logon_types()
    {
        var complete = await RunAsync(new TierSeparationLogonPolicyCheck(), Policy("OU=Workstations," + DomainDn,
            Right("sedenyinteractivelogonright", DomainSid + "-512", DomainSid + "-519"),
            Right("sedenyremoteinteractivelogonright", DomainSid + "-512", DomainSid + "-519")));
        Assert.Equal(CheckOutcome.Pass, complete.Outcome);

        var partial = await RunAsync(new TierSeparationLogonPolicyCheck(), Policy("OU=Workstations," + DomainDn, Right("sedenyinteractivelogonright", DomainSid + "-512")));
        Assert.Equal(CheckOutcome.Warning, partial.Outcome);
        Assert.Contains("incomplete", partial.Summary);

        var none = await RunAsync(new TierSeparationLogonPolicyCheck(), Policy(DomainDn));
        Assert.Equal(CheckOutcome.Warning, none.Outcome);
        Assert.Contains("No Group Policy denies", none.Summary);
        Assert.Equal(4, none.AffectedCount);
    }

    [Fact]
    public async Task Tier_separation_recognises_the_groups_by_name_too()
    {
        var result = await RunAsync(new TierSeparationLogonPolicyCheck(), Policy("OU=Workstations," + DomainDn,
            Right("sedenyinteractivelogonright", "Domain Admins", "Enterprise Admins"),
            Right("sedenyremoteinteractivelogonright", "CORP\\Domain Admins", "CORP\\Enterprise Admins")));

        Assert.Equal(CheckOutcome.Pass, result.Outcome);
    }

    // ---- simulation ----

    [Fact]
    public async Task The_simulated_domain_triggers_every_new_policy_check()
    {
        var outcomes = new Dictionary<string, CheckOutcome>
        {
            ["AD-0915"] = (await RunSimulatedAsync(new PowerShellLoggingPolicyCheck())).Outcome,
            ["AD-0910"] = (await RunSimulatedAsync(new RdpSessionPolicyCheck())).Outcome,
            ["AD-0908"] = (await RunSimulatedAsync(new DefenderAttackSurfacePolicyCheck())).Outcome,
            ["AD-0911"] = (await RunSimulatedAsync(new SecureChannelPolicyCheck())).Outcome,
            ["AD-0912"] = (await RunSimulatedAsync(new WeakCredentialOptionsCheck())).Outcome,
            ["AD-0913"] = (await RunSimulatedAsync(new DangerousUserRightsCheck())).Outcome,
            ["AD-0914"] = (await RunSimulatedAsync(new RestrictedGroupMembershipCheck())).Outcome,
            ["AD-1101"] = (await RunSimulatedAsync(new TierSeparationLogonPolicyCheck())).Outcome
        };

        Assert.All(outcomes, pair => Assert.True(pair.Value is CheckOutcome.Fail or CheckOutcome.Warning, $"{pair.Key} was {pair.Value}"));
    }
}
