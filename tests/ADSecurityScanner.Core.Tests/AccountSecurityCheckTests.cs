using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.AccountSecurity;
using ADSecurityScanner.Core.Checks.PrivilegedAccess;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>
/// Pass / warning / fail logic of the account checks, driven by small hand-made account lists.
/// </summary>
public class AccountSecurityCheckTests
{
    private static DateTimeOffset Now => DateTimeOffset.UtcNow;   // read when used: a value fixed at class load drifts away from the clock of the check

    private sealed class AccountsAdapter : ForwardingAdapter
    {
        private readonly IReadOnlyCollection<UserAccountInfo> _users;
        private readonly PasswordPolicyInfo? _policy;

        public AccountsAdapter(IReadOnlyCollection<UserAccountInfo> users, PasswordPolicyInfo? policy = null)
        {
            _users = users;
            _policy = policy;
        }

        public override Task<IReadOnlyCollection<UserAccountInfo>> GetUserAccountsAsync(CancellationToken cancellationToken = default) => Task.FromResult(_users);

        public override Task<PasswordPolicyInfo> GetPasswordPolicyAsync(CancellationToken cancellationToken = default) =>
            _policy is null ? base.GetPasswordPolicyAsync(cancellationToken) : Task.FromResult(_policy);
    }

    private static UserAccountInfo User(
        string name,
        bool enabled = true,
        bool neverExpires = false,
        bool notRequired = false,
        bool service = false,
        DateTimeOffset? lastLogon = null,
        bool neverLoggedOn = false,
        DateTimeOffset? whenCreated = null,
        string[]? groups = null,
        bool noPreAuth = false,
        bool unconstrained = false,
        string[]? delegationTargets = null,
        bool rbcd = false,
        bool shadow = false,
        int encryptionTypes = 0x18,
        string[]? spns = null) =>
        new(name, enabled, neverExpires, notRequired, service, neverLoggedOn ? null : lastLogon ?? Now.AddDays(-1), groups ?? new[] { "Domain Users" },
            doNotRequirePreAuthentication: noPreAuth,
            trustedForDelegation: unconstrained,
            supportedEncryptionTypes: encryptionTypes,
            servicePrincipalNames: spns,
            delegationTargets: delegationTargets,
            hasResourceBasedDelegation: rbcd,
            hasShadowCredentials: shadow)
        { WhenCreated = whenCreated };

    private static Task<CheckResult> RunAsync(IHealthCheck check, params UserAccountInfo[] users) =>
        check.ExecuteAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }), new AccountsAdapter(users));

    // ---- inactive accounts (AD-0401) ----

    [Fact]
    public async Task Inactive_accounts_are_enabled_users_without_a_logon_in_90_days_or_without_any_logon()
    {
        var result = await RunAsync(new InactiveUserAccountsCheck(),
            User("recent", lastLogon: Now.AddDays(-10)),
            User("stale", lastLogon: Now.AddDays(-120)),
            User("never", neverLoggedOn: true),
            User("disabled-stale", enabled: false, lastLogon: Now.AddDays(-400)));

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.Equal(2, result.AffectedCount);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("stale"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("never") && d.EndsWith("never"));
        Assert.DoesNotContain(result.FindingDetails, d => d.StartsWith("recent") || d.StartsWith("disabled-stale"));
    }

    [Fact]
    public async Task An_account_that_never_logged_on_is_judged_by_its_creation_date()
    {
        var result = await RunAsync(new InactiveUserAccountsCheck(),
            User("new-hire", neverLoggedOn: true, whenCreated: Now.AddDays(-10)),
            User("forgotten", neverLoggedOn: true, whenCreated: Now.AddDays(-200)));

        var detail = Assert.Single(result.FindingDetails);
        Assert.StartsWith("forgotten", detail);
        Assert.Contains("never (created", detail);
    }

    [Fact]
    public async Task Inactive_account_check_passes_when_everybody_logged_on_recently_and_is_not_applicable_without_data()
    {
        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new InactiveUserAccountsCheck(), User("a"), User("b", lastLogon: Now.AddDays(-89)))).Outcome);
        Assert.Equal(CheckOutcome.NotApplicable, (await RunAsync(new InactiveUserAccountsCheck())).Outcome);
    }

    // ---- password never expires (AD-0206) ----

    [Fact]
    public async Task Non_expiring_passwords_fail_for_enabled_accounts_only_and_long_lists_are_truncated()
    {
        var users = Enumerable.Range(1, 25).Select(i => User($"u{i:00}", neverExpires: true)).Append(User("off", enabled: false, neverExpires: true)).ToArray();

        var result = await RunAsync(new PasswordNeverExpiresCheck(), users);

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Equal(25, result.AffectedCount);
        Assert.Equal(21, result.FindingDetails.Count);
        Assert.Contains(result.FindingDetails, d => d.Contains("5 additional"));
        Assert.DoesNotContain(result.FindingDetails, d => d.StartsWith("off"));
    }

    [Fact]
    public async Task Password_never_expires_passes_when_no_enabled_account_has_the_flag()
    {
        var result = await RunAsync(new PasswordNeverExpiresCheck(), User("a"), User("b", enabled: false, neverExpires: true));

        Assert.Equal(CheckOutcome.Pass, result.Outcome);
    }

    // ---- password not required (AD-0207) ----

    [Fact]
    public async Task Password_not_required_fails_for_users_warns_for_service_accounts_only_and_passes_otherwise()
    {
        Assert.Equal(CheckOutcome.Fail, (await RunAsync(new PasswordNotRequiredCheck(), User("u", notRequired: true), User("s", notRequired: true, service: true))).Outcome);
        Assert.Equal(CheckOutcome.Warning, (await RunAsync(new PasswordNotRequiredCheck(), User("s", notRequired: true, service: true))).Outcome);
        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new PasswordNotRequiredCheck(), User("a"), User("off", enabled: false, notRequired: true))).Outcome);
    }

    // ---- Kerberoasting (AD-0501) ----

    [Theory]
    [InlineData(0, true)]    // attribute missing: RC4 only
    [InlineData(0x01, true)] // DES-CBC-CRC
    [InlineData(0x04, true)] // RC4
    [InlineData(0x07, true)] // DES + RC4
    [InlineData(0x08, false)] // AES128
    [InlineData(0x10, false)] // AES256
    [InlineData(0x1C, true)] // RC4 + AES: a ticket can still be requested with RC4
    [InlineData(0x18, false)] // AES128 + AES256 only
    public async Task Kerberoasting_depends_on_aes_support_of_spn_accounts(int encryptionTypes, bool vulnerable)
    {
        var result = await RunAsync(new KerberoastingExposureCheck(), User("svc", service: true, spns: new[] { "HTTP/app" }, encryptionTypes: encryptionTypes));

        Assert.Equal(vulnerable ? CheckOutcome.Warning : CheckOutcome.Pass, result.Outcome);
    }

    [Fact]
    public async Task Kerberoastable_accounts_in_tier_zero_groups_fail()
    {
        var result = await RunAsync(new KerberoastingExposureCheck(),
            User("svc", service: true, spns: new[] { "HTTP/app" }, encryptionTypes: 4, groups: new[] { "Domain Admins" }));

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
    }

    [Fact]
    public async Task Accounts_without_spn_or_disabled_accounts_are_not_kerberoastable()
    {
        var result = await RunAsync(new KerberoastingExposureCheck(),
            User("plain", encryptionTypes: 4),
            User("off", enabled: false, spns: new[] { "HTTP/app" }, encryptionTypes: 4));

        Assert.Equal(CheckOutcome.Pass, result.Outcome);
    }

    // ---- AS-REP roasting (AD-0208) ----

    [Fact]
    public async Task Missing_preauthentication_warns_and_fails_for_tier_zero_members()
    {
        Assert.Equal(CheckOutcome.Warning, (await RunAsync(new AsRepRoastableAccountsCheck(), User("x", noPreAuth: true))).Outcome);
        Assert.Equal(CheckOutcome.Fail, (await RunAsync(new AsRepRoastableAccountsCheck(), User("x", noPreAuth: true, groups: new[] { "Enterprise Admins" }))).Outcome);
        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new AsRepRoastableAccountsCheck(), User("x", enabled: false, noPreAuth: true), User("y"))).Outcome);
    }

    // ---- delegation (AD-0701 / AD-0702 / AD-0810) ----

    [Fact]
    public async Task Unconstrained_delegation_warns_and_fails_for_tier_zero_members()
    {
        Assert.Equal(CheckOutcome.Warning, (await RunAsync(new UnconstrainedDelegationCheck(), User("x", unconstrained: true))).Outcome);
        Assert.Equal(CheckOutcome.Fail, (await RunAsync(new UnconstrainedDelegationCheck(), User("x", unconstrained: true, groups: new[] { "Domain Admins" }))).Outcome);
        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new UnconstrainedDelegationCheck(), User("x"))).Outcome);
    }

    [Fact]
    public async Task Constrained_and_resource_based_delegation_are_both_reported()
    {
        var result = await RunAsync(new ConstrainedDelegationCheck(),
            User("a", delegationTargets: new[] { "cifs/file" }), User("b", rbcd: true), User("c"));

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("a"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("b"));
        Assert.DoesNotContain(result.FindingDetails, d => d.StartsWith("c"));
        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new ConstrainedDelegationCheck(), User("c"))).Outcome);
    }

    [Fact]
    public async Task Shadow_credentials_are_reported_for_every_account_that_carries_key_material()
    {
        var result = await RunAsync(new ShadowCredentialsCheck(), User("a", shadow: true), User("b"));

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.Equal(1, result.AffectedCount ?? result.FindingDetails.Count);
        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new ShadowCredentialsCheck(), User("b"))).Outcome);
    }

    // ---- Domain Admins membership (AD-0301) ----

    [Fact]
    public async Task Direct_domain_admin_members_fail_for_users_and_warn_for_service_accounts()
    {
        var domainAdmins = new[] { "Domain Admins" };

        Assert.Equal(CheckOutcome.Fail, (await RunAsync(new DomainAdminsMembershipCheck(), User("u", groups: domainAdmins))).Outcome);
        Assert.Equal(CheckOutcome.Warning, (await RunAsync(new DomainAdminsMembershipCheck(), User("s", service: true, groups: domainAdmins))).Outcome);
        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new DomainAdminsMembershipCheck(), User("plain"))).Outcome);
    }

    // ---- password policy (AD-0201) ----

    private static PasswordPolicyInfo Policy(int length = 14, int history = 24, int maxAgeDays = 0, int minAgeDays = 1, bool complexity = true) =>
        new(length, history, TimeSpan.FromDays(maxAgeDays), TimeSpan.FromDays(minAgeDays), complexity, false);

    private static Task<CheckResult> RunPolicyAsync(IHealthCheck check, PasswordPolicyInfo policy) =>
        check.ExecuteAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }), new AccountsAdapter(Array.Empty<UserAccountInfo>(), policy));

    [Fact]
    public async Task A_policy_at_the_baseline_passes()
    {
        Assert.Equal(CheckOutcome.Pass, (await RunPolicyAsync(new WeakPasswordPolicyCheck(), Policy())).Outcome);
    }

    [Fact]
    public async Task Up_to_two_deviations_warn_and_more_than_two_fail()
    {
        var one = await RunPolicyAsync(new WeakPasswordPolicyCheck(), Policy(length: 8));
        Assert.Equal(CheckOutcome.Warning, one.Outcome);
        Assert.Contains(one.FindingDetails, d => d.Contains("Minimum length is 8"));

        Assert.Equal(CheckOutcome.Warning, (await RunPolicyAsync(new WeakPasswordPolicyCheck(), Policy(length: 8, history: 5))).Outcome);
        Assert.Equal(CheckOutcome.Fail, (await RunPolicyAsync(new WeakPasswordPolicyCheck(), Policy(length: 8, history: 5, complexity: false))).Outcome);
    }

    [Fact]
    public async Task Passwords_that_never_expire_are_the_recommended_state()
    {
        // 0 = passwords never expire: they are changed on events, not on a schedule
        var result = await RunPolicyAsync(new WeakPasswordPolicyCheck(), Policy(maxAgeDays: 0));

        Assert.Equal(CheckOutcome.Pass, result.Outcome);
    }

    [Theory]
    [InlineData(60)]
    [InlineData(90)]
    [InlineData(365)]
    [InlineData(730)]
    public async Task Any_time_based_expiry_is_reported_as_a_warning_without_a_target_value(int maxAgeDays)
    {
        var result = await RunPolicyAsync(new WeakPasswordPolicyCheck(), Policy(maxAgeDays: maxAgeDays));

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        var detail = Assert.Single(result.FindingDetails);
        Assert.Contains($"The maximum password age is {maxAgeDays} days", detail);
        Assert.Contains("no longer recommend", detail);
        Assert.Equal(maxAgeDays.ToString(System.Globalization.CultureInfo.InvariantCulture), result.TextValues["maxAge"]);
    }

    [Fact]
    public async Task The_rotation_advice_alone_never_turns_the_result_into_a_failure()
    {
        // two weakening deviations plus the rotation advice are three details but only two deviations: still a warning
        var result = await RunPolicyAsync(new WeakPasswordPolicyCheck(), Policy(length: 8, history: 5, maxAgeDays: 42));

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.Equal(3, result.FindingDetails.Count);
    }

    [Fact]
    public async Task A_policy_with_every_weakness_fails_with_one_detail_each()
    {
        var policy = new PasswordPolicyInfo(8, 5, TimeSpan.FromDays(365), TimeSpan.Zero, false, true);

        var result = await RunPolicyAsync(new WeakPasswordPolicyCheck(), policy);

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Equal(6, result.FindingDetails.Count);   // five weaknesses and the time-based expiry
    }

    [Theory]
    [InlineData(24, true)]
    [InlineData(23, false)]
    public async Task The_history_boundary_is_twenty_four(int history, bool passes)
    {
        var result = await RunPolicyAsync(new WeakPasswordPolicyCheck(), Policy(history: history));

        Assert.Equal(passes, result.Outcome == CheckOutcome.Pass);
    }

    [Fact]
    public async Task The_remediation_names_multi_factor_passwordless_and_a_password_manager()
    {
        var result = await RunPolicyAsync(new WeakPasswordPolicyCheck(), Policy(length: 8));

        Assert.Contains("multi-factor authentication or passwordless", result.Remediation);
        Assert.Contains("password manager", result.Remediation);
        Assert.Contains("break-glass admins and the Tier 0 group", result.Remediation);
        Assert.Contains("Change passwords on events instead of on a schedule", result.Remediation);
    }

    [Theory]
    [InlineData(14, true)]
    [InlineData(13, false)]
    public async Task The_minimum_length_boundary_is_fourteen_characters(int length, bool passes)
    {
        var result = await RunPolicyAsync(new WeakPasswordPolicyCheck(), Policy(length: length));

        Assert.Equal(passes, result.Outcome == CheckOutcome.Pass);
    }

    [Fact]
    public async Task A_zero_minimum_age_is_a_deviation()
    {
        var result = await RunPolicyAsync(new WeakPasswordPolicyCheck(), Policy(minAgeDays: 0));

        Assert.True(result.Outcome is CheckOutcome.Warning or CheckOutcome.Fail, $"expected a finding but the outcome was {result.Outcome}");
        Assert.Contains(result.FindingDetails, d => d.Contains("Minimum password age"));
    }
}
