using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.CertificateServices;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>
/// Checks on the configuration that lives on the CA hosts: request handling flags (ESC6, ESC11), CA permissions (ESC7), web enrollment
/// (ESC8) and the protection of the CA key.
/// </summary>
public class CaHostCheckTests
{
    private const string DomainSid = "S-1-5-21-1-2-3";

    private sealed class StubAdapter : ForwardingAdapter
    {
        public IReadOnlyCollection<CaHostInfo>? Hosts { get; init; }

        public IReadOnlyCollection<CaCertificateInfo>? Certificates { get; init; }

        public override Task<IReadOnlyCollection<CaCertificateInfo>> GetCaCertificatesAsync(CancellationToken cancellationToken = default) =>
            Certificates is null ? base.GetCaCertificatesAsync(cancellationToken) : Task.FromResult(Certificates);

        public override Task<IReadOnlyCollection<CaHostInfo>> GetCaHostsAsync(CancellationToken cancellationToken = default) =>
            Hosts is null ? base.GetCaHostsAsync(cancellationToken) : Task.FromResult(Hosts);
    }

    private static Task<CheckResult> RunAsync(IHealthCheck check, params CaHostInfo[] hosts) =>
        check.ExecuteAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }), new StubAdapter { Hosts = hosts });

    private static CaHostInfo Host(uint? edit = 0x00000000, uint? iface = 0x00000200, string provider = "Microsoft Software Key Storage Provider",
        bool dc = false, bool registry = true, CaWebEnrollmentInfo? web = null, params CaAccessEntry[] permissions) => new()
    {
        Name = "CA1", Host = "ca1.x.y", IsDomainController = dc, HasRegistryData = registry,
        EditFlags = edit, InterfaceFlags = iface, KeyProvider = provider, Permissions = permissions, WebEnrollment = web
    };

    private static CaAccessEntry Entry(string name, string sid, CaAccessRights rights, bool allow = true) =>
        new() { Principal = name, PrincipalSid = sid, Rights = rights, IsAllow = allow };

    // ---- PKI-ESC6 and PKI-ESC11: EditFlags and InterfaceFlags ----

    [Fact]
    public async Task Request_handling_flags_flag_the_san_flag_and_a_missing_rpc_encryption_requirement()
    {
        var names = await RunAsync(new CaRequestHandlingCheck(6), Host(edit: 0x00140600, iface: 0x00000041));
        var rpc = await RunAsync(new CaRequestHandlingCheck(11), Host(edit: 0x00140600, iface: 0x00000041));

        Assert.Equal((CheckOutcome.Fail, CheckOutcome.Fail), (names.Outcome, rpc.Outcome));
        Assert.Contains("(ESC6)", Assert.Single(names.FindingDetails));
        Assert.Contains("(ESC11)", Assert.Single(rpc.FindingDetails));
    }

    [Fact]
    public async Task Request_handling_flags_pass_for_a_hardened_ca()
    {
        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new CaRequestHandlingCheck(6), Host(edit: 0x00100600, iface: 0x00000241))).Outcome);
        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new CaRequestHandlingCheck(11), Host(edit: 0x00100600, iface: 0x00000241))).Outcome);
    }

    [Fact]
    public async Task Request_handling_flags_warn_when_a_value_cannot_be_read_and_are_not_applicable_without_registry_data()
    {
        var unreadable = await RunAsync(new CaRequestHandlingCheck(6), Host(edit: null, iface: 0x200));
        Assert.Equal(CheckOutcome.Warning, unreadable.Outcome);
        Assert.Contains(unreadable.FindingDetails, d => d.Contains("EditFlags could not be read"));

        var none = await RunAsync(new CaRequestHandlingCheck(6), Host(registry: false));
        Assert.Equal(CheckOutcome.NotApplicable, none.Outcome);
    }

    // ---- AD-1001: audit filter ----

    [Theory]
    [InlineData(null, CheckOutcome.Fail)]
    [InlineData(0u, CheckOutcome.Fail)]
    [InlineData(0x7Eu, CheckOutcome.Warning)]
    [InlineData(0x7Fu, CheckOutcome.Pass)]
    public async Task The_audit_filter_must_contain_all_groups_of_events(uint? filter, CheckOutcome expected) =>
        Assert.Equal(expected, (await RunAsync(new CaAuditingCheck(), Host() with { AuditFilter = filter })).Outcome);

    // ---- AD-1002: the hash the CA signs with ----

    [Theory]
    [InlineData("sha1", CheckOutcome.Fail)]
    [InlineData("sha256", CheckOutcome.Pass)]
    public async Task The_hash_for_new_certificates_is_assessed(string hash, CheckOutcome expected)
    {
        var adapter = new StubAdapter { Hosts = new[] { Host() with { SignatureHash = hash } }, Certificates = Array.Empty<CaCertificateInfo>() };

        Assert.Equal(expected, (await new CertificateSignatureHashCheck().ExecuteAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }), adapter)).Outcome);
        // a passive run does not contact the CA hosts
        var passive = new ADSecurityScanner.Core.Adapters.PassiveActiveDirectoryAdapter(adapter);
        Assert.Equal(CheckOutcome.NotApplicable, (await new CertificateSignatureHashCheck().ExecuteAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }), passive)).Outcome);
    }

    [Theory]
    [InlineData(0u, "SHA1", 0x800Cu, "sha1")]      // key storage provider: CNGHashAlgorithm counts
    [InlineData(0u, "SHA256", 0x8004u, "sha256")]  // migrated CA: the old ALG_ID is outdated
    [InlineData(24u, "SHA256", 0x8004u, "sha1")]   // older CSP: the ALG_ID counts
    [InlineData(null, null, null, "")]
    public void The_issuing_hash_depends_on_the_type_of_the_provider(uint? type, string? cng, uint? algorithm, string expected) =>
        Assert.Equal(expected, ADSecurityScanner.Core.Adapters.Helpers.CaCertificateParser.IssuingHash(type, cng, algorithm));

    // ---- PKI-ESC7: CA permissions ----

    [Fact]
    public async Task Ca_permissions_allow_only_pki_administrators_to_manage_the_ca()
    {
        var admins = new[]
        {
            Entry("BUILTIN\\Administrators", "S-1-5-32-544", CaAccessRights.ManageCa | CaAccessRights.ManageCertificates),
            Entry("X\\Domain Admins", DomainSid + "-512", CaAccessRights.ManageCa | CaAccessRights.ManageCertificates),
            Entry("X\\Enterprise Admins", DomainSid + "-519", CaAccessRights.ManageCa | CaAccessRights.ManageCertificates),
            Entry("NT AUTHORITY\\Authenticated Users", "S-1-5-11", CaAccessRights.Read | CaAccessRights.Enroll)
        };

        var result = await RunAsync(new CaPermissionsCheck(), Host(permissions: admins));

        Assert.Equal(CheckOutcome.Pass, result.Outcome);
    }

    [Fact]
    public async Task Ca_permissions_flag_delegated_and_broad_principals_but_not_denials_or_enroll_rights()
    {
        var entries = new[]
        {
            Entry("BUILTIN\\Administrators", "S-1-5-32-544", CaAccessRights.ManageCa),
            Entry("X\\Helpdesk", DomainSid + "-1150", CaAccessRights.ManageCertificates),
            Entry("NT AUTHORITY\\Authenticated Users", "S-1-5-11", CaAccessRights.ManageCa | CaAccessRights.Enroll),
            Entry("X\\PKI Operators", DomainSid + "-1160", CaAccessRights.ManageCa, allow: false),
            Entry("X\\Enrollers", DomainSid + "-1170", CaAccessRights.Enroll | CaAccessRights.Read)
        };

        var result = await RunAsync(new CaPermissionsCheck(), Host(permissions: entries));

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.Contains("Helpdesk") && d.Contains("ManageCertificates") && !d.Contains("broad"));
        Assert.Contains(result.FindingDetails, d => d.Contains("Authenticated Users") && d.Contains("broad group") && d.Contains("ManageCA"));
        Assert.DoesNotContain(result.FindingDetails, d => d.Contains("PKI Operators") || d.Contains("Enrollers"));
        Assert.Equal(2, result.AffectedCount);
    }

    [Fact]
    public async Task Ca_permissions_are_not_applicable_when_none_could_be_read()
    {
        var result = await RunAsync(new CaPermissionsCheck(), Host(permissions: Array.Empty<CaAccessEntry>()));

        Assert.Equal(CheckOutcome.NotApplicable, result.Outcome);
    }

    // ---- a CA that could not be read ----

    public static TheoryData<IHealthCheck> ChecksOfTheCaConfiguration => new()
    {
        new CaRequestHandlingCheck(6), new CaRequestHandlingCheck(11), new CaPermissionsCheck(), new HsmKeyStorageCheck(), new CertificateSignatureHashCheck(), new CaWebEnrollmentCheck()
    };

    [Theory]
    [MemberData(nameof(ChecksOfTheCaConfiguration))]
    public async Task A_check_does_not_pass_when_one_of_two_cas_could_not_be_read(IHealthCheck check)
    {
        var good = Host(web: new CaWebEnrollmentInfo(), permissions: Entry("Administrators", "S-1-5-32-544", CaAccessRights.ManageCa)) with { SignatureHash = "sha256" };
        var unread = new CaHostInfo { Name = "CA2", Host = "ca2.x.y" };
        Task<CheckResult> Run(params CaHostInfo[] hosts) =>
            check.ExecuteAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }), new StubAdapter { Hosts = hosts, Certificates = Array.Empty<CaCertificateInfo>() });

        Assert.Equal(CheckOutcome.Pass, (await Run(good)).Outcome);
        var result = await Run(good, unread);

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.Contains("CA2 on ca2.x.y", Assert.Single(result.FindingDetails));
    }

    // ---- PKI-ESC8: web enrollment ----

    [Fact]
    public async Task A_site_that_does_not_answer_is_not_taken_as_not_installed()
    {
        var result = await RunAsync(new CaWebEnrollmentCheck(), Host(web: new CaWebEnrollmentInfo { NoAnswer = new[] { "HTTP" } }));

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.Contains("no answer over HTTP", Assert.Single(result.FindingDetails));
    }

    [Fact]
    public async Task Web_enrollment_over_http_is_an_ntlm_relay_target()
    {
        var web = new CaWebEnrollmentInfo { HttpAvailable = true, HttpAuthSchemes = new[] { "NTLM", "Negotiate" }, HttpsAvailable = true, HttpsAuthSchemes = new[] { "Negotiate" } };

        var result = await RunAsync(new CaWebEnrollmentCheck(), Host(web: web));

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.Contains("plain HTTP") && d.Contains("NTLM, Negotiate") && d.Contains("ESC8"));
        Assert.Contains(result.FindingDetails, d => d.Contains("HTTPS") && d.Contains("Extended Protection"));
    }

    [Fact]
    public async Task Web_enrollment_over_https_only_is_a_warning_to_verify_extended_protection()
    {
        var web = new CaWebEnrollmentInfo { HttpRedirectsToHttps = true, HttpsAvailable = true, HttpsAuthSchemes = new[] { "NTLM" } };

        var result = await RunAsync(new CaWebEnrollmentCheck(), Host(web: web));

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.Single(result.FindingDetails);
    }

    [Fact]
    public async Task Web_enrollment_that_is_not_installed_passes_and_anonymous_access_fails()
    {
        var absent = await RunAsync(new CaWebEnrollmentCheck(), Host(web: new CaWebEnrollmentInfo()));
        Assert.Equal(CheckOutcome.Pass, absent.Outcome);
        Assert.Contains("does not run a web enrollment site", absent.Summary);

        var anonymous = await RunAsync(new CaWebEnrollmentCheck(), Host(web: new CaWebEnrollmentInfo { HttpsAvailable = true, AllowsAnonymous = true }));
        Assert.Equal(CheckOutcome.Fail, anonymous.Outcome);
        Assert.Contains(anonymous.FindingDetails, d => d.Contains("without asking for credentials"));
    }

    [Fact]
    public async Task Web_enrollment_is_not_applicable_when_the_site_was_not_probed()
    {
        var result = await RunAsync(new CaWebEnrollmentCheck(), Host(web: null));

        Assert.Equal(CheckOutcome.NotApplicable, result.Outcome);
    }

    // ---- AD-1006: CA key protection ----

    [Theory]
    [InlineData("Microsoft Software Key Storage Provider", CheckOutcome.Warning)]
    [InlineData("microsoft strong cryptographic provider", CheckOutcome.Warning)]
    [InlineData("Microsoft Platform Crypto Provider", CheckOutcome.Pass)]
    [InlineData("nCipher Security World Key Storage Provider", CheckOutcome.Pass)]
    public async Task The_key_provider_decides_between_software_and_hardware_protection(string provider, CheckOutcome expected)
    {
        var result = await RunAsync(new CaKeyProtectionCheck(), Host(provider: provider));

        Assert.Equal(expected, result.Outcome);
    }

    [Fact]
    public async Task A_ca_on_a_domain_controller_fails_even_when_the_key_is_in_hardware()
    {
        var result = await RunAsync(new CaKeyProtectionCheck(), Host(provider: "Microsoft Platform Crypto Provider", dc: true));

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.Contains("domain controller"));
    }

    [Fact]
    public async Task The_key_check_is_not_applicable_without_registry_data()
    {
        var result = await RunAsync(new CaKeyProtectionCheck(), Host(registry: false, provider: string.Empty));

        Assert.Equal(CheckOutcome.NotApplicable, result.Outcome);
    }
}
