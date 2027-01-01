using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Adapters.Helpers;
using ADSecurityScanner.Core.Checks.Infrastructure;
using ADSecurityScanner.Core.Checks.Operations;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>
/// LDAPS certificate health, TLS protocol strength and the auditing of directory and DNS changes.
/// </summary>
public class TlsAndAuditCheckTests
{
    private static DateTimeOffset Now => DateTimeOffset.UtcNow;   // read when used: a value fixed at class load drifts away from the clock of the check
    private const string DomainDn = "DC=x,DC=y";
    private const string DcOu = "OU=Domain Controllers," + DomainDn;
    private const string DsChanges = "0cce923c-69ae-11d9-bed3-505054503030";

    private sealed class StubAdapter : ForwardingAdapter
    {
        public IReadOnlyCollection<TlsEndpointInfo>? Endpoints { get; init; }
        public IReadOnlyCollection<DirectoryObjectAcl>? Acls { get; init; }
        public PolicySettingsSnapshot? Policy { get; init; }

        public override Task<IReadOnlyCollection<TlsEndpointInfo>> GetTlsEndpointsAsync(CancellationToken cancellationToken = default) =>
            Endpoints is null ? base.GetTlsEndpointsAsync(cancellationToken) : Task.FromResult(Endpoints);

        public override Task<IReadOnlyCollection<DirectoryObjectAcl>> GetDirectoryAclsAsync(CancellationToken cancellationToken = default) =>
            Acls is null ? base.GetDirectoryAclsAsync(cancellationToken) : Task.FromResult(Acls);

        public override Task<PolicySettingsSnapshot> GetPolicySettingsAsync(CancellationToken cancellationToken = default) =>
            Policy is null ? base.GetPolicySettingsAsync(cancellationToken) : Task.FromResult(Policy);
    }

    private static Task<CheckResult> RunAsync(IHealthCheck check, StubAdapter adapter) =>
        check.ExecuteAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }), adapter);

    // ---- TLS endpoints ----

    private static TlsProtocolProbe[] Protocols(bool tls10 = false, bool tls11 = false, bool tls12 = true, bool tls13 = true,
        TlsProtocolResult legacyOtherwise = TlsProtocolResult.NotAccepted) => new[]
    {
        new TlsProtocolProbe("TLS 1.0", tls10 ? TlsProtocolResult.Accepted : legacyOtherwise),
        new TlsProtocolProbe("TLS 1.1", tls11 ? TlsProtocolResult.Accepted : legacyOtherwise),
        new TlsProtocolProbe("TLS 1.2", tls12 ? TlsProtocolResult.Accepted : TlsProtocolResult.NotAccepted),
        new TlsProtocolProbe("TLS 1.3", tls13 ? TlsProtocolResult.Accepted : TlsProtocolResult.NotAccepted)
    };

    private static CaCertificateInfo Certificate(string subject = "CN=dc.x.y", string issuer = "CN=CA", int days = 300, int keySize = 3072, string hash = "sha256") => new()
    {
        Store = "TLS endpoint", Subject = subject, Issuer = issuer, Thumbprint = "AB", NotBefore = Now.AddYears(-1), NotAfter = Now.AddDays(days),
        KeyAlgorithm = "RSA", KeySize = keySize, RsaExponent = 65537, SignatureHash = hash
    };

    private static TlsEndpointInfo Ldaps(string host = "dc.x.y", CaCertificateInfo? certificate = null, bool nameMatches = true, bool trusted = true,
        TlsProtocolProbe[]? protocols = null) => new()
    {
        Host = host, Port = 636, Role = "LDAPS", Reachable = true, Certificate = certificate ?? Certificate(), HostNameMatches = nameMatches,
        ChainTrusted = trusted, ChainStatus = trusted ? null : "untrusted root", Protocols = protocols ?? Protocols()
    };

    private static TlsEndpointInfo Unreachable(string host = "dc2.x.y") => new() { Host = host, Port = 636, Role = "LDAPS", Reachable = false, Error = "refused" };

    [Fact]
    public async Task Ldaps_with_a_valid_matching_certificate_passes()
    {
        var result = await RunAsync(new LdapsCertificateHealthCheck(), new StubAdapter { Endpoints = new[] { Ldaps(), Ldaps("dc2.x.y") } });

        Assert.Equal(CheckOutcome.Pass, result.Outcome);
    }

    [Fact]
    public async Task Ldaps_certificate_findings_are_graded_by_their_effect()
    {
        var endpoints = new[]
        {
            Ldaps("expired.x.y", Certificate(days: -5)),
            Ldaps("soon.x.y", Certificate(days: 10)),
            Ldaps("self.x.y", Certificate("CN=self.x.y", "CN=self.x.y")),
            Ldaps("untrusted.x.y", trusted: false),
            Ldaps("name.x.y", nameMatches: false),
            Ldaps("small.x.y", Certificate(keySize: 1024)),
            Ldaps("short.x.y", Certificate(keySize: 2048)),
            Ldaps("md5.x.y", Certificate(hash: "md5")),
            Ldaps("sha1.x.y", Certificate(hash: "sha1"))
        };

        var result = await RunAsync(new LdapsCertificateHealthCheck(), new StubAdapter { Endpoints = endpoints });

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("expired.x.y") && d.Contains("expired on"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("soon.x.y") && d.Contains("10 days") || d.StartsWith("soon.x.y") && d.Contains("9 days"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("self.x.y") && d.Contains("self-signed"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("untrusted.x.y") && d.Contains("not trusted") && d.Contains("untrusted root"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("name.x.y") && d.Contains("does not match"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("small.x.y") && d.Contains("1024 bits"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("short.x.y") && d.Contains("at least 3000 bits"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("md5.x.y") && d.Contains("MD5"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("sha1.x.y") && d.Contains("SHA-1"));
        Assert.Equal(4, result.FindingDetails.Count(d => d.StartsWith("self.x.y") || d.StartsWith("expired.x.y") || d.StartsWith("small.x.y") || d.StartsWith("md5.x.y")));
    }

    [Fact]
    public async Task A_controller_without_ldaps_is_a_failure_when_the_others_answer_and_only_a_warning_when_none_does()
    {
        var mixed = await RunAsync(new LdapsCertificateHealthCheck(), new StubAdapter { Endpoints = new[] { Ldaps(), Unreachable() } });
        Assert.Equal(CheckOutcome.Fail, mixed.Outcome);
        Assert.Contains(mixed.FindingDetails, d => d.StartsWith("dc2.x.y") && d.Contains("not reachable"));

        var none = await RunAsync(new LdapsCertificateHealthCheck(), new StubAdapter { Endpoints = new[] { Unreachable("a.x.y"), Unreachable("b.x.y") } });
        Assert.Equal(CheckOutcome.Warning, none.Outcome);
    }

    [Fact]
    public async Task Ldaps_check_ignores_other_endpoint_roles_and_is_not_applicable_without_endpoints()
    {
        var web = new TlsEndpointInfo { Host = "ca.x.y", Port = 443, Role = "CA web enrollment", Reachable = true, Certificate = Certificate(days: -1), Protocols = Protocols() };

        var result = await RunAsync(new LdapsCertificateHealthCheck(), new StubAdapter { Endpoints = new[] { web } });

        Assert.Equal(CheckOutcome.NotApplicable, result.Outcome);
    }

    [Fact]
    public async Task Legacy_tls_versions_fail_and_modern_only_endpoints_pass()
    {
        var legacy = await RunAsync(new TlsProtocolStrengthCheck(), new StubAdapter { Endpoints = new[] { Ldaps(protocols: Protocols(tls10: true, tls11: true)) } });
        Assert.Equal(CheckOutcome.Fail, legacy.Outcome);
        Assert.Contains(legacy.FindingDetails, d => d.Contains("accepts TLS 1.0 and TLS 1.1"));

        var modern = await RunAsync(new TlsProtocolStrengthCheck(), new StubAdapter { Endpoints = new[] { Ldaps(protocols: Protocols(tls13: false)) } });
        Assert.Equal(CheckOutcome.Pass, modern.Outcome);
    }

    [Fact]
    public async Task An_endpoint_without_tls_1_2_fails_and_untested_legacy_versions_only_warn()
    {
        var old = await RunAsync(new TlsProtocolStrengthCheck(), new StubAdapter { Endpoints = new[] { Ldaps(protocols: Protocols(tls10: true, tls12: false, tls13: false)) } });
        Assert.Contains(old.FindingDetails, d => d.Contains("neither TLS 1.2 nor TLS 1.3"));

        var untested = await RunAsync(new TlsProtocolStrengthCheck(),
            new StubAdapter { Endpoints = new[] { Ldaps(protocols: Protocols(legacyOtherwise: TlsProtocolResult.NotTested)) } });
        Assert.Equal(CheckOutcome.Warning, untested.Outcome);
        Assert.Contains(untested.FindingDetails, d => d.Contains("could not be tested"));
    }

    [Fact]
    public async Task Tls_findings_are_attributed_to_the_host_that_causes_them_and_graded_per_host()
    {
        var endpoints = new[]
        {
            Ldaps("good.x.y"),
            Ldaps("legacy11.x.y", protocols: Protocols(tls11: true)),
            Ldaps("untested.x.y", protocols: Protocols(legacyOtherwise: TlsProtocolResult.NotTested))
        };

        var result = await RunAsync(new TlsProtocolStrengthCheck(), new StubAdapter { Endpoints = endpoints });

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Equal(2, result.FindingDetails.Count);
        Assert.DoesNotContain(result.FindingDetails, d => d.Contains("good.x.y"));
        var legacy = Assert.Single(result.FindingDetails, d => d.Contains("legacy11.x.y"));
        Assert.Contains("accepts TLS 1.1", legacy);
        Assert.DoesNotContain("TLS 1.0", legacy);
        Assert.Single(result.FindingDetails, d => d.Contains("untested.x.y") && d.Contains("could not be tested"));

        // without the legacy host the same data is only a warning: an untested protocol is never a failure
        var withoutLegacy = await RunAsync(new TlsProtocolStrengthCheck(), new StubAdapter { Endpoints = new[] { endpoints[0], endpoints[2] } });
        Assert.Equal(CheckOutcome.Warning, withoutLegacy.Outcome);
        Assert.Contains("untested.x.y", Assert.Single(withoutLegacy.FindingDetails));
    }

    [Fact]
    public async Task Tls_strength_is_not_applicable_when_no_endpoint_completed_a_handshake()
    {
        var result = await RunAsync(new TlsProtocolStrengthCheck(), new StubAdapter { Endpoints = new[] { Unreachable() } });

        Assert.Equal(CheckOutcome.NotApplicable, result.Outcome);
    }

    // ---- directory change auditing ----

    private static PolicySettingsSnapshot Policy(int? directoryChanges)
    {
        var id = Guid.NewGuid();
        var values = directoryChanges is null
            ? Array.Empty<PolicyValue>()
            : new[] { new PolicyValue { Key = PolicyValue.AdvancedAuditKey, Name = DsChanges, Number = directoryChanges.Value } };
        return new PolicySettingsSnapshot
        {
            HasData = true,
            DomainDn = DomainDn,
            DomainControllersOuDn = DcOu,
            Gpos = new[] { new GpoPolicySettings { Id = id, Name = "DC policy", Values = values } },
            Containers = new[] { new GpoContainer { DistinguishedName = DcOu, Links = new[] { new GpoLink(id) } } }
        };
    }

    private static DirectoryObjectAcl Object(string dn, DirectoryAclKind kind, bool collected = true, params DirectoryAuditEntry[] audit) => new()
    {
        DistinguishedName = dn, Kind = kind, AuditCollected = collected, AuditEntries = audit
    };

    private static DirectoryAuditEntry EveryoneWrites() => new()
    {
        Principal = "Everyone", PrincipalSid = "S-1-1-0", Success = true, Rights = DirectoryAccessRights.WriteProperty | DirectoryAccessRights.WriteDacl
    };

    [Fact]
    public async Task Directory_changes_are_logged_when_the_subcategory_and_the_sacls_are_in_place()
    {
        var adapter = new StubAdapter
        {
            Policy = Policy(directoryChanges: 1),
            Acls = new[]
            {
                Object(DomainDn, DirectoryAclKind.DomainRoot, true, EveryoneWrites()),
                Object("CN=AdminSDHolder,CN=System," + DomainDn, DirectoryAclKind.AdminSdHolder, true, EveryoneWrites())
            }
        };

        var result = await RunAsync(new DirectoryChangeAuditingCheck(), adapter);

        Assert.Equal(CheckOutcome.Pass, result.Outcome);
    }

    [Fact]
    public async Task Missing_subcategory_and_missing_sacl_entries_are_reported_separately()
    {
        var adapter = new StubAdapter
        {
            Policy = Policy(directoryChanges: null),
            Acls = new[]
            {
                Object(DomainDn, DirectoryAclKind.DomainRoot, true, EveryoneWrites()),
                Object("CN=AdminSDHolder,CN=System," + DomainDn, DirectoryAclKind.AdminSdHolder),
                Object("CN=Domain Admins,CN=Users," + DomainDn, DirectoryAclKind.PrivilegedGroup, true, new DirectoryAuditEntry { Principal = "X\\bob", PrincipalSid = "S-1-5-21-1-2-3-1105", Success = true, Rights = DirectoryAccessRights.WriteProperty }),
                Object("CN=Policies,CN=System," + DomainDn, DirectoryAclKind.GroupPolicyContainer)
            }
        };

        var result = await RunAsync(new DirectoryChangeAuditingCheck(), adapter);

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.Contains("Directory Service Changes is not audited"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("CN=AdminSDHolder") && d.Contains("no auditing entry"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("CN=Domain Admins") && d.Contains("by everyone"));
        Assert.DoesNotContain(result.FindingDetails, d => d.StartsWith("Domain root") || d.Contains("Policies"));
    }

    [Fact]
    public void Failure_only_or_read_only_sacl_entries_do_not_log_changes()
    {
        var failureOnly = new DirectoryAuditEntry { Principal = "Everyone", PrincipalSid = "S-1-1-0", Failure = true, Rights = DirectoryAccessRights.WriteProperty };
        var readOnly = new DirectoryAuditEntry { Principal = "Everyone", PrincipalSid = "S-1-1-0", Success = true, Rights = DirectoryAccessRights.ReadProperty };

        Assert.False(Checks.Support.AuditPolicy.LogsChanges(Object(DomainDn, DirectoryAclKind.DomainRoot, true, failureOnly)));
        Assert.False(Checks.Support.AuditPolicy.LogsChanges(Object(DomainDn, DirectoryAclKind.DomainRoot, true, readOnly)));
        Assert.True(Checks.Support.AuditPolicy.LogsChanges(Object(DomainDn, DirectoryAclKind.DomainRoot, true, EveryoneWrites())));
    }

    [Fact]
    public async Task An_unreadable_sacl_reduces_the_result_to_a_warning_when_the_policy_is_fine()
    {
        var adapter = new StubAdapter
        {
            Policy = Policy(directoryChanges: 3),
            Acls = new[] { Object(DomainDn, DirectoryAclKind.DomainRoot, collected: false) }
        };

        var result = await RunAsync(new DirectoryChangeAuditingCheck(), adapter);

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.Contains("security privilege"));
    }

    [Fact]
    public async Task Directory_change_auditing_is_not_applicable_without_policy_and_acl_data()
    {
        var adapter = new StubAdapter
        {
            Policy = new PolicySettingsSnapshot { HasData = false },
            Acls = Array.Empty<DirectoryObjectAcl>()
        };

        Assert.Equal(CheckOutcome.NotApplicable, (await RunAsync(new DirectoryChangeAuditingCheck(), adapter)).Outcome);
    }

    // ---- DNS change auditing ----

    [Fact]
    public async Task Dns_changes_need_the_subcategory_and_a_sacl_on_every_zone()
    {
        var zone = "DC=x.y,CN=MicrosoftDNS,DC=DomainDnsZones," + DomainDn;
        var bad = await RunAsync(new DnsChangeAuditingCheck(), new StubAdapter
        {
            Policy = Policy(directoryChanges: null),
            Acls = new[] { Object(zone, DirectoryAclKind.DnsZone) }
        });
        Assert.Equal(CheckOutcome.Fail, bad.Outcome);
        Assert.Contains(bad.FindingDetails, d => d.Contains("DNS record changes are not logged"));
        Assert.Contains(bad.FindingDetails, d => d.StartsWith("DNS zone x.y has no auditing entry"));

        var good = await RunAsync(new DnsChangeAuditingCheck(), new StubAdapter
        {
            Policy = Policy(directoryChanges: 1),
            Acls = new[] { Object(zone, DirectoryAclKind.DnsZone, true, EveryoneWrites()) }
        });
        Assert.Equal(CheckOutcome.Pass, good.Outcome);
    }

    [Fact]
    public async Task Dns_auditing_is_not_applicable_without_zones()
    {
        var result = await RunAsync(new DnsChangeAuditingCheck(), new StubAdapter { Acls = Array.Empty<DirectoryObjectAcl>() });

        Assert.Equal(CheckOutcome.NotApplicable, result.Outcome);
    }
}
