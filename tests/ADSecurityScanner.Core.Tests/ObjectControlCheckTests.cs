using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Adapters.Helpers;
using ADSecurityScanner.Core.Checks.AccountSecurity;
using ADSecurityScanner.Core.Checks.CertificateServices;
using ADSecurityScanner.Core.Checks.Operations;
using ADSecurityScanner.Core.Checks.PrivilegedAccess;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>
/// Delegation on computers, primary group membership, domain controller objects, OU deletion protection, smart card accounts,
/// CA certificates and orphaned RODC krbtgt accounts.
/// </summary>
public class ObjectControlCheckTests
{
    private static DateTimeOffset Now => DateTimeOffset.UtcNow;   // read when used: a value fixed at class load drifts away from the clock of the check
    private const string DomainSid = "S-1-5-21-1-2-3";

    private sealed class StubAdapter : ForwardingAdapter
    {
        public IReadOnlyCollection<ComputerAccountInfo>? Computers { get; init; }
        public IReadOnlyCollection<UserAccountInfo>? Users { get; init; }
        public IReadOnlyCollection<DirectoryObjectAcl>? Acls { get; init; }
        public IReadOnlyCollection<CaCertificateInfo>? Certificates { get; init; }
        public IReadOnlyCollection<RodcPolicyInfo>? Rodcs { get; init; }
        public DomainInfo? Domain { get; init; }
        public CertificateServicesInfo? Services { get; init; }

        public override Task<CertificateServicesInfo> GetCertificateServicesAsync(CancellationToken cancellationToken = default) =>
            Services is null ? base.GetCertificateServicesAsync(cancellationToken) : Task.FromResult(Services);

        public override Task<IReadOnlyCollection<ComputerAccountInfo>> GetComputerAccountsAsync(CancellationToken cancellationToken = default) =>
            Computers is null ? base.GetComputerAccountsAsync(cancellationToken) : Task.FromResult(Computers);

        public override Task<IReadOnlyCollection<UserAccountInfo>> GetUserAccountsAsync(CancellationToken cancellationToken = default) =>
            Users is null ? base.GetUserAccountsAsync(cancellationToken) : Task.FromResult(Users);

        public override Task<IReadOnlyCollection<DirectoryObjectAcl>> GetDirectoryAclsAsync(CancellationToken cancellationToken = default) =>
            Acls is null ? base.GetDirectoryAclsAsync(cancellationToken) : Task.FromResult(Acls);

        public override Task<IReadOnlyCollection<CaCertificateInfo>> GetCaCertificatesAsync(CancellationToken cancellationToken = default) =>
            Certificates is null ? base.GetCaCertificatesAsync(cancellationToken) : Task.FromResult(Certificates);

        public override Task<IReadOnlyCollection<RodcPolicyInfo>> GetRodcPoliciesAsync(CancellationToken cancellationToken = default) =>
            Rodcs is null ? base.GetRodcPoliciesAsync(cancellationToken) : Task.FromResult(Rodcs);

        public override Task<DomainInfo> GetDomainInfoAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(Domain ?? new DomainInfo { HasData = true, DomainSid = DomainSid });
    }

    private static Task<CheckResult> RunAsync(IHealthCheck check, IActiveDirectoryAdapter adapter) =>
        check.ExecuteAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }), adapter);

    private static UserAccountInfo User(string name, bool enabled = true, int primaryGroup = 513, bool smartCard = false, bool neverExpires = false,
        int? passwordDays = 10, bool admin = false) =>
        new(name, enabled, neverExpires, false, false, Now, isAdminCount: admin, passwordLastSet: passwordDays is null ? null : Now.AddDays(-passwordDays.Value))
        {
            PrimaryGroupId = primaryGroup,
            SmartCardRequired = smartCard
        };

    // ---- AD-0703 ----

    [Fact]
    public async Task Unconstrained_delegation_on_member_computers_fails_but_domain_controllers_have_it_by_default()
    {
        var result = await RunAsync(new ComputerDelegationCheck(), new StubAdapter
        {
            Computers = new[]
            {
                new ComputerAccountInfo { Name = "DC1", IsDomainController = true, TrustedForDelegation = true },
                new ComputerAccountInfo { Name = "WEB1", TrustedForDelegation = true },
                new ComputerAccountInfo { Name = "OFF", Enabled = false, TrustedForDelegation = true },
                new ComputerAccountInfo { Name = "OK1" }
            }
        });

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Equal(1, result.AffectedCount);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("WEB1"));
    }

    [Fact]
    public async Task Delegation_on_or_to_a_domain_controller_fails_and_protocol_transition_elsewhere_warns()
    {
        var computers = new[]
        {
            new ComputerAccountInfo { Name = "DC1", DnsHostName = "dc1.corp.example.com", IsDomainController = true, HasResourceBasedDelegation = true },
            new ComputerAccountInfo { Name = "DC2", IsDomainController = true, DelegationTargets = new[] { "cifs/file01" } },
            new ComputerAccountInfo { Name = "APP1", DelegationTargets = new[] { "ldap/dc1.corp.example.com/corp.example.com" } },
            new ComputerAccountInfo { Name = "APP2", TrustedToAuthForDelegation = true, DelegationTargets = new[] { "cifs/file01.corp.example.com" } },
            new ComputerAccountInfo { Name = "APP3", DelegationTargets = new[] { "cifs/file01.corp.example.com" } }
        };

        var result = await RunAsync(new ComputerDelegationCheck(), new StubAdapter { Computers = computers });

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("DC1") && d.Contains("resource-based"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("DC2") && d.Contains("constrained"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("APP1") && d.Contains("domain controllers"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("APP2") && d.Contains("protocol transition"));
        Assert.DoesNotContain(result.FindingDetails, d => d.StartsWith("APP3"));

        var onlyTransition = await RunAsync(new ComputerDelegationCheck(), new StubAdapter { Computers = computers.Where(c => c.Name is "APP2" or "APP3").ToArray() });
        Assert.Equal(CheckOutcome.Warning, onlyTransition.Outcome);

        var clean = await RunAsync(new ComputerDelegationCheck(), new StubAdapter { Computers = new[] { new ComputerAccountInfo { Name = "A" }, new ComputerAccountInfo { Name = "DC", IsDomainController = true } } });
        Assert.Equal(CheckOutcome.Pass, clean.Outcome);
    }

    // ---- AD-0311 ----

    [Fact]
    public async Task A_privileged_primary_group_fails_and_an_unusual_one_warns_while_unknown_values_are_ignored()
    {
        var result = await RunAsync(new PrimaryGroupMembershipCheck(), new StubAdapter
        {
            Users = new[] { User("hidden", primaryGroup: 512), User("odd", primaryGroup: 1107), User("normal"), User("unknown", primaryGroup: 0), User("guest", primaryGroup: 514) },
            Computers = new[]
            {
                new ComputerAccountInfo { Name = "WS1", PrimaryGroupId = 515 }, new ComputerAccountInfo { Name = "DC1", PrimaryGroupId = 516 },
                new ComputerAccountInfo { Name = "RODC", PrimaryGroupId = 521 }, new ComputerAccountInfo { Name = "BAD", PrimaryGroupId = 519 }, new ComputerAccountInfo { Name = "ODD", PrimaryGroupId = 1000 }
            }
        });

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Equal(4, result.AffectedCount);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("hidden") && d.Contains("Domain Admins"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("BAD") && d.Contains("Enterprise Admins"));
        Assert.Contains(result.FindingDetails, d => d.StartsWith("odd") && d.Contains("1107"));
        Assert.DoesNotContain(result.FindingDetails, d => d.StartsWith("normal") || d.StartsWith("unknown") || d.StartsWith("guest") || d.StartsWith("WS1"));
    }

    [Fact]
    public async Task Default_primary_groups_pass()
    {
        var result = await RunAsync(new PrimaryGroupMembershipCheck(), new StubAdapter
        {
            Users = new[] { User("a"), User("b") },
            Computers = new[] { new ComputerAccountInfo { Name = "WS1", PrimaryGroupId = 515 } }
        });

        Assert.Equal(CheckOutcome.Pass, result.Outcome);
    }

    // ---- AD-0805 ----

    private static DirectoryObjectAcl DcAcl(string ownerSid, params DirectoryAclEntry[] entries) => new()
    {
        DistinguishedName = "CN=DC1,OU=Domain Controllers,DC=x,DC=y",
        Kind = DirectoryAclKind.DomainControllerObject,
        OwnerSid = ownerSid,
        OwnerName = ownerSid,
        Entries = entries
    };

    [Fact]
    public async Task A_non_administrator_owner_or_an_explicit_delegation_on_a_domain_controller_object_fails()
    {
        var owner = await RunAsync(new DomainControllerObjectCheck(), new StubAdapter { Acls = new[] { DcAcl(DomainSid + "-1105") } });
        Assert.Equal(CheckOutcome.Fail, owner.Outcome);
        Assert.Contains(owner.FindingDetails, d => d.Contains("owner"));

        var delegated = await RunAsync(new DomainControllerObjectCheck(), new StubAdapter
        {
            Acls = new[]
            {
                DcAcl(DomainSid + "-512", new DirectoryAclEntry { Principal = "Helpdesk", PrincipalSid = DomainSid + "-1105", Rights = DirectoryAccessRights.GenericWrite })
            }
        });
        Assert.Equal(CheckOutcome.Fail, delegated.Outcome);
        Assert.Contains(delegated.FindingDetails, d => d.Contains("Helpdesk"));
    }

    [Fact]
    public async Task Tier_zero_ownership_inherited_rights_and_read_access_do_not_matter_for_domain_controller_objects()
    {
        var acl = DcAcl(DomainSid + "-512",
            new DirectoryAclEntry { Principal = "Domain Admins", PrincipalSid = DomainSid + "-512", Rights = DirectoryAccessRights.GenericAll },
            new DirectoryAclEntry { Principal = "Helpdesk", PrincipalSid = DomainSid + "-1105", Rights = DirectoryAccessRights.GenericAll, IsInherited = true },
            new DirectoryAclEntry { Principal = "Authenticated Users", PrincipalSid = "S-1-5-11", Rights = DirectoryAccessRights.GenericRead });

        var result = await RunAsync(new DomainControllerObjectCheck(), new StubAdapter { Acls = new[] { acl } });

        Assert.Equal(CheckOutcome.Pass, result.Outcome);
        Assert.Equal(CheckOutcome.NotApplicable, (await RunAsync(new DomainControllerObjectCheck(), new StubAdapter { Acls = Array.Empty<DirectoryObjectAcl>() })).Outcome);
    }

    // ---- AD-1205 ----

    private static DirectoryObjectAcl Ou(string name, bool protectedFromDeletion, DirectoryAccessRights deny = DirectoryAccessRights.Delete | DirectoryAccessRights.DeleteTree) => new()
    {
        DistinguishedName = $"OU={name},DC=x,DC=y",
        Kind = DirectoryAclKind.OrganizationalUnit,
        Entries = protectedFromDeletion
            ? new[] { new DirectoryAclEntry { Principal = "Everyone", PrincipalSid = "S-1-1-0", IsAllow = false, Rights = deny } }
            : Array.Empty<DirectoryAclEntry>()
    };

    [Fact]
    public async Task Organizational_units_without_the_deny_entry_for_everyone_are_listed()
    {
        var result = await RunAsync(new OuDeletionProtectionCheck(), new StubAdapter { Acls = new[] { Ou("Safe", true), Ou("Open1", false), Ou("Open2", false) } });

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.Equal(2, result.AffectedCount);
        Assert.Contains("OU=Open1,DC=x,DC=y", result.FindingDetails);
        Assert.DoesNotContain("OU=Safe,DC=x,DC=y", result.FindingDetails);
    }

    [Fact]
    public async Task Protected_organizational_units_pass_and_only_a_deny_for_everyone_counts()
    {
        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new OuDeletionProtectionCheck(), new StubAdapter { Acls = new[] { Ou("A", true), Ou("B", true, DirectoryAccessRights.GenericAll) } })).Outcome);

        var allowEveryone = new DirectoryObjectAcl
        {
            DistinguishedName = "OU=Weak,DC=x,DC=y",
            Kind = DirectoryAclKind.OrganizationalUnit,
            Entries = new[]
            {
                new DirectoryAclEntry { Principal = "Everyone", PrincipalSid = "S-1-1-0", IsAllow = true, Rights = DirectoryAccessRights.Delete },
                new DirectoryAclEntry { Principal = "Users", PrincipalSid = "S-1-5-32-545", IsAllow = false, Rights = DirectoryAccessRights.Delete }
            }
        };
        Assert.Equal(CheckOutcome.Warning, (await RunAsync(new OuDeletionProtectionCheck(), new StubAdapter { Acls = new[] { allowEveryone } })).Outcome);
        Assert.Equal(CheckOutcome.NotApplicable, (await RunAsync(new OuDeletionProtectionCheck(), new StubAdapter { Acls = Array.Empty<DirectoryObjectAcl>() })).Outcome);
    }

    [Theory]
    [InlineData(DirectoryAccessRights.Delete)]
    [InlineData(DirectoryAccessRights.DeleteTree)]
    public async Task A_deny_for_only_one_of_delete_and_delete_subtree_leaves_the_ou_deletable(DirectoryAccessRights deny)
    {
        var result = await RunAsync(new OuDeletionProtectionCheck(), new StubAdapter { Acls = new[] { Ou("Half", true, deny) } });

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.Contains("OU=Half,DC=x,DC=y", result.FindingDetails);
    }

    [Fact]
    public async Task Delete_and_delete_subtree_denied_in_two_separate_entries_protect_the_ou()
    {
        var split = new DirectoryObjectAcl
        {
            DistinguishedName = "OU=Split,DC=x,DC=y",
            Kind = DirectoryAclKind.OrganizationalUnit,
            Entries = new[]
            {
                new DirectoryAclEntry { Principal = "Everyone", PrincipalSid = "S-1-1-0", IsAllow = false, Rights = DirectoryAccessRights.Delete },
                new DirectoryAclEntry { Principal = "Everyone", PrincipalSid = "S-1-1-0", IsAllow = false, Rights = DirectoryAccessRights.DeleteTree }
            }
        };

        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new OuDeletionProtectionCheck(), new StubAdapter { Acls = new[] { split } })).Outcome);
    }

    [Fact]
    public async Task Long_ou_lists_are_truncated_but_counted()
    {
        var many = Enumerable.Range(1, 40).Select(i => Ou($"O{i:00}", false)).ToArray();

        var result = await RunAsync(new OuDeletionProtectionCheck(), new StubAdapter { Acls = many });

        Assert.Equal(40, result.AffectedCount);
        Assert.Equal(26, result.FindingDetails.Count);
    }

    // ---- AD-0212 ----

    private static DomainInfo Level(int level) => new() { HasData = true, DomainFunctionalLevel = level };

    [Fact]
    public async Task Smart_card_accounts_with_an_old_hash_warn_and_privileged_ones_fail_below_the_2016_level()
    {
        var users = new[]
        {
            User("card1", smartCard: true, passwordDays: 400),
            User("card.admin", smartCard: true, passwordDays: 400, admin: true),
            User("fresh", smartCard: true, passwordDays: 30),
            User("nocard", smartCard: false, passwordDays: 900),
            User("disabled", enabled: false, smartCard: true, passwordDays: 900)
        };

        var result = await RunAsync(new SmartCardPasswordRotationCheck(), new StubAdapter { Users = users, Domain = Level(DomainInfo.FunctionalLevels.Windows2012R2) });

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Equal(2, result.AffectedCount);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("card.admin") && d.Contains("below Windows Server 2016"));
        Assert.DoesNotContain(result.FindingDetails, d => d.StartsWith("fresh") || d.StartsWith("nocard") || d.StartsWith("disabled"));
    }

    [Fact]
    public async Task At_the_2016_level_only_accounts_with_non_expiring_passwords_are_reported()
    {
        var users = new[] { User("rotates", smartCard: true, passwordDays: 400), User("static", smartCard: true, passwordDays: 400, neverExpires: true) };

        var result = await RunAsync(new SmartCardPasswordRotationCheck(), new StubAdapter { Users = users, Domain = Level(DomainInfo.FunctionalLevels.Windows2016) });

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.Single(result.FindingDetails);
        Assert.Contains("static", result.FindingDetails.Single());
        Assert.Equal(CheckOutcome.NotApplicable, (await RunAsync(new SmartCardPasswordRotationCheck(), new StubAdapter { Users = new[] { User("a") }, Domain = Level(7) })).Outcome);
    }

    // ---- AD-1004, AD-1002, AD-1003 ----

    private static CaCertificateInfo Certificate(string subject = "CN=Root", string store = "Certification Authorities", string algorithm = "RSA", int keySize = 4096,
        string hash = "sha256", long exponent = 65537, int expiresInDays = 3650) => new()
    {
        Store = store, Subject = subject, Issuer = subject, Thumbprint = Guid.NewGuid().ToString("N"),
        NotBefore = Now.AddYears(-1), NotAfter = Now.AddDays(expiresInDays),
        KeyAlgorithm = algorithm, KeySize = keySize, SignatureHash = hash, RsaExponent = exponent
    };

    private static readonly DateTimeOffset After2030 = new(2031, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset In2030 = new(2030, 12, 31, 12, 0, 0, TimeSpan.Zero);

    /// <summary>Certificates only: without published templates.</summary>
    private static StubAdapter Pki(params CaCertificateInfo[] certificates) => new() { Certificates = certificates, Services = new CertificateServicesInfo { HasData = true } };

    [Fact]
    public async Task Strong_ca_certificates_pass()
    {
        var pki = Pki(Certificate(), Certificate("CN=P256", algorithm: "ECC", keySize: 256, exponent: 0), Certificate("CN=RSA3072", keySize: 3072));

        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new CaCertificateHygieneCheck(), pki)).Outcome);
        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new CertificateKeyLengthCheck(), pki)).Outcome);
    }

    [Theory]
    [InlineData("RSA", 1024, "RSA key of 1024 bits")]
    [InlineData("DSA", 3072, "DSA key")]
    [InlineData("ECC", 224, "elliptic curve key of 224 bits")]
    public async Task Broken_ca_keys_fail(string algorithm, int keySize, string expected)
    {
        var result = await RunAsync(new CertificateKeyLengthCheck(), Pki(Certificate(algorithm: algorithm, keySize: keySize)));

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.Contains(expected));
    }

    [Theory]
    [InlineData(2048)]
    [InlineData(2999)]
    public async Task Rsa_below_3000_bits_fails_beyond_2030_and_warns_before(int bits)
    {
        var beyond = await RunAsync(new CertificateKeyLengthCheck(), Pki(Certificate(keySize: bits) with { NotAfter = After2030 }));
        Assert.Equal(CheckOutcome.Fail, beyond.Outcome);
        Assert.Contains("beyond 2030", Assert.Single(beyond.FindingDetails));

        Assert.Equal(CheckOutcome.Warning, (await RunAsync(new CertificateKeyLengthCheck(), Pki(Certificate(keySize: bits) with { NotAfter = In2030 }))).Outcome);
    }

    [Fact]
    public async Task Templates_are_assessed_by_the_certificate_they_issue_today()
    {
        CertificateTemplateInfo Template(string name, int bits, int years, bool published = true) => new()
        {
            Name = name, MinimalKeySize = bits, ValidityPeriod = TimeSpan.FromDays(366 * years), PublishedOn = published ? new[] { "CA" } : Array.Empty<string>()
        };
        var services = new CertificateServicesInfo
        {
            HasData = true,
            Templates = new[] { Template("Long", 2048, 40), Template("Strong", 4096, 40), Template("Curve", 384, 40), Template("Hidden", 1024, 1, published: false) }
        };

        var result = await RunAsync(new CertificateKeyLengthCheck(), new StubAdapter { Certificates = Array.Empty<CaCertificateInfo>(), Services = services });

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains("Template Long", Assert.Single(result.FindingDetails));
    }

    [Fact]
    public async Task Sha1_fails_on_a_subordinate_ca_and_only_warns_on_a_root()
    {
        Assert.Equal(CheckOutcome.Fail, (await RunAsync(new CertificateSignatureHashCheck(), Pki(Certificate(hash: "sha1") with { Issuer = "CN=Other" }))).Outcome);
        Assert.Equal(CheckOutcome.Fail, (await RunAsync(new CertificateSignatureHashCheck(), Pki(Certificate(hash: "md5")))).Outcome);

        // without the CA hosts of the simulation, which sign with SHA-1
        var root = await RunAsync(new CertificateSignatureHashCheck(), new Core.Adapters.PassiveActiveDirectoryAdapter(Pki(Certificate(hash: "sha1"))));
        Assert.Equal(CheckOutcome.Warning, root.Outcome);
        Assert.Contains("SHA-1 (root)", Assert.Single(root.FindingDetails));
    }

    [Fact]
    public async Task Unusual_exponents_and_expiry_only_warn()
    {
        Assert.Equal(CheckOutcome.Warning, (await RunAsync(new CertificateKeyLengthCheck(), Pki(Certificate(exponent: 3)))).Outcome);

        var soon = await RunAsync(new CaCertificateHygieneCheck(), Pki(Certificate(expiresInDays: 30)));
        Assert.Contains(soon.FindingDetails, d => d.Contains("expires on"));

        var expired = await RunAsync(new CaCertificateHygieneCheck(), Pki(Certificate(expiresInDays: -5)));
        Assert.Contains(expired.FindingDetails, d => d.Contains("expired on"));

        Assert.Equal(CheckOutcome.NotApplicable, (await RunAsync(new CaCertificateHygieneCheck(), Pki())).Outcome);
    }

    [Fact]
    public void The_validity_period_of_a_template_is_a_negative_number_of_100_ns_intervals()
    {
        var year = BitConverter.GetBytes(-TimeSpan.FromDays(365).Ticks);   // little endian on every supported platform

        Assert.Equal(TimeSpan.FromDays(365), CaCertificateParser.ValidityPeriod(year));
        Assert.Null(CaCertificateParser.ValidityPeriod(null));
        Assert.Null(CaCertificateParser.ValidityPeriod(new byte[8]));
        Assert.Null(CaCertificateParser.ValidityPeriod(new byte[] { 1, 2 }));
    }

    [Fact]
    public void The_parser_reads_key_signature_and_validity_of_a_real_certificate()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=Test Root CA", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(100));

        var info = CaCertificateParser.Parse(certificate.Export(X509ContentType.Cert), "Certification Authorities");

        Assert.Equal("CN=Test Root CA", info.Subject);
        Assert.True(info.IsSelfSigned);
        Assert.Equal("RSA", info.KeyAlgorithm);
        Assert.Equal(2048, info.KeySize);
        Assert.Equal(65537, info.RsaExponent);
        Assert.Equal("sha256", info.SignatureHash);
        Assert.InRange((info.NotAfter - DateTimeOffset.UtcNow).TotalDays, 99, 101);
        Assert.Equal(certificate.Thumbprint, info.Thumbprint);
    }

    [Fact]
    public void The_parser_reads_elliptic_curve_certificates_and_rejects_garbage()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var request = new CertificateRequest("CN=EC Root", ecdsa, HashAlgorithmName.SHA384);
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(10));

        var info = CaCertificateParser.Parse(certificate.Export(X509ContentType.Cert), "AIA");

        Assert.Equal("ECC", info.KeyAlgorithm);
        Assert.Equal(384, info.KeySize);
        Assert.Equal("sha384", info.SignatureHash);
        Assert.ThrowsAny<CryptographicException>(() => CaCertificateParser.Parse(new byte[] { 1, 2, 3, 4 }, "AIA"));
    }

    // ---- AD-0404 ----

    [Fact]
    public async Task A_krbtgt_account_without_a_rodc_is_an_orphan()
    {
        var result = await RunAsync(new OrphanedRodcKrbtgtCheck(), new StubAdapter
        {
            Users = new[] { User("krbtgt"), User("krbtgt_4711"), User("krbtgt_9999", enabled: false), User("alice") },
            Rodcs = new[] { new RodcPolicyInfo { Name = "RODC1", KrbtgtAccount = "krbtgt_4711" } }
        });

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.Single(result.FindingDetails);
        Assert.Contains("krbtgt_9999", result.FindingDetails.Single());
        Assert.Contains("disabled", result.FindingDetails.Single());
    }

    [Fact]
    public async Task Linked_krbtgt_accounts_pass_and_domains_without_rodcs_are_not_applicable()
    {
        var linked = await RunAsync(new OrphanedRodcKrbtgtCheck(), new StubAdapter
        {
            Users = new[] { User("krbtgt_4711") },
            Rodcs = new[] { new RodcPolicyInfo { Name = "RODC1", KrbtgtAccount = "KRBTGT_4711" } }
        });
        Assert.Equal(CheckOutcome.Pass, linked.Outcome);

        var none = await RunAsync(new OrphanedRodcKrbtgtCheck(), new StubAdapter { Users = new[] { User("krbtgt"), User("alice") }, Rodcs = Array.Empty<RodcPolicyInfo>() });
        Assert.Equal(CheckOutcome.NotApplicable, none.Outcome);
    }

    // ---- simulation ----

    [Fact]
    public async Task The_simulated_domain_triggers_each_object_control_check()
    {
        var adapter = new StubAdapter();

        Assert.Equal(CheckOutcome.Fail, (await RunAsync(new ComputerDelegationCheck(), adapter)).Outcome);
        Assert.Equal(CheckOutcome.Fail, (await RunAsync(new PrimaryGroupMembershipCheck(), adapter)).Outcome);
        Assert.Equal(CheckOutcome.Fail, (await RunAsync(new DomainControllerObjectCheck(), adapter)).Outcome);
        Assert.Equal(CheckOutcome.Warning, (await RunAsync(new OuDeletionProtectionCheck(), adapter)).Outcome);
        Assert.Contains((await RunAsync(new SmartCardPasswordRotationCheck(), adapter)).Outcome, new[] { CheckOutcome.Warning, CheckOutcome.Fail });
        Assert.Equal(CheckOutcome.Warning, (await RunAsync(new CaCertificateHygieneCheck(), adapter)).Outcome);
        Assert.Equal(CheckOutcome.Warning, (await RunAsync(new OrphanedRodcKrbtgtCheck(), adapter)).Outcome);
    }
}
