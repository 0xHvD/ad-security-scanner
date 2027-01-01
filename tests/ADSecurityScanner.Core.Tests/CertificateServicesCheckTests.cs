using ADSecurityScanner.Core.Reporting;
using ADSecurityScanner.Core.Adapters;
using ADSecurityScanner.Core.Checks.CertificateServices;
using ADSecurityScanner.Core.Checks.PrivilegedAccess;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

public class CertificateServicesCheckTests
{
    private const string DomainSid = "S-1-5-21-1-2-3";

    private sealed class StubAdapter : ForwardingAdapter
    {
        private readonly CertificateServicesInfo _adcs;
        private readonly IReadOnlyCollection<RodcPolicyInfo> _rodcs;

        public StubAdapter(CertificateServicesInfo? adcs = null, IReadOnlyCollection<RodcPolicyInfo>? rodcs = null)
        {
            _adcs = adcs ?? new CertificateServicesInfo { HasData = true };
            _rodcs = rodcs ?? Array.Empty<RodcPolicyInfo>();
        }

        public override Task<CertificateServicesInfo> GetCertificateServicesAsync(CancellationToken cancellationToken = default) => Task.FromResult(_adcs);

        public override Task<IReadOnlyCollection<RodcPolicyInfo>> GetRodcPoliciesAsync(CancellationToken cancellationToken = default) => Task.FromResult(_rodcs);

        public override Task<DomainInfo> GetDomainInfoAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(new DomainInfo { HasData = true, DomainSid = DomainSid });
    }

    private static async Task<CheckResult> RunAsync(IHealthCheck check, IActiveDirectoryAdapter adapter) =>
        await check.ExecuteAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }), adapter);

    private static async Task<CheckResult> RunSimulatedAsync(string id)
    {
        var context = AssessmentContext.FromCommandLine(new[] { "--simulate" });
        var engine = new AssessmentEngine(CheckRegistry.CreateDefaultChecks(), new ActiveDirectoryAdapterFactory());
        var report = await engine.RunAsync(context);
        return report.Results.Single(r => r.Definition.Id == id);
    }

    private static DirectoryAclEntry Enroll(string name, string sid) => new()
    {
        Principal = name, PrincipalSid = sid, Rights = DirectoryAccessRights.ExtendedRight, ObjectType = AdcsAnalysis.EnrollRight
    };

    private static CertificateTemplateInfo Template(string name, IEnumerable<DirectoryAclEntry> acl, uint nameFlags = 0, uint enrollmentFlags = 0,
        int raSignatures = 0, string[]? usages = null, string[]? published = null, int keySize = 2048, uint privateKeyFlags = 0,
        string ownerSid = DomainSid + "-519") => new()
    {
        Name = name,
        DisplayName = name,
        DistinguishedName = $"CN={name},CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=x",
        SchemaVersion = 2,
        NameFlags = nameFlags,
        EnrollmentFlags = enrollmentFlags,
        PrivateKeyFlags = privateKeyFlags,
        RaSignatureCount = raSignatures,
        MinimalKeySize = keySize,
        ExtendedKeyUsages = usages ?? new[] { AdcsAnalysis.ClientAuthentication },
        PublishedOn = published ?? new[] { "CA01" },
        Acl = new DirectoryObjectAcl
        {
            DistinguishedName = name,
            Kind = DirectoryAclKind.CertificateTemplate,
            OwnerSid = ownerSid,
            OwnerName = ownerSid,
            Entries = acl.ToList()
        }
    };

    private static CertificateServicesInfo Services(params CertificateTemplateInfo[] templates) => new()
    {
        HasData = true,
        Templates = templates,
        Authorities = new[] { new CertificationAuthorityInfo { Name = "CA01", DistinguishedName = "CN=CA01,CN=Enrollment Services,CN=Public Key Services" } }
    };

    private static readonly DirectoryAclEntry DomainUsers = Enroll("Domain Users", DomainSid + "-513");
    private static readonly DirectoryAclEntry Helpdesk = Enroll("Helpdesk", DomainSid + "-1105");

    [Fact]
    public async Task Without_a_certification_authority_the_adcs_checks_are_not_applicable()
    {
        foreach (IHealthCheck check in new IHealthCheck[]
                 { new CertificateEnrollmentAbuseCheck(1), new CertificateObjectControlCheck(4), new TemplateSecurityExtensionCheck(), new CaAuditingCheck(), new CertificateTemplateConfigurationCheck() })
        {
            var result = await RunAsync(check, new StubAdapter(new CertificateServicesInfo { HasData = true }));
            Assert.Equal(CheckOutcome.NotApplicable, result.Outcome);

            result = await RunAsync(check, new StubAdapter(CertificateServicesInfo.NoData("denied")));
            Assert.Equal(CheckOutcome.NotApplicable, result.Outcome);
        }
    }

    [Fact]
    public async Task Esc1_requires_a_requester_supplied_subject_an_authentication_eku_and_open_enrollment()
    {
        var esc1 = Template("Esc1", new[] { DomainUsers }, nameFlags: AdcsAnalysis.EnrolleeSuppliesSubject);
        var result = await RunAsync(new CertificateEnrollmentAbuseCheck(1), new StubAdapter(Services(esc1)));
        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.Contains("ESC1") && d.Contains("Domain Users (broad group)"));

        var safe = new[]
        {
            Template("NoSubjectSupply", new[] { DomainUsers }),
            Template("ServerAuthOnly", new[] { DomainUsers }, nameFlags: AdcsAnalysis.EnrolleeSuppliesSubject, usages: new[] { "1.3.6.1.5.5.7.3.1" }),
            Template("Approval", new[] { DomainUsers }, nameFlags: AdcsAnalysis.EnrolleeSuppliesSubject, enrollmentFlags: AdcsAnalysis.PendAllRequests),
            Template("Signature", new[] { DomainUsers }, nameFlags: AdcsAnalysis.EnrolleeSuppliesSubject, raSignatures: 1),
            Template("Unpublished", new[] { DomainUsers }, nameFlags: AdcsAnalysis.EnrolleeSuppliesSubject, published: Array.Empty<string>()),
            Template("OnlyAdmins", new[] { Enroll("Domain Admins", DomainSid + "-512") }, nameFlags: AdcsAnalysis.EnrolleeSuppliesSubject)
        };
        result = await RunAsync(new CertificateEnrollmentAbuseCheck(1), new StubAdapter(Services(safe)));
        Assert.Equal(CheckOutcome.Pass, result.Outcome);
    }

    [Fact]
    public async Task Esc2_and_esc3_are_detected_and_delegated_groups_only_warn()
    {
        var anyPurpose = Template("AnyPurpose", new[] { Helpdesk }, usages: Array.Empty<string>());
        var agent = Template("Agent", new[] { DomainUsers }, usages: new[] { AdcsAnalysis.CertificateRequestAgent });

        var result = await RunAsync(new CertificateEnrollmentAbuseCheck(2), new StubAdapter(Services(anyPurpose)));
        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.Contains("ESC2"));

        result = await RunAsync(new CertificateEnrollmentAbuseCheck(3), new StubAdapter(Services(anyPurpose, agent)));
        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.Contains("ESC3"));
        Assert.DoesNotContain(result.FindingDetails, d => d.Contains("ESC2"));
    }

    [Fact]
    public void An_enrollment_agent_policy_of_a_version_4_template_is_recognized()
    {
        var template = Template("OnBehalf", new[] { DomainUsers }, raSignatures: 1) with
        {
            RaApplicationPolicies = new[] { $"msPKI-Asymmetric-Algorithm`PZPWSTR`RSA`msPKI-RA-Application-Policies`PZPWSTR`{AdcsAnalysis.CertificateRequestAgent}`" }
        };

        Assert.True(AdcsAnalysis.RequiresEnrollmentAgentSignature(template));
        Assert.False(AdcsAnalysis.HasIssuanceControl(template));
    }

    [Fact]
    public async Task A_template_that_wants_an_enrollment_agent_signature_is_esc3_not_a_protected_template()
    {
        var agent = Template("Agent", new[] { Helpdesk }, usages: new[] { AdcsAnalysis.CertificateRequestAgent });
        var onBehalf = Template("OnBehalf", new[] { DomainUsers }, raSignatures: 1) with { RaApplicationPolicies = new[] { AdcsAnalysis.CertificateRequestAgent } };
        var signedByManager = Template("Signed", new[] { DomainUsers }, raSignatures: 1) with { RaApplicationPolicies = new[] { "1.3.6.1.4.1.311.10.3.1" } };
        var unknownPolicy = Template("Legacy", new[] { DomainUsers }, raSignatures: 1);

        var result = await RunAsync(new CertificateEnrollmentAbuseCheck(3), new StubAdapter(Services(agent, onBehalf, signedByManager, unknownPolicy)));

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.StartsWith("OnBehalf") && d.Contains("ESC3") && d.Contains("enrollment agent certificate"));
        Assert.DoesNotContain(result.FindingDetails, d => d.StartsWith("Signed") || d.StartsWith("Legacy"));

        // without a published, enrollable agent template nobody holds the certificate the signature asks for
        result = await RunAsync(new CertificateEnrollmentAbuseCheck(3), new StubAdapter(Services(onBehalf)));
        Assert.Equal(CheckOutcome.Pass, result.Outcome);
    }

    [Fact]
    public async Task A_deny_entry_removes_the_enrollment_right()
    {
        var denied = new DirectoryAclEntry
        {
            Principal = "Domain Users", PrincipalSid = DomainSid + "-513", IsAllow = false,
            Rights = DirectoryAccessRights.ExtendedRight, ObjectType = AdcsAnalysis.EnrollRight
        };
        var template = Template("Denied", new[] { DomainUsers, denied }, nameFlags: AdcsAnalysis.EnrolleeSuppliesSubject);

        var result = await RunAsync(new CertificateEnrollmentAbuseCheck(1), new StubAdapter(Services(template)));

        Assert.Equal(CheckOutcome.Pass, result.Outcome);
    }

    [Fact]
    public async Task Esc4_is_reported_for_write_access_and_ownership_but_not_for_enrollment()
    {
        var writable = Template("Writable", new[]
        {
            DomainUsers,
            new DirectoryAclEntry { Principal = "Helpdesk", PrincipalSid = DomainSid + "-1105", Rights = DirectoryAccessRights.WriteProperty }
        });
        var result = await RunAsync(new CertificateObjectControlCheck(4), new StubAdapter(Services(writable)));
        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.Contains("Helpdesk") && d.Contains("Writable"));

        var broad = Template("BroadWrite", new[]
        {
            new DirectoryAclEntry { Principal = "Authenticated Users", PrincipalSid = "S-1-5-11", Rights = DirectoryAccessRights.WriteDacl }
        });
        result = await RunAsync(new CertificateObjectControlCheck(4), new StubAdapter(Services(broad)));
        Assert.Equal(CheckOutcome.Fail, result.Outcome);

        var unpublished = Template("Unpublished", new[]
        {
            new DirectoryAclEntry { Principal = "Authenticated Users", PrincipalSid = "S-1-5-11", Rights = DirectoryAccessRights.WriteDacl }
        }, published: Array.Empty<string>());
        result = await RunAsync(new CertificateObjectControlCheck(4), new StubAdapter(Services(unpublished)));
        Assert.Equal(CheckOutcome.Warning, result.Outcome);

        var owned = Template("Owned", new[] { DomainUsers }, ownerSid: DomainSid + "-1105");
        result = await RunAsync(new CertificateObjectControlCheck(4), new StubAdapter(Services(owned)));
        Assert.Contains(result.FindingDetails, d => d.Contains("owner"));

        var clean = Template("Clean", new[] { DomainUsers, Helpdesk });
        result = await RunAsync(new CertificateObjectControlCheck(4), new StubAdapter(Services(clean)));
        Assert.Equal(CheckOutcome.Pass, result.Outcome);
    }

    [Fact]
    public async Task Cert_publishers_may_manage_pki_objects()
    {
        var info = Services(Template("Clean", new[] { DomainUsers })) with
        {
            ContainerAcls = new[]
            {
                new DirectoryObjectAcl
                {
                    DistinguishedName = "CN=Enrollment Services,CN=Public Key Services,DC=x",
                    Kind = DirectoryAclKind.PublicKeyInfrastructure,
                    OwnerSid = DomainSid + "-519",
                    Entries = new[]
                    {
                        new DirectoryAclEntry { Principal = "Cert Publishers", PrincipalSid = DomainSid + "-517", Rights = DirectoryAccessRights.GenericAll },
                        new DirectoryAclEntry { Principal = "Helpdesk", PrincipalSid = DomainSid + "-1105", Rights = DirectoryAccessRights.WriteDacl }
                    }
                }
            }
        };

        var result = await RunAsync(new CertificateObjectControlCheck(5), new StubAdapter(info));

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        Assert.DoesNotContain(result.FindingDetails, d => d.Contains("Cert Publishers"));
        Assert.Contains(result.FindingDetails, d => d.Contains("Helpdesk"));
    }

    private const string TemplatesDn = "CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=x";

    /// <summary>A template whose ACL carries an entry for the helpdesk group that it inherited from the Certificate Templates container.</summary>
    private static CertificateTemplateInfo TemplateWithInheritedHelpdeskControl(string name)
    {
        var template = Template(name, new[] { DomainUsers });
        return template with
        {
            Acl = template.Acl! with
            {
                DistinguishedName = $"CN={name},{TemplatesDn}",
                Entries = new[]
                {
                    DomainUsers,
                    new DirectoryAclEntry { Principal = "Helpdesk", PrincipalSid = DomainSid + "-1105", Rights = DirectoryAccessRights.WriteDacl, IsInherited = true }
                }
            }
        };
    }

    private static DirectoryObjectAcl TemplatesContainer(bool helpdeskControl) => new()
    {
        DistinguishedName = TemplatesDn,
        Kind = DirectoryAclKind.PublicKeyInfrastructure,
        OwnerSid = DomainSid + "-519",
        Entries = helpdeskControl
            ? new[] { new DirectoryAclEntry { Principal = "Helpdesk", PrincipalSid = DomainSid + "-1105", Rights = DirectoryAccessRights.WriteDacl } }
            : Array.Empty<DirectoryAclEntry>()
    };

    [Fact]
    public async Task Control_inherited_from_a_collected_container_is_reported_once_on_the_container()
    {
        var info = Services(TemplateWithInheritedHelpdeskControl("A"), TemplateWithInheritedHelpdeskControl("B"), TemplateWithInheritedHelpdeskControl("C"))
            with { ContainerAcls = new[] { TemplatesContainer(helpdeskControl: true) } };

        var result = await RunAsync(new CertificateObjectControlCheck(5), new StubAdapter(info));

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        var detail = Assert.Single(result.FindingDetails);
        Assert.StartsWith("PKI object CN=Certificate Templates", detail);
        Assert.Contains("Helpdesk", detail);

        // the templates can be modified all the same: ESC4 names them once and points to the container
        var templates = await RunAsync(new CertificateObjectControlCheck(4), new StubAdapter(info));
        Assert.Equal(CheckOutcome.Warning, templates.Outcome);
        Assert.StartsWith("Certificate templates (3): Helpdesk", Assert.Single(templates.FindingDetails));
    }

    [Fact]
    public async Task Control_inherited_from_a_parent_that_was_not_collected_is_not_hidden()
    {
        var info = Services(TemplateWithInheritedHelpdeskControl("A"), TemplateWithInheritedHelpdeskControl("B"), TemplateWithInheritedHelpdeskControl("C"));

        var result = await RunAsync(new CertificateObjectControlCheck(4), new StubAdapter(info));

        Assert.Equal(CheckOutcome.Warning, result.Outcome);
        var detail = Assert.Single(result.FindingDetails);
        Assert.StartsWith("3 PKI objects: Helpdesk", detail);
        Assert.Contains("inherited from a parent object that was not read", detail);
    }

    [Fact]
    public async Task A_collected_container_without_the_entry_does_not_explain_the_inherited_control()
    {
        var info = Services(TemplateWithInheritedHelpdeskControl("A")) with { ContainerAcls = new[] { TemplatesContainer(helpdeskControl: false) } };

        var result = await RunAsync(new CertificateObjectControlCheck(4), new StubAdapter(info));

        Assert.Contains("not read", Assert.Single(result.FindingDetails));
    }

    [Fact]
    public async Task Exportable_keys_and_a_missing_security_extension_have_a_check_each()
    {
        var noExtension = Template("NoExtension", new[] { Helpdesk }, enrollmentFlags: AdcsAnalysis.NoSecurityExtension);
        var exportable = Template("Exportable", new[] { DomainUsers }, privateKeyFlags: AdcsAnalysis.ExportableKey);
        var exportableServer = Template("ExportableServer", new[] { DomainUsers }, privateKeyFlags: AdcsAnalysis.ExportableKey, usages: new[] { "1.3.6.1.5.5.7.3.1" });
        var services = new StubAdapter(Services(noExtension, exportable, exportableServer));

        var keys = await RunAsync(new CertificateTemplateConfigurationCheck(), services);
        Assert.Equal(CheckOutcome.Warning, keys.Outcome);
        Assert.StartsWith("Exportable:", Assert.Single(keys.FindingDetails));

        var extension = await RunAsync(new TemplateSecurityExtensionCheck(), services);
        Assert.Equal(CheckOutcome.Warning, extension.Outcome);
        Assert.StartsWith("NoExtension", Assert.Single(extension.FindingDetails));

        var clean = new StubAdapter(Services(exportableServer));
        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new CertificateTemplateConfigurationCheck(), clean)).Outcome);
        Assert.Equal(CheckOutcome.Pass, (await RunAsync(new TemplateSecurityExtensionCheck(), clean)).Outcome);
    }

    [Fact]
    public async Task Simulation_contains_esc1_esc3_and_a_delegated_template_writer()
    {
        var enrollment = await RunSimulatedAsync("PKI-ESC1");
        Assert.Equal(CheckOutcome.Fail, enrollment.Outcome);
        Assert.Contains(enrollment.FindingDetails, d => d.Contains("CorpAuthentication") && d.Contains("ESC1"));
        Assert.DoesNotContain(enrollment.FindingDetails, d => d.StartsWith("CorpAuthenticationApproved") || d.StartsWith("OldVpnAuthentication"));

        var control = await RunSimulatedAsync("PKI-ESC4");
        Assert.Equal(CheckOutcome.Warning, control.Outcome);
        Assert.Contains(control.FindingDetails, d => d.Contains("Helpdesk"));
        Assert.DoesNotContain(control.FindingDetails, d => d.Contains("Cert Publishers"));

        var hygiene = await RunSimulatedAsync("AD-1003");
        Assert.Equal(CheckOutcome.Fail, hygiene.Outcome);
        Assert.Contains(hygiene.FindingDetails, d => d.StartsWith("Template WorkstationAuth") && d.Contains("1024"));
        Assert.Matches(@"^Keys that are too short: \d+; unusual RSA exponents: \d+\.$|^Keys that are too short: \d+\.$", hygiene.Summary);
    }

    [Fact]
    public async Task The_template_list_has_the_published_templates_only()
    {
        var adapter = new SimulationActiveDirectoryAdapter(null);
        var all = (await adapter.GetCertificateServicesAsync()).Templates;
        var list = System.Text.Json.JsonSerializer.SerializeToElement((await CertificateTemplateList.BuildAsync(adapter)).ToFindings(anonymize: false)).GetProperty("templates").EnumerateArray().ToList();

        Assert.Equal(all.Where(t => t.PublishedOn.Count > 0).Select(t => t.Name).Order(StringComparer.OrdinalIgnoreCase), list.Select(t => t.GetProperty("name").GetString()));
        Assert.Contains(all, t => t.PublishedOn.Count == 0);
        var risky = list.Single(t => t.GetProperty("name").GetString() == "CorpAuthentication");
        Assert.True(risky.GetProperty("suppliesSubject").GetBoolean() && risky.GetProperty("logon").GetBoolean() && !risky.GetProperty("approval").GetBoolean());
    }

    private static RodcPrincipal P(string name, string sid) => new() { Name = name, Sid = sid };

    private static RodcPolicyInfo Rodc(RodcPrincipal[] allowed, RodcPrincipal[] denied, params string[] revealed) =>
        new() { Name = "RODC1", Allowed = allowed, Denied = denied, RevealedAccounts = revealed };

    private static readonly RodcPrincipal DeniedGroup = P("Denied RODC Password Replication Group", DomainSid + "-572");
    private static readonly RodcPrincipal AllowedGroup = P("Allowed RODC Password Replication Group", DomainSid + "-571");

    [Fact]
    public async Task Rodc_check_is_not_applicable_without_rodcs()
    {
        var result = await RunAsync(new RodcPasswordReplicationCheck(), new StubAdapter());

        Assert.Equal(CheckOutcome.NotApplicable, result.Outcome);
    }

    [Fact]
    public async Task Rodc_with_default_policy_passes()
    {
        var rodc = Rodc(new[] { AllowedGroup }, new[] { DeniedGroup }, "branch.user", "RODC1$");

        var result = await RunAsync(new RodcPasswordReplicationCheck(), new StubAdapter(rodcs: new[] { rodc }));

        Assert.Equal(CheckOutcome.Pass, result.Outcome);
    }

    [Fact]
    public async Task Rodc_check_fails_for_cached_privileged_accounts_and_broad_or_privileged_allowed_groups()
    {
        // "shadowadmin" is an effective member of Domain Admins in the simulation data
        var rodc = Rodc(new[] { AllowedGroup, P("Domain Users", DomainSid + "-513"), P("Domain Admins", DomainSid + "-512") }, new[] { DeniedGroup }, "shadowadmin", "jsmith");

        var result = await RunAsync(new RodcPasswordReplicationCheck(), new StubAdapter(rodcs: new[] { rodc }));

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.Contains("shadowadmin") && d.Contains("cached"));
        Assert.Contains(result.FindingDetails, d => d.Contains("Domain Users") && d.Contains("broad"));
        Assert.Contains(result.FindingDetails, d => d.Contains("Domain Admins") && d.Contains("privileged principal"));
        Assert.DoesNotContain(result.FindingDetails, d => d.Contains("jsmith"));
    }

    [Fact]
    public async Task Rodc_without_a_denied_list_warns()
    {
        var rodc = Rodc(new[] { AllowedGroup }, new[] { P("Administrators", "S-1-5-32-544") });

        var result = await RunAsync(new RodcPasswordReplicationCheck(), new StubAdapter(rodcs: new[] { rodc }));

        Assert.Equal(CheckOutcome.Warning, result.Outcome);

        var complete = Rodc(new[] { AllowedGroup },
            new[] { P("Administrators", "S-1-5-32-544"), P("Domain Admins", DomainSid + "-512"), P("Enterprise Admins", DomainSid + "-519"), P("Schema Admins", DomainSid + "-518") });
        result = await RunAsync(new RodcPasswordReplicationCheck(), new StubAdapter(rodcs: new[] { complete }));
        Assert.Equal(CheckOutcome.Pass, result.Outcome);
    }

    [Fact]
    public async Task Simulation_rodc_caches_a_privileged_account_and_allows_domain_users()
    {
        var result = await RunSimulatedAsync("AD-1105");

        Assert.Equal(CheckOutcome.Fail, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.Contains("helpdesk.lead"));
        Assert.Contains(result.FindingDetails, d => d.Contains("Domain Users"));
    }
}
