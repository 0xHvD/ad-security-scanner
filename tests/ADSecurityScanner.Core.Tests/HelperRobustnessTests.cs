using System.Text;
using ADSecurityScanner.Core.Adapters.Helpers;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>
/// Regression tests for the defects of the bug hunt in the collectors' pure helpers: malformed input must not lose data,
/// overflow or turn "unreadable" into "clean".
/// </summary>
public class HelperRobustnessTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "adsecscan-robust-" + Guid.NewGuid().ToString("N"));

    public HelperRobustnessTests() => Directory.CreateDirectory(_root);

    public void Dispose() => Directory.Delete(_root, recursive: true);

    // ---- Registry.pol ----

    private static byte[] PolEntry(string key, string name, int type, byte[] data, int? declaredSize = null)
    {
        var bytes = new List<byte>();
        void Char(char c) => bytes.AddRange(BitConverter.GetBytes(c));
        void Str(string s) { bytes.AddRange(Encoding.Unicode.GetBytes(s)); bytes.AddRange(new byte[] { 0, 0 }); }

        Char('['); Str(key); Char(';'); Str(name); Char(';');
        bytes.AddRange(BitConverter.GetBytes(type)); Char(';');
        bytes.AddRange(BitConverter.GetBytes(declaredSize ?? data.Length)); Char(';');
        bytes.AddRange(data); Char(']');
        return bytes.ToArray();
    }

    private static byte[] Pol(params byte[][] entries) =>
        BitConverter.GetBytes(0x67655250u).Concat(BitConverter.GetBytes(1)).Concat(entries.SelectMany(e => e)).ToArray();

    [Fact]
    public void A_registry_pol_entry_with_a_huge_size_keeps_the_entries_before_it_and_does_not_throw()
    {
        var bytes = Pol(
            PolEntry(@"Software\X", "Good", 4, BitConverter.GetBytes(7)),
            PolEntry(@"Software\X", "Evil", 4, BitConverter.GetBytes(1), declaredSize: int.MaxValue));

        var values = RegistryPolParser.Parse(bytes, PolicyHive.Machine)!;

        var good = Assert.Single(values);
        Assert.Equal(7, good.Number);
    }

    [Fact]
    public void A_deleted_value_entry_removes_the_value_of_a_lower_precedence_gpo()
    {
        var id1 = Guid.NewGuid();
        var id2 = Guid.NewGuid();
        const string domain = "DC=lab,DC=local";
        const string dcOu = "OU=Domain Controllers,DC=lab,DC=local";
        const string key = @"software\x";
        var set = new PolicyValue { Hive = PolicyHive.Machine, Key = key, Name = "enablemulticast", Number = 0 };
        var delete = RegistryPolParser.Parse(Pol(PolEntry(@"Software\X", "**del.EnableMulticast", 1, Encoding.Unicode.GetBytes("\0"))), PolicyHive.Machine)!;
        var snapshot = new PolicySettingsSnapshot
        {
            HasData = true, DomainDn = domain, DomainControllersOuDn = dcOu,
            Gpos = new[]
            {
                new GpoPolicySettings { Id = id1, Name = "Domain", Values = new[] { set } },
                new GpoPolicySettings { Id = id2, Name = "DC", Values = delete }
            },
            Containers = new[]
            {
                new GpoContainer { DistinguishedName = domain, Links = new[] { new GpoLink(id1) } },
                new GpoContainer { DistinguishedName = dcOu, Links = new[] { new GpoLink(id2) } }
            }
        };

        Assert.Equal(0, snapshot.ForDomain(PolicyHive.Machine, key, "EnableMulticast")?.Value.Number);
        Assert.Null(snapshot.ForDomainControllers(PolicyHive.Machine, key, "EnableMulticast"));
        Assert.Single(snapshot.FindAnywhere(PolicyHive.Machine, key, "EnableMulticast"));   // the delete entry is not a setting
    }

    [Fact]
    public void A_repeated_gpo_id_does_not_make_every_resolver_call_throw()
    {
        var id = Guid.NewGuid();
        var snapshot = new PolicySettingsSnapshot
        {
            HasData = true, DomainDn = "DC=lab,DC=local", DomainControllersOuDn = "OU=Domain Controllers,DC=lab,DC=local",
            Gpos = new[] { new GpoPolicySettings { Id = id, Name = "A" }, new GpoPolicySettings { Id = id, Name = "B" } },
            Containers = new[] { new GpoContainer { DistinguishedName = "DC=lab,DC=local", Links = new[] { new GpoLink(id) } } }
        };

        Assert.Null(snapshot.ForDomain(PolicyHive.Machine, "software\\x", "y"));
    }

    // ---- security templates and audit files ----

    [Fact]
    public void A_registry_value_without_a_key_does_not_throw_and_does_not_lose_the_other_values()
    {
        var values = SecurityTemplateValueParser.Convert(new Dictionary<string, string>
        {
            [@"MACHINE\Foo"] = "4,1",
            [@"MACHINE\System\CurrentControlSet\Control\Lsa\RestrictAnonymous"] = "4,1"
        });

        var value = Assert.Single(values);
        Assert.Equal("restrictanonymous", value.Name);
    }

    [Fact]
    public void Per_user_audit_rows_are_not_the_machine_wide_setting()
    {
        const string csv = "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\r\n" +
                           ",System,Audit Logon,{0CCE9215-69AE-11D9-BED3-505054503030},Success and Failure,,3\r\n" +
                           ",User:S-1-5-21-1-2-3-1105,Audit Logon,{0CCE9215-69AE-11D9-BED3-505054503030},No Auditing,,0\r\n";

        var values = AuditPolicyParser.ParseAuditCsv(csv);

        Assert.All(values.Where(v => v.Name == "logon"), v => Assert.Equal(3, v.Number));
        Assert.Equal(2, values.Count);
    }

    // ---- CA security descriptor ----

    [Fact]
    public void A_null_dacl_grants_everyone_everything_and_a_huge_dacl_offset_does_not_throw()
    {
        var header = new byte[20];
        header[0] = 1;
        BitConverter.GetBytes((ushort)0x8004).CopyTo(header, 2);   // self-relative, DACL present, offset 0 = NULL DACL

        var nullDacl = CaSecurityDescriptorParser.Parse(header, sid => sid);

        var everyone = Assert.Single(nullDacl);
        Assert.Equal("S-1-1-0", everyone.PrincipalSid);
        Assert.True(everyone.IsAllow);
        Assert.True(everyone.Rights.HasFlag(CaAccessRights.ManageCa));

        BitConverter.GetBytes(0xFFFFFFF8u).CopyTo(header, 16);
        Assert.Empty(CaSecurityDescriptorParser.Parse(header, sid => sid));
    }

    // ---- GPP scan ----

    [Fact]
    public void An_unreachable_gpo_folder_and_an_oversize_file_count_as_unreadable_not_as_clean()
    {
        var missing = GppFolderScanner.Scan(Path.Combine(_root, "does-not-exist"), Guid.NewGuid(), "Missing", CancellationToken.None);
        Assert.Equal(0, missing.FilesScanned);
        Assert.Equal(1, missing.Unreadable);

        var gpo = Path.Combine(_root, "gpo");
        Directory.CreateDirectory(Path.Combine(gpo, "Machine", "Preferences", "Groups"));
        using (var big = File.Create(Path.Combine(gpo, "Machine", "Preferences", "Groups", "Groups.xml")))
        {
            big.SetLength(5_000_001);
        }

        var oversize = GppFolderScanner.Scan(gpo, Guid.NewGuid(), "Big", CancellationToken.None);
        Assert.Equal(0, oversize.FilesScanned);
        Assert.Equal(1, oversize.Unreadable);
    }

    // ---- intervals and distinguished names ----

    [Theory]
    [InlineData(0L, 0)]
    [InlineData(long.MinValue, 0)]
    [InlineData(-36_000_000_000L, 1)]            // 1 hour
    [InlineData(-864_000_000_000L * 42, 42 * 24)]   // 42 days
    public void Ad_intervals_treat_zero_and_min_value_as_never(long ticks, int expectedHours)
    {
        Assert.Equal(TimeSpan.FromHours(expectedHours), AdIntervals.ToTimeSpan(ticks));
    }

    [Fact]
    public void Distinguished_names_are_split_at_unescaped_commas_only()
    {
        Assert.Equal(new[] { @"OU=Sales\, EMEA", "DC=corp", "DC=local" }, CheckHelpers.SplitDn(@"OU=Sales\, EMEA,DC=corp,DC=local"));
        Assert.Equal(@"OU=Sales\, EMEA", CheckHelpers.ShortDn(@"OU=Sales\, EMEA,DC=corp,DC=local"));
        Assert.Equal("Domain root", CheckHelpers.ShortDn("DC=corp,DC=local"));
        Assert.Equal("CN=AdminSDHolder", CheckHelpers.ShortDn("CN=AdminSDHolder,CN=System,DC=corp,DC=local"));
        Assert.Equal("Domain Admins", CheckHelpers.GroupName(@"CN=Domain Admins,CN=Users,DC=corp,DC=local"));
        Assert.Equal("Domain, Admins", CheckHelpers.GroupName(@"CN=Domain\, Admins,CN=Users,DC=corp,DC=local"));
    }

    [Fact]
    public void Gpp_group_names_with_the_built_in_suffix_still_count_as_local_administrators()
    {
        var action = new LocalGroupPolicyAction("Administrators (built-in)", LocalGroupActionType.Add, new[] { "Domain Users" }, AdministrativeTier.Tier1);

        Assert.True(action.AffectsLocalAdministrators);
        Assert.True(new LocalGroupPolicyAction("Remote Desktop Users (built-in)", LocalGroupActionType.Add, Array.Empty<string>(), AdministrativeTier.Tier1).AffectsLocalAdministrators);
        Assert.False(new LocalGroupPolicyAction("Hyper-V Administrators", LocalGroupActionType.Add, Array.Empty<string>(), AdministrativeTier.Tier1).AffectsLocalAdministrators);
    }

    [Fact]
    public async Task The_local_tls_stack_proves_the_protocol_it_offers_before_a_refusal_counts_as_the_servers()
    {
        // TLS 1.2 is available on every supported host; whether the legacy protocols are depends on the local stack and must not throw
        Assert.True(await TlsEndpointProbe.LocalStackOffersAsync(System.Security.Authentication.SslProtocols.Tls12));
#pragma warning disable SYSLIB0039 // the legacy protocol is the point of the probe
        _ = await TlsEndpointProbe.LocalStackOffersAsync(System.Security.Authentication.SslProtocols.Tls11);
#pragma warning restore SYSLIB0039
    }
}
