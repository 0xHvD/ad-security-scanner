using System.Text;
using ADSecurityScanner.Core.Adapters.Helpers;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

public class PolicySettingsTests
{
    private static byte[] PolEntry(string key, string name, int type, byte[] data)
    {
        var bytes = new List<byte>();
        void Char(char c) => bytes.AddRange(BitConverter.GetBytes(c));
        void Str(string s) { bytes.AddRange(Encoding.Unicode.GetBytes(s)); bytes.AddRange(new byte[] { 0, 0 }); }

        Char('['); Str(key); Char(';'); Str(name); Char(';');
        bytes.AddRange(BitConverter.GetBytes(type)); Char(';');
        bytes.AddRange(BitConverter.GetBytes(data.Length)); Char(';');
        bytes.AddRange(data); Char(']');
        return bytes.ToArray();
    }

    private static byte[] Pol(params byte[][] entries) =>
        BitConverter.GetBytes(0x67655250u).Concat(BitConverter.GetBytes(1)).Concat(entries.SelectMany(e => e)).ToArray();

    [Fact]
    public void Registry_pol_dword_string_and_multi_string_values_are_read()
    {
        var bytes = Pol(
            PolEntry(@"Software\Policies\Microsoft\Windows\WinRM\Service", "AllowUnencryptedTraffic", 4, BitConverter.GetBytes(1)),
            PolEntry(@"Software\Policies\Microsoft\Windows\WinRM\Service", "IPv4Filter", 1, Encoding.Unicode.GetBytes("*\0")),
            PolEntry(@"System\X", "Pipes", 7, Encoding.Unicode.GetBytes("a\0b\0\0")),
            PolEntry(@"System\X", "**del.Gone", 1, Encoding.Unicode.GetBytes("\0")));

        var values = RegistryPolParser.Parse(bytes, PolicyHive.Machine)!;

        Assert.Equal(4, values.Count);
        Assert.True(values[3].Deleted);   // "**del.Gone" is a tombstone, not a setting
        Assert.Equal("gone", values[3].Name);
        var dword = values[0];
        Assert.Equal(@"software\policies\microsoft\windows\winrm\service", dword.Key);
        Assert.Equal("allowunencryptedtraffic", dword.Name);
        Assert.Equal(1, dword.Number);
        Assert.Equal("*", values[1].Text);
        Assert.Equal("a|b", values[2].Text);
    }

    [Fact]
    public void Registry_pol_with_a_wrong_signature_is_rejected_and_truncated_data_keeps_the_valid_prefix()
    {
        Assert.Null(RegistryPolParser.Parse(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9 }, PolicyHive.Machine));

        var good = PolEntry("K", "N", 4, BitConverter.GetBytes(7));
        var truncated = Pol(good).Concat(new byte[] { 0x5B, 0x00, 0x41 }).ToArray();
        var values = RegistryPolParser.Parse(truncated, PolicyHive.User)!;

        Assert.Single(values);
        Assert.Equal(PolicyHive.User, values[0].Hive);
        Assert.Equal(7, values[0].Number);
    }

    [Fact]
    public void Security_template_registry_values_become_policy_values()
    {
        var values = SecurityTemplateValueParser.Convert(new Dictionary<string, string>
        {
            [@"MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel"] = "4,5",
            [@"MACHINE\System\CurrentControlSet\Services\LanmanServer\Parameters\NullSessionPipes"] = "7,browser,spoolss",
            [@"MACHINE\System\CurrentControlSet\Control\Lsa\LsaCfgFlags"] = "4,0x2",
            [@"MACHINE\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\LegalNoticeText"] = "1,Hello"
        });

        Assert.Equal(4, values.Count);
        Assert.Equal(5, values[0].Number);
        Assert.Equal(@"system\currentcontrolset\control\lsa", values[0].Key);
        Assert.Equal("lmcompatibilitylevel", values[0].Name);
        Assert.Equal("browser|spoolss", values[1].Text);
        Assert.Equal(2, values[2].Number);
        Assert.Equal("Hello", values[3].Text);
    }

    [Fact]
    public void Group_policy_links_are_parsed_with_their_options_and_in_order()
    {
        var links = GroupPolicyLinkParser.Parse(
            "[LDAP://cn={31B2F340-016D-11D2-945F-00C04FB984F9},cn=policies,cn=system,DC=lab,DC=local;0]" +
            "[LDAP://cn={6AC1786C-016F-11D2-945F-00C04FB984F9},cn=policies,cn=system,DC=lab,DC=local;3]" +
            "[LDAP://cn={AAAAAAAA-0000-0000-0000-000000000003},cn=policies,cn=system,DC=lab,DC=local;2]");

        Assert.Equal(3, links.Count);
        Assert.True(links[0].Enabled);
        Assert.False(links[0].Enforced);
        Assert.False(links[1].Enabled);
        Assert.True(links[1].Enforced);
        Assert.True(links[2].Enabled);
        Assert.True(links[2].Enforced);
        Assert.Empty(GroupPolicyLinkParser.Parse(null));
        Assert.Empty(GroupPolicyLinkParser.Parse("garbage"));
    }

    // --- effective policy resolution -------------------------------------------------------------------------

    private const string Domain = "DC=lab,DC=local";
    private const string DcOu = "OU=Domain Controllers,DC=lab,DC=local";
    private const string Key = @"system\currentcontrolset\control\lsa";

    private static readonly Guid Id1 = Guid.Parse("00000000-0000-0000-0000-000000000001");
    private static readonly Guid Id2 = Guid.Parse("00000000-0000-0000-0000-000000000002");
    private static readonly Guid Id3 = Guid.Parse("00000000-0000-0000-0000-000000000003");

    private static GpoPolicySettings Gpo(Guid id, string name, long? level, bool computerEnabled = true) =>
        new()
        {
            Id = id,
            Name = name,
            ComputerConfigurationEnabled = computerEnabled,
            Values = level is null ? Array.Empty<PolicyValue>() : new[] { new PolicyValue { Key = Key, Name = "lmcompatibilitylevel", Number = level } }
        };

    private static PolicySettingsSnapshot Snapshot(IEnumerable<GpoPolicySettings> gpos, params GpoContainer[] containers) =>
        new() { HasData = true, DomainDn = Domain, DomainControllersOuDn = DcOu, Gpos = gpos.ToList(), Containers = containers };

    private static long? Level(EffectivePolicyValue? value) => value?.Value.Number;

    [Fact]
    public void The_ou_policy_overrides_the_domain_policy_for_domain_controllers_only()
    {
        var snapshot = Snapshot(
            new[] { Gpo(Id1, "Domain", 2), Gpo(Id2, "DC", 5) },
            new GpoContainer { DistinguishedName = Domain, Links = new[] { new GpoLink(Id1) } },
            new GpoContainer { DistinguishedName = DcOu, Links = new[] { new GpoLink(Id2) } });

        Assert.Equal(5, Level(snapshot.ForDomainControllers(PolicyHive.Machine, Key, "LmCompatibilityLevel")));
        Assert.Equal(2, Level(snapshot.ForDomain(PolicyHive.Machine, Key, "LmCompatibilityLevel")));
    }

    [Fact]
    public void The_last_link_of_a_container_has_the_highest_precedence()
    {
        var snapshot = Snapshot(
            new[] { Gpo(Id1, "Low", 1), Gpo(Id2, "High", 4) },
            new GpoContainer { DistinguishedName = Domain, Links = new[] { new GpoLink(Id1), new GpoLink(Id2) } });

        var effective = snapshot.ForDomain(PolicyHive.Machine, Key, "LmCompatibilityLevel")!;

        Assert.Equal(4, effective.Value.Number);
        Assert.Equal("High", effective.GpoName);
    }

    [Fact]
    public void An_enforced_domain_policy_beats_the_ou_policy()
    {
        var snapshot = Snapshot(
            new[] { Gpo(Id1, "Domain enforced", 5), Gpo(Id2, "DC", 1) },
            new GpoContainer { DistinguishedName = Domain, Links = new[] { new GpoLink(Id1, Enforced: true) } },
            new GpoContainer { DistinguishedName = DcOu, Links = new[] { new GpoLink(Id2) } });

        Assert.Equal(5, Level(snapshot.ForDomainControllers(PolicyHive.Machine, Key, "LmCompatibilityLevel")));
    }

    [Fact]
    public void Block_inheritance_discards_non_enforced_parent_policies_but_not_enforced_ones()
    {
        var blocked = Snapshot(
            new[] { Gpo(Id1, "Domain", 5) },
            new GpoContainer { DistinguishedName = Domain, Links = new[] { new GpoLink(Id1) } },
            new GpoContainer { DistinguishedName = DcOu, BlocksInheritance = true });
        var enforced = Snapshot(
            new[] { Gpo(Id1, "Domain", 5) },
            new GpoContainer { DistinguishedName = Domain, Links = new[] { new GpoLink(Id1, Enforced: true) } },
            new GpoContainer { DistinguishedName = DcOu, BlocksInheritance = true });

        Assert.Null(blocked.ForDomainControllers(PolicyHive.Machine, Key, "LmCompatibilityLevel"));
        Assert.Equal(5, Level(enforced.ForDomainControllers(PolicyHive.Machine, Key, "LmCompatibilityLevel")));
    }

    [Fact]
    public void Disabled_links_and_disabled_computer_configurations_do_not_apply()
    {
        var snapshot = Snapshot(
            new[] { Gpo(Id1, "Disabled link", 5), Gpo(Id2, "Computer config off", 4, computerEnabled: false), Gpo(Id3, "Active", 3) },
            new GpoContainer
            {
                DistinguishedName = Domain,
                Links = new[] { new GpoLink(Id3), new GpoLink(Id1, Enabled: false), new GpoLink(Id2) }
            });

        Assert.Equal(3, Level(snapshot.ForDomain(PolicyHive.Machine, Key, "LmCompatibilityLevel")));
    }

    [Fact]
    public void Unlinked_gpos_are_ignored_and_find_anywhere_lists_every_linked_occurrence()
    {
        var snapshot = Snapshot(
            new[] { Gpo(Id1, "Linked at OU", 1), Gpo(Id2, "Unlinked", 1) },
            new GpoContainer { DistinguishedName = "OU=Workstations," + Domain, Links = new[] { new GpoLink(Id1) } });

        Assert.Null(snapshot.ForDomain(PolicyHive.Machine, Key, "LmCompatibilityLevel"));
        var found = Assert.Single(snapshot.FindAnywhere(PolicyHive.Machine, Key, "LmCompatibilityLevel"));
        Assert.Equal("Linked at OU", found.GpoName);
        Assert.Contains("Workstations", found.Container);
    }

    [Fact]
    public void Value_lookup_normalises_case_and_separators()
    {
        var snapshot = Snapshot(
            new[] { Gpo(Id1, "Domain", 5) },
            new GpoContainer { DistinguishedName = Domain, Links = new[] { new GpoLink(Id1) } });

        Assert.Equal(5, Level(snapshot.ForDomain(PolicyHive.Machine, @"System\CurrentControlSet\Control\Lsa\", "LmCompatibilityLevel")));
    }
}
