using System.Text;
using ADSecurityScanner.Core.Adapters.Helpers;
using ADSecurityScanner.Core.Checks.GroupPolicy;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>
/// The file readers of the policy and GPP collectors, run on a GPO folder that is built on disk like the one in SYSVOL:
/// security template, advanced audit policy, Registry.pol and preference files go through the real parsers and then through
/// the effective-policy resolution.
/// </summary>
public class SysvolFolderTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "adsecscan-sysvol-" + Guid.NewGuid().ToString("N"));

    public SysvolFolderTests() => Directory.CreateDirectory(_root);

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private string Gpo(string name)
    {
        var path = Path.Combine(_root, name);
        Directory.CreateDirectory(path);
        return path;
    }

    private static void Write(string gpo, string relative, string content, Encoding? encoding = null)
    {
        var path = Path.Combine(gpo, relative.Replace('/', Path.DirectorySeparatorChar));
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, content, encoding ?? new UTF8Encoding(false));
    }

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

    private const string DomainDn = "DC=x,DC=y";
    private const string DcOu = "OU=Domain Controllers," + DomainDn;

    private static PolicySettingsSnapshot Snapshot(IReadOnlyList<PolicyValue> values, bool link = true)
    {
        var id = Guid.NewGuid();
        return new PolicySettingsSnapshot
        {
            HasData = true,
            DomainDn = DomainDn,
            DomainControllersOuDn = DcOu,
            Gpos = new[] { new GpoPolicySettings { Id = id, Name = "Test GPO", Values = values } },
            Containers = new[] { new GpoContainer { DistinguishedName = DcOu, Links = link ? new[] { new GpoLink(id) } : Array.Empty<GpoLink>() } }
        };
    }

    private const string Template = """
        [Unicode]
        Unicode=yes
        [Event Audit]
        AuditDSAccess = 3
        [Registry Values]
        MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel=4,5
        MACHINE\System\CurrentControlSet\Services\NTDS\Parameters\LDAPServerIntegrity=4,2
        [Privilege Rights]
        SeDenyNetworkLogonRight = *S-1-5-21-1-2-3-512,Guest
        [Group Membership]
        *S-1-5-32-544__Members = *S-1-5-21-1-2-3-1105
        [Version]
        signature="$CHICAGO$"
        """;

    [Fact]
    public void A_gpo_folder_is_read_from_the_template_the_audit_csv_and_both_registry_pol_files()
    {
        var gpo = Gpo("{1}");
        Write(gpo, "Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf", Template, Encoding.Unicode);
        Write(gpo, "Machine/Microsoft/Windows NT/Audit/audit.csv",
            "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value\r\n" +
            ",System,Audit Directory Service Changes,{0CCE923C-69AE-11D9-BED3-505054503030},Success,,1\r\n");
        File.WriteAllBytes(Path.Combine(gpo, "Machine", "Registry.pol"),
            Pol(PolEntry(@"Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging", 4, BitConverter.GetBytes(1))));
        Directory.CreateDirectory(Path.Combine(gpo, "User"));
        File.WriteAllBytes(Path.Combine(gpo, "User", "Registry.pol"),
            Pol(PolEntry(@"Software\Policies\Microsoft\Windows\Personalization", "NoLockScreen", 4, BitConverter.GetBytes(1))));

        var values = new List<PolicyValue>();
        var ok = GpoFolderReader.TryReadValues(gpo, values);

        Assert.True(ok);
        var snapshot = Snapshot(values);
        Assert.Equal(5, PolicyValues.Number(snapshot.ForDomainControllers(PolicyHive.Machine, PolicyKeys.Lsa, "LmCompatibilityLevel")));
        Assert.Equal(2, PolicyValues.Number(snapshot.ForDomainControllers(PolicyHive.Machine, PolicyKeys.NtdsParameters, "LDAPServerIntegrity")));
        Assert.Equal(1, PolicyValues.Number(snapshot.ForDomainControllers(PolicyHive.Machine, PolicyKeys.ScriptBlockLogging, "EnableScriptBlockLogging")));
        Assert.True(AuditPolicy.DirectoryChangesAudited(snapshot));
        Assert.Contains(values, v => v.Hive == PolicyHive.User && v.Name == "nolockscreen");
        var rights = Assert.Single(values, v => v.Key == PolicyValue.UserRightsKey);
        Assert.Equal("sedenynetworklogonright", rights.Name);
        Assert.Equal("S-1-5-21-1-2-3-512|Guest", rights.Text);
        Assert.Contains(values, v => v.Key == PolicyValue.GroupMembershipKey && v.Text == "S-1-5-21-1-2-3-1105");
        Assert.Contains(values, v => v.Key == PolicyValue.LegacyAuditKey);
    }

    [Fact]
    public void An_unlinked_gpo_does_not_contribute_to_the_effective_policy()
    {
        var gpo = Gpo("{2}");
        Write(gpo, "Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf", Template, Encoding.Unicode);
        var values = new List<PolicyValue>();
        GpoFolderReader.TryReadValues(gpo, values);

        var snapshot = Snapshot(values, link: false);

        Assert.Null(snapshot.ForDomainControllers(PolicyHive.Machine, PolicyKeys.Lsa, "LmCompatibilityLevel"));
        Assert.Empty(snapshot.FindAnywhere(PolicyHive.Machine, PolicyKeys.Lsa, "LmCompatibilityLevel"));
    }

    [Fact]
    public void A_missing_folder_is_unreadable_and_an_empty_one_is_readable_without_values()
    {
        var values = new List<PolicyValue>();

        Assert.False(GpoFolderReader.TryReadValues(Path.Combine(_root, "does-not-exist"), values));
        Assert.True(GpoFolderReader.TryReadValues(Gpo("{3}"), values));
        Assert.Empty(values);
    }

    [Fact]
    public void Corrupt_files_do_not_stop_the_other_files_of_the_gpo_from_being_read()
    {
        var gpo = Gpo("{4}");
        Write(gpo, "Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf", Template, Encoding.Unicode);
        File.WriteAllBytes(Path.Combine(gpo, "Machine", "Registry.pol"), new byte[] { 1, 2, 3 });
        Write(gpo, "Machine/Microsoft/Windows NT/Audit/audit.csv", "garbage\r\nmore,garbage\r\n");

        var values = new List<PolicyValue>();
        var ok = GpoFolderReader.TryReadValues(gpo, values);

        Assert.True(ok);
        Assert.Contains(values, v => v.Name == "lmcompatibilitylevel");
    }

    // ---- GPP preferences ----

    private const string Cpassword = "edBSHOwhZLTjt/QS9FeIcJ83mjWA98gw9guKOhJOdcqh+ZGMeXOsQbCpZ3xUjTLfCuNH8pG5aSVYdYw/NglVmQ";

    [Fact]
    public void Stored_passwords_are_found_in_machine_and_user_preferences_and_the_values_are_not_kept()
    {
        var gpo = Gpo("{5}");
        var id = Guid.NewGuid();
        Write(gpo, "Machine/Preferences/Groups/Groups.xml", $"<Groups><User name=\"Admin\"><Properties cpassword=\"{Cpassword}\" userName=\"Administrator\"/></User></Groups>");
        Write(gpo, "User/Preferences/Drives/Drives.xml", $"<Drives><Drive name=\"S:\"><Properties cpassword=\"{Cpassword}\" userName=\"x\\svc\"/></Drive></Drives>");
        Write(gpo, "Machine/Preferences/Printers/Printers.xml", "<Printers><Printer name=\"P\"><Properties cpassword=\"\"/></Printer></Printers>");
        Write(gpo, "Machine/Preferences/readme.txt", "not scanned");

        var result = GppFolderScanner.Scan(gpo, id, "Legacy GPO", CancellationToken.None);

        Assert.Equal(3, result.FilesScanned);
        Assert.Equal(0, result.Unreadable);
        Assert.Equal(2, result.Findings.Count);
        Assert.All(result.Findings, f => Assert.Equal(id, f.GpoId));
        Assert.Contains(result.Findings, f => f.File.Replace('\\', '/') == "Machine/Preferences/Groups/Groups.xml" && f.UserName == "Administrator");
        Assert.Contains(result.Findings, f => f.File.Replace('\\', '/') == "User/Preferences/Drives/Drives.xml");
        // the findings must carry neither the encrypted nor the decrypted password: look at everything a serializer would see
        var serialized = System.Text.Json.JsonSerializer.Serialize(result.Findings);
        Assert.DoesNotContain(Cpassword, serialized);
        Assert.DoesNotContain(result.Findings, f => f.ToString()!.Contains(Cpassword));
    }

    [Fact]
    public void A_gpo_without_preferences_and_malformed_xml_yield_no_findings_and_no_failure()
    {
        var gpo = Gpo("{6}");
        Assert.Equal(0, GppFolderScanner.Scan(gpo, Guid.NewGuid(), "empty", CancellationToken.None).FilesScanned);

        Write(gpo, "Machine/Preferences/Groups/Groups.xml", "<Groups><User");
        var broken = GppFolderScanner.Scan(gpo, Guid.NewGuid(), "broken", CancellationToken.None);
        Assert.Equal(1, broken.FilesScanned);
        Assert.Empty(broken.Findings);
    }

    [Fact]
    public void A_cancelled_scan_throws()
    {
        var gpo = Gpo("{7}");
        Write(gpo, "Machine/Preferences/Groups/Groups.xml", "<Groups/>");
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();

        Assert.Throws<OperationCanceledException>(() => GppFolderScanner.Scan(gpo, Guid.NewGuid(), "x", cancelled.Token));
    }
}
