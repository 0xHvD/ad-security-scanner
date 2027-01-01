using System.Text;
using ADSecurityScanner.Core.Adapters;
using ADSecurityScanner.Core.Adapters.Helpers;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;
using ADSecurityScanner.Core.Reporting;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>What the GPOs deliver (scripts, tasks, file copies, packages), the state of their folders and the GPOs page of the report.</summary>
public class GpoContentTests
{
    private const string DomainSid = "S-1-5-21-1-2-3";

    // ---- parsers --------------------------------------------------------------------------------------------------

    [Fact]
    public void Scripts_ini_lists_every_script_with_its_section_and_parameters()
    {
        var entries = GpoPreferenceParsers.ParseScriptsIni(
            "\r\n[Startup]\r\n0CmdLine=boot.bat\r\n0Parameters=-a\r\n1CmdLine=\\\\srv\\share\\x.ps1\r\n1Parameters=\r\n[Shutdown]\r\n0CmdLine=bye.cmd\r\n0Parameters=\r\n");

        Assert.Equal(3, entries.Count);
        Assert.Equal(("Startup", "boot.bat", "-a"), (entries[0].Section, entries[0].CmdLine, entries[0].Parameters));
        Assert.Equal(@"\\srv\share\x.ps1", entries[1].CmdLine);
        Assert.Equal("Shutdown", entries[2].Section);
    }

    [Fact]
    public void Scheduled_tasks_of_both_formats_are_read_with_command_arguments_and_account()
    {
        var tasks = GpoPreferenceParsers.ParseScheduledTasks("""
            <ScheduledTasks>
              <TaskV2 name="Cleanup"><Properties runAs="LAB\svc"><Task><Actions><Exec><Command>C:\Tools\a.cmd</Command><Arguments>-x 1</Arguments></Exec></Actions></Task></Properties></TaskV2>
              <ImmediateTask name="Old"><Properties appName="\\srv\share\run.exe" args="/x" runAs="NT AUTHORITY\System"/></ImmediateTask>
            </ScheduledTasks>
            """);

        Assert.Equal(2, tasks.Count);
        Assert.Equal(("Cleanup", @"LAB\svc", @"C:\Tools\a.cmd", "-x 1"), (tasks[0].Name, tasks[0].RunAs, tasks[0].Command, tasks[0].Arguments));
        Assert.Equal(@"\\srv\share\run.exe", tasks[1].Command);
        Assert.Equal("/x", tasks[1].Arguments);
    }

    [Fact]
    public void File_copies_are_read_and_a_preference_file_with_an_entity_declaration_is_ignored_not_resolved()
    {
        var copies = GpoPreferenceParsers.ParseFileCopies("""<Files><File name="tool"><Properties fromPath="\\srv\s\tool.exe" targetPath="C:\x\tool.exe"/></File></Files>""");
        Assert.Equal(@"\\srv\s\tool.exe", Assert.Single(copies).FromPath);

        Assert.Empty(GpoPreferenceParsers.ParseFileCopies("<!DOCTYPE d [<!ENTITY e SYSTEM \"file:///etc/passwd\">]><Files><File name=\"&e;\"><Properties fromPath=\"x\"/></File></Files>"));
    }

    [Theory]
    [InlineData(@"\\dc01\SYSVOL\lab.local\Policies\{G}\Machine\a.bat", GpoPathLocation.GpoFolder, "")]
    [InlineData(@"\\dc01\NETLOGON\logon.bat", GpoPathLocation.Sysvol, "dc01")]
    [InlineData(@"\\lab.local\SYSVOL\lab.local\scripts\x.cmd", GpoPathLocation.Sysvol, "lab.local")]
    [InlineData(@"\\fs01.lab.local\tools$\a.exe", GpoPathLocation.Share, "fs01.lab.local")]
    [InlineData(@"C:\Windows\System32\cmd.exe", GpoPathLocation.Local, "")]
    [InlineData(@"%SystemRoot%\system32\x.exe", GpoPathLocation.Local, "")]
    [InlineData("powershell.exe", GpoPathLocation.Local, "")]
    [InlineData("", GpoPathLocation.Unresolved, "")]
    public void A_path_is_classified_by_where_it_lives(string path, GpoPathLocation location, string server)
    {
        Assert.Equal((location, server), GpoContentScanner.Classify(path, @"\\dc01\SYSVOL\lab.local\Policies\{G}"));
    }

    // ---- scanner on a GPO folder ----------------------------------------------------------------------------------

    private static string MakeGpoFolder(Action<string> fill)
    {
        var root = Path.Combine(Path.GetTempPath(), "cp-gpo-" + Guid.NewGuid().ToString("N"));
        var gpo = Path.Combine(root, "Policies", "{" + Guid.NewGuid() + "}");
        Directory.CreateDirectory(gpo);
        fill(gpo);
        return gpo;
    }

    private static void Write(string folder, string relative, string content, Encoding? encoding = null)
    {
        var path = Path.Combine(folder, relative);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, content, encoding ?? new UTF8Encoding(false));
    }

    private static FileSystemAclInfo Acl(string path, params (string Name, string Sid, bool Write, bool Allow)[] entries) => new()
    {
        Path = path,
        Entries = entries.Select(e => new FileSystemAclEntry { Principal = e.Name, PrincipalSid = e.Sid, CanWrite = e.Write, IsAllow = e.Allow }).ToList()
    };

    [Fact]
    public void A_gpo_folder_is_read_for_scripts_tasks_copies_versions_and_leftovers()
    {
        var gpo = MakeGpoFolder(folder =>
        {
            Write(folder, "GPT.INI", "[General]\r\nVersion=65539\r\n");
            // scripts.ini is UTF-16 with a byte order mark
            Write(folder, @"Machine/Scripts/scripts.ini", "[Startup]\r\n0CmdLine=boot.bat\r\n0Parameters=-p Secret77\r\n1CmdLine=\\\\files.other.example\\s\\x.ps1\r\n1Parameters=\r\n", Encoding.Unicode);
            Write(folder, "Machine/Scripts/Startup/boot.bat", "@echo off\r\nnet use Z: \\\\srv\\share Secret99 /user:corp\\svc\r\n");
            Write(folder, "Machine/Preferences/ScheduledTasks/ScheduledTasks.xml",
                "<ScheduledTasks><TaskV2 name=\"T\"><Properties runAs=\"SYSTEM\"><Task><Actions><Exec><Command>C:\\Tools\\a.cmd</Command><Arguments>/pass:Top55</Arguments></Exec></Actions></Task></Properties></TaskV2></ScheduledTasks>");
            Write(folder, "User/Preferences/Files/Files.xml", "<Files><File name=\"f\"><Properties fromPath=\"\\\\files.other.example\\s\\tool.exe\" targetPath=\"C:\\t.exe\"/></File></Files>");
            Write(folder, "Machine/Scripts/Startup/NtFrs-00001111-0000-0001", "leftover");
        });
        var policies = Path.GetDirectoryName(gpo)!;
        var acls = new List<string>();

        var scan = GpoContentScanner.ScanFolder(gpo, policies, Guid.NewGuid(), "Test GPO", 65537,
            path =>
            {
                acls.Add(path);
                return Acl(path, ("LAB\\Domain Users", DomainSid + "-513", true, true));
            }, readShareAcls: false, CancellationToken.None);

        Assert.True(scan.Folder.FolderExists);
        Assert.True(scan.Folder.HasSettings);
        Assert.Equal(65539, scan.Folder.SysvolVersion);
        Assert.Equal(4, scan.Items.Count);
        Assert.Contains("NtFrs-00001111", Assert.Single(scan.Morphed));

        var boot = scan.Items.Single(i => i.Path.EndsWith("boot.bat", StringComparison.Ordinal));
        Assert.Equal(GpoContentKind.StartupScript, boot.Kind);
        Assert.Equal(GpoPathLocation.GpoFolder, boot.Location);
        Assert.Equal("-p ***", boot.Arguments);
        Assert.Contains(boot.CredentialHints, h => h.Contains("parameters contain a password"));
        Assert.Contains(boot.CredentialHints, h => h.StartsWith("boot.bat, line 2:") && h.Contains("net use"));
        Assert.DoesNotContain(boot.CredentialHints, h => h.Contains("Secret"));
        Assert.NotNull(boot.Acl);

        var external = scan.Items.Single(i => i.Path.StartsWith(@"\\files.other.example", StringComparison.Ordinal) && i.Kind == GpoContentKind.StartupScript);
        Assert.Equal((GpoPathLocation.Share, "files.other.example"), (external.Location, external.Server));
        Assert.Null(external.Acl);   // shares of other servers are not contacted when readShareAcls is false
        Assert.DoesNotContain(acls, p => p.StartsWith(@"\\files.other.example", StringComparison.Ordinal));

        var task = scan.Items.Single(i => i.Kind == GpoContentKind.ScheduledTask);
        Assert.Equal("/pass:***", task.Arguments);
        Assert.Equal("SYSTEM", task.RunAs);
        Assert.Contains(task.CredentialHints, h => h.Contains("task arguments"));

        Assert.Contains(scan.Items, i => i.Kind == GpoContentKind.FileCopy && i.Server == "files.other.example");
    }

    [Fact]
    public void Share_acls_are_read_when_allowed()
    {
        var gpo = MakeGpoFolder(folder => Write(folder, "Machine/Scripts/scripts.ini", "[Startup]\r\n0CmdLine=\\\\fs\\s\\x.ps1\r\n0Parameters=\r\n"));
        var read = new List<string>();

        var scan = GpoContentScanner.ScanFolder(gpo, Path.GetDirectoryName(gpo)!, Guid.NewGuid(), "G", 0, p => { read.Add(p); return Acl(p); }, readShareAcls: true, CancellationToken.None);

        Assert.NotNull(Assert.Single(scan.Items).Acl);
        Assert.Equal(new[] { @"\\fs\s\x.ps1" }, read);
    }

    [Fact]
    public void A_folder_without_policy_files_is_empty_and_a_missing_one_is_missing_only_when_sysvol_is_reachable()
    {
        var empty = MakeGpoFolder(folder => Write(folder, "GPT.INI", "[General]\r\nVersion=0\r\n"));
        var scan = GpoContentScanner.ScanFolder(empty, Path.GetDirectoryName(empty)!, Guid.NewGuid(), "E", 0, _ => null, false, CancellationToken.None);
        Assert.True(scan.Folder.FolderExists);
        Assert.False(scan.Folder.HasSettings);

        var policies = Path.GetDirectoryName(empty)!;
        var missing = GpoContentScanner.ScanFolder(Path.Combine(policies, "{gone}"), policies, Guid.NewGuid(), "M", 1, _ => null, false, CancellationToken.None);
        Assert.False(missing.Folder.FolderExists);
        Assert.False(missing.Folder.Unreadable);

        var unreachable = GpoContentScanner.ScanFolder(Path.Combine(policies, "nope", "{gone}"), Path.Combine(policies, "nope"), Guid.NewGuid(), "U", 1, _ => null, false, CancellationToken.None);
        Assert.True(unreachable.Folder.Unreadable);   // the whole of SYSVOL is out of reach: the folder is not known to be missing
    }

    [Fact]
    public void Folders_without_a_gpo_object_are_found_and_policy_definitions_is_not_one_of_them()
    {
        var known = Guid.NewGuid();
        var orphan = Guid.NewGuid();
        var gpo = MakeGpoFolder(_ => { });
        var policies = Path.GetDirectoryName(gpo)!;
        Directory.CreateDirectory(Path.Combine(policies, "{" + known + "}"));
        Directory.CreateDirectory(Path.Combine(policies, "{" + orphan + "}"));
        Directory.CreateDirectory(Path.Combine(policies, "PolicyDefinitions"));
        var gpoId = Guid.Parse(Path.GetFileName(gpo).Trim('{', '}'));

        var found = GpoContentScanner.FindOrphanedFolders(policies, new HashSet<Guid> { known, gpoId });

        Assert.Equal(new[] { "{" + orphan + "}" }, found);
    }

    // ---- analysis -------------------------------------------------------------------------------------------------

    private static GroupPolicyObject Gpo(params GpoPermissionEntry[] permissions) =>
        new(Guid.NewGuid(), "G", AdministrativeTier.Tier2, new[] { "OU=x" }, permissions, Array.Empty<GpoPermissionEntry>(), Array.Empty<LocalGroupPolicyAction>());

    private static GpoPermissionEntry Perm(string name, string sid, GpoPermissionType type) => new(name, type) { PrincipalSid = sid };

    private static readonly GpoPermissionEntry Admins = Perm("Domain Admins", DomainSid + "-512", GpoPermissionType.EditSettings);

    [Fact]
    public void A_gpo_that_authenticated_users_or_domain_computers_can_read_and_somebody_can_apply_has_no_permission_issue()
    {
        Assert.Empty(GpoAnalysis.PermissionIssues(Gpo(Admins, Perm("Authenticated Users", "S-1-5-11", GpoPermissionType.Read), Perm("Authenticated Users", "S-1-5-11", GpoPermissionType.Apply)), linked: true));
        Assert.Empty(GpoAnalysis.PermissionIssues(Gpo(Admins, Perm("Domain Computers", DomainSid + "-515", GpoPermissionType.Read), Perm("Filter", DomainSid + "-1105", GpoPermissionType.Apply)), linked: true));
        // localized names without a SID
        Assert.Empty(GpoAnalysis.PermissionIssues(Gpo(Admins, new GpoPermissionEntry("NT-AUTORITÄT\\Authentifizierte Benutzer", GpoPermissionType.Read), new GpoPermissionEntry("Filter", GpoPermissionType.Apply)), linked: true));
    }

    [Fact]
    public void A_gpo_nobody_may_read_is_a_failure_when_linked_and_a_warning_when_not()
    {
        var gpo = Gpo(Admins, Perm("Filter", DomainSid + "-1105", GpoPermissionType.Apply));

        var linked = Assert.Single(GpoAnalysis.PermissionIssues(gpo, linked: true));
        Assert.Equal(GpoIssueLevel.Fail, linked.Level);
        Assert.Contains("MS16-072", linked.Text);
        Assert.Equal(GpoIssueLevel.Warning, Assert.Single(GpoAnalysis.PermissionIssues(gpo, linked: false)).Level);
    }

    [Fact]
    public void A_linked_gpo_that_only_administrators_may_apply_applies_to_nobody_and_missing_permission_data_is_no_finding()
    {
        var readOnly = Gpo(Admins, Perm("Authenticated Users", "S-1-5-11", GpoPermissionType.Read));
        Assert.Contains("applies to nobody", Assert.Single(GpoAnalysis.PermissionIssues(readOnly, linked: true)).Text);
        Assert.Empty(GpoAnalysis.PermissionIssues(readOnly, linked: false));

        Assert.Empty(GpoAnalysis.PermissionIssues(Gpo(), linked: true));   // the security descriptor was not read
    }

    private static GpoFolderInfo Folder(long ad = 65537, long? sysvol = 65537, bool exists = true, bool settings = true, bool unreadable = false) =>
        new() { Id = Guid.Empty, Name = "G", AdVersion = ad, SysvolVersion = sysvol, FolderExists = exists, HasSettings = settings, Unreadable = unreadable };

    [Fact]
    public void Hygiene_reports_unlinked_disabled_missing_mismatched_and_empty_gpos()
    {
        var id = Guid.NewGuid();
        var enabled = new[] { new GpoContainer { DistinguishedName = "OU=x", Links = new[] { new GpoLink(id) } } };
        var disabled = new[] { new GpoContainer { DistinguishedName = "OU=x", Links = new[] { new GpoLink(id, Enabled: false) } } };

        Assert.Empty(GpoAnalysis.HygieneIssues(Folder(), null, enabled, id));
        Assert.Contains("not linked", Assert.Single(GpoAnalysis.HygieneIssues(Folder(), null, Array.Empty<GpoContainer>(), id)).Text);
        Assert.Contains("disabled links", Assert.Single(GpoAnalysis.HygieneIssues(Folder(), null, disabled, id)).Text);
        Assert.Empty(GpoAnalysis.HygieneIssues(Folder(), null, null, id));   // links unknown: no statement
        Assert.Contains("both disabled", Assert.Single(GpoAnalysis.HygieneIssues(Folder(), new GpoPolicySettings { ComputerConfigurationEnabled = false, UserConfigurationEnabled = false }, enabled, id)).Text);
        Assert.Contains("missing in SYSVOL", Assert.Single(GpoAnalysis.HygieneIssues(Folder(exists: false, sysvol: null), null, enabled, id)).Text);
        Assert.Contains("computer 1, user 3", Assert.Single(GpoAnalysis.HygieneIssues(Folder(ad: 65539), null, enabled, id)).Text);
        Assert.Contains("empty", Assert.Single(GpoAnalysis.HygieneIssues(Folder(settings: false), null, enabled, id)).Text);
        Assert.Contains("GPT.INI", Assert.Single(GpoAnalysis.HygieneIssues(Folder(sysvol: null), null, enabled, id)).Text);
        Assert.Empty(GpoAnalysis.HygieneIssues(Folder(unreadable: true, exists: false), null, enabled, id));   // SYSVOL was not reachable: nothing is known
    }

    private static GpoContentItem Item(GpoPathLocation location, FileSystemAclInfo? acl = null, GpoContentKind kind = GpoContentKind.StartupScript, string server = "", params string[] hints) => new()
    {
        GpoName = "G", Kind = kind, Path = @"\\fs01.lab.local\s\x.ps1", Location = location, Server = server, Acl = acl, CredentialHints = hints
    };

    private static readonly string[] Domains = { "lab.local" };

    [Fact]
    public void A_target_that_a_broad_group_may_change_fails_and_a_delegated_group_only_warns()
    {
        var broad = GpoAnalysis.ContentIssues(Item(GpoPathLocation.Share, Acl("p", ("Domain Users", DomainSid + "-513", true, true)), server: "fs01.lab.local"), Domains);
        var delegated = GpoAnalysis.ContentIssues(Item(GpoPathLocation.Share, Acl("p", ("Helpdesk", DomainSid + "-1105", true, true)), server: "fs01.lab.local"), Domains);

        Assert.Equal(GpoIssueLevel.Fail, Assert.Single(broad).Level);
        Assert.Contains("Domain Users (broad group)", broad[0].Text);
        Assert.Equal(GpoIssueLevel.Warning, Assert.Single(delegated).Level);
    }

    [Fact]
    public void Administrators_read_only_entries_and_a_deny_entry_do_not_make_a_target_changeable()
    {
        var acl = Acl("p",
            ("Administrators", "S-1-5-32-544", true, true),
            ("SYSTEM", "S-1-5-18", true, true),
            ("Domain Admins", DomainSid + "-512", true, true),
            ("Domain Users", DomainSid + "-513", false, true),                    // read only
            ("Helpdesk", DomainSid + "-1105", true, true),
            ("Helpdesk", DomainSid + "-1105", true, false));                       // denied again

        Assert.Empty(GpoAnalysis.ContentIssues(Item(GpoPathLocation.Share, acl, server: "fs01.lab.local"), Domains));
    }

    [Fact]
    public void A_password_in_a_command_line_or_script_fails_and_the_text_names_the_hint_not_the_password()
    {
        var issue = Assert.Single(GpoAnalysis.ContentIssues(Item(GpoPathLocation.Local, hints: "x.bat, line 2: a password is passed to net use"), Domains));

        Assert.Equal(GpoIssueLevel.Fail, issue.Level);
        Assert.Contains("line 2", issue.Text);
    }

    [Fact]
    public void A_server_outside_the_domain_a_missing_sysvol_target_and_a_local_task_are_judged_separately()
    {
        Assert.Contains("outside the domain", Assert.Single(GpoAnalysis.ContentIssues(Item(GpoPathLocation.Share, server: "files.partner.example"), Domains)).Text);
        Assert.Empty(GpoAnalysis.ContentIssues(Item(GpoPathLocation.Share, server: "fs01"), Domains));                  // a NetBIOS name is inside
        Assert.Empty(GpoAnalysis.ContentIssues(Item(GpoPathLocation.Share, server: "files.lab.local"), Domains));
        Assert.Contains("does not exist", Assert.Single(GpoAnalysis.ContentIssues(Item(GpoPathLocation.GpoFolder), Domains)).Text);
        Assert.Empty(GpoAnalysis.ContentIssues(Item(GpoPathLocation.Local, kind: GpoContentKind.ScheduledTask), Domains));
        Assert.Empty(GpoAnalysis.ContentIssues(Item(GpoPathLocation.GpoFolder, kind: GpoContentKind.ScheduledTask), Domains));
    }

    // ---- the simulation, the overview and the pages ---------------------------------------------------------------

    [Fact]
    public async Task The_simulated_gpo_content_describes_the_same_gpos_as_the_gpo_list()
    {
        var adapter = new SimulationActiveDirectoryAdapter(null);
        var gpos = await adapter.GetGroupPolicyObjectsAsync();
        var content = await adapter.GetGpoContentAsync();

        Assert.Equal(gpos.Select(g => g.Id).Order(), content.Gpos.Select(g => g.Id).Order());
        Assert.All(content.Gpos, folder => Assert.Equal(gpos.Single(g => g.Id == folder.Id).Name, folder.Name));
        Assert.All(content.Items, item => Assert.Equal(gpos.Single(g => g.Id == item.GpoId).Name, item.GpoName));
    }

    private static async Task<AssessmentReport> RunAsync(params string[] extraArgs)
    {
        var context = AssessmentContext.FromCommandLine(new[] { "--simulate" }.Concat(extraArgs).ToArray());
        return await new AssessmentEngine(CheckRegistry.CreateDefaultChecks(), new ActiveDirectoryAdapterFactory()).RunAsync(context);
    }

    /// <summary>The checks append their replication leftovers with an explanation; the page lists them the same way.</summary>
    private static string Normalise(string text) => text.Replace("Workstation Hardening: User", "GPO 'Workstation Hardening': User");

    private sealed class NoContentAdapter : ForwardingAdapter
    {
        public override Task<GpoContentScanResult> GetGpoContentAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(new GpoContentScanResult { HasData = false, Detail = "denied" });
    }
}
