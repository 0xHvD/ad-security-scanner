using System.Text.Json;
using ADSecurityScanner.Core.Adapters.Helpers;
using ADSecurityScanner.Core.Checks.DomainConfiguration;
using ADSecurityScanner.Core.Exceptions;
using ADSecurityScanner.Core.Models;
using ADSecurityScanner.Core.Reporting;
using ADSecurityScanner.Core.Tracking;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>Input that is unusual but possible: names that look like parts of the file, damaged files, rare notations.</summary>
public sealed class RobustnessTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("adsec-robust").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private string Write(string name, string content)
    {
        var path = Path.Combine(_directory, name);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, content);
        return path;
    }

    // ---------------------------------------------------------------- anonymization

    private sealed class NamesAdapter : ForwardingAdapter
    {
        public override Task<IReadOnlyCollection<UserAccountInfo>> GetUserAccountsAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyCollection<UserAccountInfo>>(Array.Empty<UserAccountInfo>());

        public override Task<IReadOnlyCollection<ComputerAccountInfo>> GetComputerAccountsAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyCollection<ComputerAccountInfo>>(new[] { new ComputerAccountInfo { Name = "details" }, new ComputerAccountInfo { Name = "open" }, new ComputerAccountInfo { Name = "FILESRV" } });

        public override async Task<DomainInfo> GetDomainInfoAsync(CancellationToken cancellationToken = default) =>
            (await base.GetDomainInfoAsync(cancellationToken)) with { DomainName = "corp.customer.example", ForestName = "corp.customer.example", NetBiosName = "CUSTAD" };
    }

    private static async Task<JsonElement> Anonymized(object content)
    {
        var anonymizer = await Anonymizer.BuildAsync(new NamesAdapter());
        return JsonDocument.Parse(anonymizer.ApplyToJson(JsonSerializer.Serialize(content, FindingsDocument.SerializerOptions))).RootElement;
    }

    [Fact]
    public async Task A_name_at_the_start_of_a_line_is_replaced()
    {
        var root = await Anonymized(new { Text = "Servers:\nFILESRV\tFILESRV" });

        Assert.DoesNotContain("FILESRV", root.GetProperty("text").GetString());
    }

    [Fact]
    public async Task A_computer_named_like_a_property_or_a_status_does_not_damage_the_file()
    {
        var root = await Anonymized(new { Details = new[] { "open: details" }, Status = "open" });

        Assert.Equal("open", root.GetProperty("status").GetString());
        Assert.DoesNotContain("details", root.GetProperty("details")[0].GetString());
    }

    [Fact]
    public async Task The_domain_is_replaced_in_distinguished_names_too()
    {
        var root = await Anonymized(new { Text = "OU=Servers,DC=corp,DC=customer,DC=example" });

        Assert.DoesNotContain("customer", root.GetProperty("text").GetString());
    }

    [Fact]
    public async Task Trusted_domains_and_managed_service_accounts_are_replaced()
    {
        var adapter = new ForwardingAdapter();
        var anonymizer = await Anonymizer.BuildAsync(adapter);
        var trusts = (await adapter.GetDomainTrustsAsync()).Select(t => t.TargetName).ToList();
        var accounts = (await adapter.GetManagedServiceAccountsAsync()).Accounts.Select(a => a.Name.TrimEnd('$')).ToList();

        Assert.NotEmpty(trusts);
        Assert.NotEmpty(accounts);
        Assert.All(trusts.Concat(accounts), name => Assert.DoesNotContain(name, anonymizer.Apply($"{name}: finding"), StringComparison.OrdinalIgnoreCase));
    }

    private sealed class MemberAdapter : ForwardingAdapter
    {
        public override Task<IReadOnlyCollection<PrivilegedGroupInfo>> GetPrivilegedGroupsAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyCollection<PrivilegedGroupInfo>>(new[]
            {
                new PrivilegedGroupInfo { Name = "Domain Admins", EffectiveUsers = new[] { new PrivilegedGroupMember { SamAccountName = "mmuster", DistinguishedName = @"CN=Muster\, Mia,OU=Admins,DC=lab,DC=local" } } }
            });
    }

    [Fact]
    public async Task The_full_name_in_a_distinguished_name_gets_the_pseudonym_of_the_account()
    {
        var adapter = new MemberAdapter();
        var anonymizer = await Anonymizer.BuildAsync(adapter);
        var members = (await adapter.GetDomainInfoAsync()).PreWindows2000NonDefaultMembers;

        var texts = anonymizer.Apply(@"mmuster|CN=Muster\, Mia,OU=Admins|Muster, Mia").Split('|');

        Assert.Equal("CN=" + texts[0] + ",OU=Admins", texts[1]);
        Assert.Equal(texts[0], texts[2]);
        Assert.NotEmpty(members);
        Assert.All(members, m => Assert.DoesNotContain(m.Split(',')[0], anonymizer.Apply(m)));
    }

    // ---------------------------------------------------------------- exceptions and tracking

    [Fact]
    public void An_empty_entry_in_the_exceptions_or_tracking_file_is_refused_with_a_message()
    {
        Assert.Throws<InvalidDataException>(() => RiskExceptionList.Load(Write("e.json", """{ "exceptions": [null] }""")));
        Assert.Throws<InvalidDataException>(() => FindingTracking.Load(Write("t.json", """{ "findings": [null] }""")));
    }

    [Fact]
    public void An_empty_id_next_to_a_setting_id_counts_as_not_given()
    {
        var list = RiskExceptionList.Load(Write("e.json",
            """{ "exceptions": [ { "id": "", "settingId": "A", "reason": "r", "expires": "2099-01-01" }, { "id": "", "settingId": "B", "reason": "r", "expires": "2099-01-01" } ] }"""));

        Assert.Equal(new[] { "A", "B" }, list.Entries.Select(e => e.Key));
        Assert.Empty(list.Review(new DateOnly(2026, 1, 1), Array.Empty<string>(), new[] { "A", "B" }));
    }

    // ---------------------------------------------------------------- output

    [Fact]
    public void An_output_path_that_already_ends_with_the_suffix_is_used_as_it_is()
    {
        var context = AssessmentContext.FromCommandLine(new[] { "--output", Path.Combine(_directory, "run.json") });

        Assert.Equal(Path.Combine(_directory, "run.json"), ReportOutput.Resolve(context));
    }

    // ---------------------------------------------------------------- passwords in command lines and scripts

    [Fact]
    public void A_password_in_a_very_long_command_line_is_masked()
    {
        var masked = PasswordHintDetector.MaskCommandLine(new string('a', 5000) + " /password:Summer2024x", out var found);

        Assert.True(found);
        Assert.DoesNotContain("Summer2024x", masked);
    }

    [Theory]
    [InlineData("tool password=\"My summer 2024\" -x", "summer 2024")]
    [InlineData("tool pwd: 'Summer rain 24'", "rain 24")]
    [InlineData(@"net use Z: \\srv\share /user:corp\svc Secret99", "Secret99")]
    [InlineData("ConvertTo-SecureString -AsPlainText 'Secret99' -Force", "Secret99")]
    [InlineData("ConvertTo-SecureString -AsPlainText -Force -String \"Secret99\"", "Secret99")]
    public void Every_part_of_the_password_is_masked(string commandLine, string secret)
    {
        var masked = PasswordHintDetector.MaskCommandLine(commandLine, out var found);

        Assert.True(found);
        Assert.DoesNotContain(secret, masked);
        Assert.NotEmpty(PasswordHintDetector.InScript(commandLine));
    }

    [Theory]
    [InlineData(@"net use Z: \\srv\share /user:corp\svc *")]
    [InlineData(@"net use Z: \\srv\share /user:corp\svc /persistent:no")]
    [InlineData("ConvertTo-SecureString -AsPlainText $secret -Force")]
    public void A_prompt_an_option_and_a_variable_are_no_password(string commandLine)
    {
        Assert.Equal(commandLine, PasswordHintDetector.MaskCommandLine(commandLine, out var found));
        Assert.False(found);
    }

    // ---------------------------------------------------------------- policies

    private sealed class KerberosAdapter(string name, long number) : ForwardingAdapter
    {
        public override Task<PolicySettingsSnapshot> GetPolicySettingsAsync(CancellationToken cancellationToken = default)
        {
            var id = Guid.NewGuid();
            return Task.FromResult(new PolicySettingsSnapshot
            {
                HasData = true, DomainDn = "DC=x,DC=y", DomainControllersOuDn = "OU=Domain Controllers,DC=x,DC=y",
                Gpos = new[] { new GpoPolicySettings { Id = id, Name = "Kerberos", Values = new[] { new PolicyValue { Key = PolicyValue.KerberosKey, Name = name, Number = number } } } },
                Containers = new[] { new GpoContainer { DistinguishedName = "DC=x,DC=y", Links = new[] { new GpoLink(id) } } }
            });
        }
    }

    [Theory]
    [InlineData("maxserviceage", 0, CheckOutcome.Warning)]
    [InlineData("maxticketage", -1, CheckOutcome.Warning)]
    [InlineData("maxticketage", 0, CheckOutcome.Warning)]
    [InlineData("maxclockskew", 0, CheckOutcome.Pass)]
    [InlineData("maxserviceage", 600, CheckOutcome.Pass)]
    public async Task A_ticket_that_never_expires_is_weaker_than_the_default(string name, long number, CheckOutcome expected)
    {
        var result = await new KerberosTicketPolicyCheck().ExecuteAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }), new KerberosAdapter(name, number));

        Assert.Equal(expected, result.Outcome);
        using var german = ADSecurityScanner.Core.Localization.Loc.Use("de");
        Assert.All(result.FindingDetails, d => Assert.Contains("ist unbegrenzt (Grenzwert", ADSecurityScanner.Core.Localization.Loc.T(d)));
    }

    [Fact]
    public async Task The_written_file_can_be_read_by_the_owner_only_even_when_it_replaces_an_open_one()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        var path = Write("old.json", "old and much longer text");
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.OtherRead);

        await OutputProtection.WriteTextAsync(path, "new");

        Assert.Equal("new", File.ReadAllText(path));
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));
    }

    [Theory]
    [InlineData("bc0ac240-79a9-11d0-9020-00c04fc2d4cf", "Membership")]
    [InlineData("4c164200-20c0-11d0-a768-00aa006e0529", "User-Account-Restrictions")]
    [InlineData("e48d0154-bcf8-11d1-8702-00c04fb96050", "Public-Information")]
    public void Write_access_to_a_property_set_with_a_dangerous_property_is_control(string propertySet, string name)
    {
        var entry = new ADSecurityScanner.Core.Models.DirectoryAclEntry
        {
            Principal = "helpdesk", PrincipalSid = "S-1-5-21-1-2-3-1105", Rights = ADSecurityScanner.Core.Models.DirectoryAccessRights.WriteProperty, ObjectType = Guid.Parse(propertySet)
        };
        Assert.Contains(name, ADSecurityScanner.Core.Checks.Support.AclAnalysis.DescribeControl(entry, includeChildManagement: true));
    }
}
