using ADSecurityScanner.Core.Adapters.Helpers;
using ADSecurityScanner.Core.Checks.Infrastructure;
using ADSecurityScanner.Core.Checks.Operations;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>Raw directory values of the DNS zones, the SYSVOL migration and the last backup, and what the checks make of them.</summary>
public class DirectoryStateReaderTests
{
    private static readonly AssessmentContext Context = AssessmentContext.FromCommandLine(new[] { "--simulate" });
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;

    private sealed class StubAdapter : ForwardingAdapter
    {
        public IReadOnlyCollection<DomainControllerBackupStatus> Backups { get; init; } = Array.Empty<DomainControllerBackupStatus>();
        public DnsZoneSecurityInfo[] Zones { get; init; } = Array.Empty<DnsZoneSecurityInfo>();

        public override Task<IReadOnlyCollection<DomainControllerBackupStatus>> GetDomainControllerBackupsAsync(CancellationToken cancellationToken = default) => Task.FromResult(Backups);

        public override Task<DnsZoneSecurityStatus> GetDnsZoneSecurityStatusAsync(CancellationToken cancellationToken = default) => Task.FromResult(new DnsZoneSecurityStatus(true, Zones));
    }

    /// <summary>A dNSProperty value: DataLength, NameLength, Flag, Version, Id, Data, Name.</summary>
    private static byte[] Property(int id, params byte[] data) =>
        new[] { data.Length, 1, 0, 1, id }.SelectMany(BitConverter.GetBytes).Concat(data).Append((byte)0).ToArray();

    [Theory]
    [InlineData(0, true)]
    [InlineData(1, false)]
    [InlineData(2, true)]
    public void The_update_setting_of_a_zone_is_read_from_its_properties(byte value, bool secure)
    {
        Assert.Equal(secure, DnsZoneProperties.SecureUpdatesOnly(new[] { Property(1, 1, 0, 0, 0), Property(2, value) }));
        Assert.Equal(secure, DnsZoneProperties.SecureUpdatesOnly(new[] { Property(2, value, 0, 0, 0) }));
    }

    [Fact]
    public void A_zone_without_a_usable_update_setting_is_unknown() =>
        Assert.Null(DnsZoneProperties.SecureUpdatesOnly(new[] { Array.Empty<byte>(), new byte[7], Property(1, 1), Property(2) }));

    [Theory]
    [InlineData(48, true, false, true)]
    [InlineData(32, true, true, false)]
    [InlineData(16, true, true, false)]
    [InlineData(0, false, true, false)]
    [InlineData(null, true, false, true)]
    [InlineData(null, false, true, false)]
    [InlineData(null, false, false, null)]
    [InlineData(null, true, true, null)]
    public void The_replication_of_sysvol_follows_from_the_objects_of_both_services(int? state, bool dfsr, bool frs, bool? usesDfsr) =>
        Assert.Equal(usesDfsr, SysvolReplicationMode.Evaluate(state, dfsr, frs)?.UsesDfsr);

    [Theory]
    [InlineData(@"CN=Doe\, Jane,OU=Staff,DC=x", 1, "OU=Staff,DC=x")]
    [InlineData(@"CN=NTDS Settings,CN=DC1,CN=Servers,CN=Plant\, North,CN=Sites,DC=x", 3, @"CN=Plant\, North,CN=Sites,DC=x")]
    [InlineData("DC=x", 1, "")]
    public void A_comma_inside_a_name_does_not_end_it(string dn, int levels, string parent) => Assert.Equal(parent, DistinguishedName.Parent(dn, levels));

    [Theory]
    [InlineData("S-1-5-21-1-2-3-512", @"CONTOSO\Domänen-Admins", @"CONTOSO\Domain Admins")]
    [InlineData("S-1-5-32-544", @"VORDEFINIERT\Administratoren", @"BUILTIN\Administrators")]
    [InlineData("S-1-5-11", @"NT-AUTORITÄT\Authentifizierte Benutzer", @"NT AUTHORITY\Authenticated Users")]
    [InlineData("S-1-5-21-1-2-3-500", @"CONTOSO\Chef", @"CONTOSO\Chef")]
    [InlineData("S-1-5-21-1-2-3-1105", @"CONTOSO\Helpdesk", @"CONTOSO\Helpdesk")]
    [InlineData("S-1-5-21-9-9-9-512", "S-1-5-21-9-9-9-512", "S-1-5-21-9-9-9-512")]
    public void Built_in_groups_have_their_english_name_in_a_domain_of_any_language(string sid, string name, string expected) =>
        Assert.Equal(expected, WellKnownGroup.EnglishName(sid, name));

    private sealed class NestedAdmin : ForwardingAdapter
    {
        public override Task<IReadOnlyCollection<UserAccountInfo>> GetUserAccountsAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyCollection<UserAccountInfo>>(new[] { new UserAccountInfo("nested", true, false, false, false, Now, new[] { "CN=Role,DC=x" }, doNotRequirePreAuthentication: true) });

        public override Task<IReadOnlyCollection<PrivilegedGroupInfo>> GetPrivilegedGroupsAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyCollection<PrivilegedGroupInfo>>(new[] { new PrivilegedGroupInfo { Name = "Domain Admins", EffectiveUsers = new[] { new PrivilegedGroupMember { SamAccountName = "nested" } } } });
    }

    [Fact]
    public async Task An_administrator_through_a_nested_group_counts_as_tier_0()
    {
        Assert.Equal(CheckOutcome.Fail, (await new Core.Checks.AccountSecurity.AsRepRoastableAccountsCheck().ExecuteAsync(Context, new NestedAdmin())).Outcome);
        Assert.Equal(CheckOutcome.Warning, (await new Core.Checks.PrivilegedAccess.TemporaryAdministratorUsageCheck().ExecuteAsync(Context, new NestedAdmin())).Outcome);
    }

    private static string MetaData(string attribute, string time) =>
        $"<DS_REPL_ATTR_META_DATA>\n\t<pszAttributeName>{attribute}</pszAttributeName>\n\t<ftimeLastOriginatingChange>{time}</ftimeLastOriginatingChange>\n"
        + "\t<pszLastOriginatingDsaDN>CN=NTDS Settings,CN=DC2,CN=Servers,CN=Site,CN=Sites,CN=Configuration,DC=x</pszLastOriginatingDsaDN>\n</DS_REPL_ATTR_META_DATA>\n\0";

    [Fact]
    public void The_last_backup_comes_from_the_metadata_of_the_partition()
    {
        var values = new[] { MetaData("description", "2020-01-01T00:00:00Z"), MetaData("dSASignature", "2026-12-30T01:02:03Z") };

        Assert.Equal((new DateTimeOffset(2026, 12, 30, 1, 2, 3, TimeSpan.Zero), "DC2"), BackupMetadata.LastBackup(values));
        Assert.Null(BackupMetadata.LastBackup(values.Take(1)));
        Assert.Null(BackupMetadata.LastBackup(new[] { "<broken dSASignature" }));
    }

    [Theory]
    [InlineData(2, CheckOutcome.Pass, CheckAssessment.Partial)]
    [InlineData(40, CheckOutcome.Fail, CheckAssessment.Complete)]
    [InlineData(null, CheckOutcome.NotApplicable, CheckAssessment.NotReadable)]
    public async Task One_backup_time_for_the_domain_is_not_taken_for_a_backup_of_every_controller(int? days, CheckOutcome outcome, CheckAssessment assessment)
    {
        var controllers = new[] { new DomainControllerInfo { Name = "DC1", DnsHostName = "dc1.x" }, new DomainControllerInfo { Name = "DC2", DnsHostName = "dc2.x" } };
        var backups = DomainControllerBackupStatus.FromLastBackup(controllers, days is { } d ? (Now.AddDays(-d), "DC2") : null, Now);

        var result = await new DomainControllerBackupCheck().ExecuteAsync(Context, new StubAdapter { Backups = backups });

        Assert.Equal((outcome, assessment), (result.Outcome, result.EffectiveAssessment));
        Assert.Equal(outcome == CheckOutcome.Fail ? 2 : 0, result.FindingDetails.Count(f => f.Contains("at least 40 days old")));
    }

    [Theory]
    [InlineData(true, CheckOutcome.Pass)]
    [InlineData(false, CheckOutcome.Fail)]
    public async Task Zone_transfers_that_the_directory_does_not_show_make_the_check_partial(bool secure, CheckOutcome outcome)
    {
        var result = await new DnsZoneSecurityCheck().ExecuteAsync(Context, new StubAdapter { Zones = new[] { new DnsZoneSecurityInfo("x", secure, null, false) } });

        Assert.Equal((outcome, CheckAssessment.Partial), (result.Outcome, result.EffectiveAssessment));
    }
}
