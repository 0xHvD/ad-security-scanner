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
