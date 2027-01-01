using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Infrastructure;
using ADSecurityScanner.Core.Checks.CertificateServices;
using ADSecurityScanner.Core.Checks.PrivilegedAccess;
using ADSecurityScanner.Core.Adapters;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;
using ADSecurityScanner.Core.Reporting;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>Regression tests for defects found while reviewing the GPO baseline, PKI and inventory code.</summary>
public class ReviewFindingsTests
{
    private const string DomainSid = "S-1-5-21-1-2-3";

    private sealed class ExtendedAdapter : ForwardingAdapter
    {
        private readonly ExtendedDirectoryInfo _extended;

        public ExtendedAdapter(ExtendedDirectoryInfo extended) => _extended = extended;

        public override Task<ExtendedDirectoryInfo> GetExtendedDirectoryInfoAsync(CancellationToken cancellationToken = default) => Task.FromResult(_extended);
    }

    private sealed class CertificatesAdapter : ForwardingAdapter
    {
        private readonly CertificateServicesInfo _info;

        public CertificatesAdapter(CertificateServicesInfo info) => _info = info;

        public override Task<CertificateServicesInfo> GetCertificateServicesAsync(CancellationToken cancellationToken = default) => _info is null ? base.GetCertificateServicesAsync(cancellationToken) : Task.FromResult(_info);
    }

    private static Task<CheckResult> RunAsync(IHealthCheck check, IActiveDirectoryAdapter adapter) =>
        check.ExecuteAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }), adapter);

    // ---------------------------------------------------------------- groups with localized names

    [Theory]
    [InlineData("S-1-5-21-1-2-3-512", true)]
    [InlineData("S-1-5-21-1-2-3-526", true)]
    [InlineData("S-1-5-32-548", true)]
    [InlineData("S-1-5-21-1-2-3-1104", false)]
    [InlineData("S-1-5-21-1-2-3-1000", false)]
    [InlineData("", false)]
    public void Well_known_groups_are_recognised_by_their_sid(string sid, bool expected)
    {
        Assert.Equal(expected, new DirectoryGroupInfo { Name = "x", Sid = sid }.IsWellKnown);
    }

    [Theory]
    [InlineData("S-1-5-21-1-2-3-513", true)]
    [InlineData("S-1-5-21-1-2-3-516", true)]
    [InlineData("S-1-5-21-1-2-3-512", false)]
    [InlineData("S-1-5-21-1-2-3-1513", false)]
    [InlineData("", false)]
    public void Groups_whose_members_belong_through_the_primary_group_are_recognised(string sid, bool expected)
    {
        Assert.Equal(expected, new DirectoryGroupInfo { Name = "x", Sid = sid }.MembersViaPrimaryGroup);
    }

    [Fact]
    public async Task A_localized_default_group_is_not_reported_as_an_empty_protected_group()
    {
        var extended = new ExtendedDirectoryInfo
        {
            HasData = true,
            Groups = new[]
            {
                new DirectoryGroupInfo { Name = "Schlüsseladministratoren", Sid = DomainSid + "-526", IsAdminCount = true, MemberCount = 0 },
                new DirectoryGroupInfo { Name = "Alt-Admins", Sid = DomainSid + "-1105", IsAdminCount = true, MemberCount = 0 }
            }
        };

        var result = await RunAsync(new EmptyAdminCountGroupsCheck(), new ExtendedAdapter(extended));

        var detail = Assert.Single(result.FindingDetails);
        Assert.Contains("Alt-Admins", detail);
    }

    // ---------------------------------------------------------------- WPAD / ISATAP

    private static async Task<CheckResult> RunWpadAsync(params DnsRecordInfo[] records)
    {
        var domain = (await new ForwardingAdapter().GetDomainInfoAsync()).DomainName;
        var extended = new ExtendedDirectoryInfo
        {
            HasData = true,
            DnsRecords = records.Select(r => r with { Zone = domain }).Append(new DnsRecordInfo { Zone = domain, Name = "dc01", Type = "A", Data = "10.0.0.1" }).ToList()
        };
        return await RunAsync(new WpadIsatapDnsCheck(), new ExtendedAdapter(extended));
    }

    [Fact]
    public async Task Loopback_records_for_wpad_and_isatap_pass()
    {
        var result = await RunWpadAsync(
            new DnsRecordInfo { Name = "wpad", Type = "A", Data = "127.0.0.1" },
            new DnsRecordInfo { Name = "isatap", Type = "AAAA", Data = "::1" });

        Assert.Equal(CheckOutcome.Pass, result.Outcome);
    }

    [Fact]
    public async Task A_cname_for_wpad_is_not_overlooked()
    {
        var result = await RunWpadAsync(
            new DnsRecordInfo { Name = "wpad", Type = "CNAME", Data = null },
            new DnsRecordInfo { Name = "isatap", Type = "A", Data = "127.0.0.1" });

        Assert.NotEqual(CheckOutcome.Pass, result.Outcome);
        Assert.Contains(result.FindingDetails, d => d.Contains("wpad", StringComparison.OrdinalIgnoreCase) && d.Contains("CNAME"));
    }

    [Fact]
    public async Task A_tombstoned_wpad_record_counts_as_absent()
    {
        var result = await RunWpadAsync(
            new DnsRecordInfo { Name = "wpad", Type = "A", Data = "10.9.9.9", Tombstoned = true },
            new DnsRecordInfo { Name = "isatap", Type = "A", Data = "127.0.0.1" });

        Assert.Contains(result.FindingDetails, d => d.Contains("no record exists"));
    }

    // ---------------------------------------------------------------- issuance policies

    [Fact]
    public async Task Duplicate_issuance_policy_oids_do_not_abort_the_check()
    {
        var info = await new ForwardingAdapter().GetCertificateServicesAsync();
        var duplicated = info with { IssuancePolicies = info.IssuancePolicies.Concat(info.IssuancePolicies).ToList() };

        var result = await RunAsync(new IssuancePolicyGroupLinkCheck(), new CertificatesAdapter(duplicated));

        Assert.NotEqual(CheckOutcome.Error, result.Outcome);
    }

    // ---------------------------------------------------------------- DNS record parsing

    [Fact]
    public void An_a_record_is_read_from_the_binary_dns_value()
    {
        var bytes = new byte[28];
        BitConverter.GetBytes((ushort)4).CopyTo(bytes, 0);
        BitConverter.GetBytes((ushort)1).CopyTo(bytes, 2);
        new byte[] { 10, 1, 2, 3 }.CopyTo(bytes, 24);

        var parsed = SystemDirectoryServicesAdapterAccess.ParseDnsRecord(bytes);

        Assert.Equal(("A", "10.1.2.3"), parsed);
        Assert.Null(SystemDirectoryServicesAdapterAccess.ParseDnsRecord(new byte[10]));
    }
}

/// <summary>Reaches the internal DNS parser of the live adapter, which is Windows-only but whose parser is plain code.</summary>
internal static class SystemDirectoryServicesAdapterAccess
{
#pragma warning disable CA1416 // the parser is platform-neutral code inside a Windows-only class
    public static (string Type, string? Data)? ParseDnsRecord(byte[] bytes) =>
        ADSecurityScanner.Core.Adapters.SystemDirectoryServicesAdapter.ParseDnsRecord(bytes);
#pragma warning restore CA1416
}
