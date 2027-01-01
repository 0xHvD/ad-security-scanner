using ADSecurityScanner.Core.Checks.Operations;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

public class OperatingSystemLifecycleTests
{
    [Theory]
    [InlineData("Windows Server 2003", "Windows Server 2003")]
    [InlineData("Windows Server 2008 R2 Enterprise", "Windows Server 2008 / 2008 R2")]
    [InlineData("Windows 7 Professional", "Windows 7")]
    [InlineData("Windows 8.1 Pro", "Windows 8.1")]
    [InlineData("Windows 8 Enterprise", "Windows 8")]
    [InlineData("Windows Server 2012 R2 Standard", "Windows Server 2012 / 2012 R2")]
    [InlineData("Windows XP Professional", "Windows XP")]
    [InlineData("Windows 10 Enterprise", "Windows 10")]
    [InlineData("Windows Server 2016 Standard", "Windows Server 2016")]
    public void Known_families_are_recognised(string operatingSystem, string family)
    {
        Assert.Equal(family, OperatingSystemLifecycle.Find(operatingSystem, null)?.Family);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("Windows 11 Enterprise")]
    [InlineData("Windows Server 2022 Datacenter")]
    [InlineData("Ubuntu 22.04")]
    public void Unknown_or_current_systems_are_not_listed(string? operatingSystem)
    {
        Assert.Null(OperatingSystemLifecycle.Find(operatingSystem, null));
    }

    [Theory]
    [InlineData("Windows 10 Enterprise 2016 LTSB", "10.0 (14393)", "2026-10-13")]
    [InlineData("Windows 10 Enterprise LTSC", "10.0 (17763)", "2029-01-09")]
    [InlineData("Windows 10 Enterprise LTSC", "10.0 (19044)", "2027-01-12")]
    [InlineData("Windows 10 IoT Enterprise LTSC", "10.0 (19044)", "2032-01-13")]
    [InlineData("Windows 10 Enterprise LTSC", null, null)]   // no statement without the build
    public void The_build_tells_the_ltsc_releases_apart(string operatingSystem, string? version, string? end) =>
        Assert.Equal(end, OperatingSystemLifecycle.Find(operatingSystem, version)?.EndOfSupport.ToString("yyyy-MM-dd"));

    [Fact]
    public void Support_state_follows_the_end_of_support_date()
    {
        var entry = new OperatingSystemLifecycleEntry("Test", new DateTime(2030, 1, 1), false);

        Assert.Equal(SupportState.Supported, OperatingSystemLifecycle.StateAt(entry, new DateTime(2027, 1, 1)));
        Assert.Equal(SupportState.EndingSoon, OperatingSystemLifecycle.StateAt(entry, new DateTime(2029, 6, 1)));
        Assert.Equal(SupportState.Unsupported, OperatingSystemLifecycle.StateAt(entry, new DateTime(2030, 1, 2)));
    }
}
