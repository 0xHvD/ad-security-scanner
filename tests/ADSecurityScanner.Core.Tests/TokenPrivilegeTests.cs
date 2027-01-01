using ADSecurityScanner.Core.Adapters;
using ADSecurityScanner.Core.Adapters.Helpers;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

public sealed class TokenPrivilegeTests
{
    [Fact]
    public void Enabling_a_privilege_does_nothing_outside_windows()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        Assert.False(TokenPrivilege.TryEnable(TokenPrivilege.Security));
    }

    [Fact]
    public void Error_description_names_the_type_and_the_error_code()
    {
        var text = SystemDirectoryServicesAdapter.Describe(new InvalidOperationException("The security descriptor is not readable."));

        Assert.StartsWith("InvalidOperationException 0x", text);
        Assert.EndsWith("The security descriptor is not readable.", text);
    }
}
