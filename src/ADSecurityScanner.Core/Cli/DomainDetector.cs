using System.DirectoryServices.ActiveDirectory;

namespace ADSecurityScanner.Core.Cli;

/// <summary>
/// Finds the domain that a run without <c>--domain</c> would assess, so the start menu can show it as the default.
/// </summary>
public static class DomainDetector
{
    /// <summary>
    /// The DNS name of the domain of the current user: on Windows the domain the computer or the logon belongs to, otherwise (or when
    /// that fails) the <c>USERDNSDOMAIN</c> environment variable. <c>null</c> when nothing is found; it never throws.
    /// </summary>
    public static string? Detect()
    {
        if (OperatingSystem.IsWindows())
        {
            var name = FromDirectoryServices();
            if (!string.IsNullOrWhiteSpace(name))
            {
                return name;
            }
        }

        var fromEnvironment = Environment.GetEnvironmentVariable("USERDNSDOMAIN");
        return string.IsNullOrWhiteSpace(fromEnvironment) ? null : fromEnvironment.Trim().ToLowerInvariant();
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static string? FromDirectoryServices()
    {
        try
        {
            using var domain = Domain.GetCurrentDomain();
            return domain.Name;
        }
        catch (Exception ex) when (ex is ActiveDirectoryObjectNotFoundException or ActiveDirectoryOperationException or InvalidOperationException or UnauthorizedAccessException)
        {
            // not joined to a domain, or no domain controller reachable: the caller falls back and the menu says "the domain of the current user"
            return null;
        }
    }
}
