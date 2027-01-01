namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>Which registry areas of the CIS benchmark belong to which baseline check (the areas are set by the extractor from the registry path).</summary>
internal static class CisBaselineAreas
{
    public static readonly HashSet<string> Authentication = new(StringComparer.OrdinalIgnoreCase)
    {
        "Authentication and network protocols", "Security options", "Credentials and logon", "Credentials delegation", "LAPS",
        "Device Guard / VBS", "Windows logon", "Network provider (UNC paths, SMB client)", "Network stack (MSS legacy)", "DNS client"
    };

    public static readonly HashSet<string> Firewall = new(StringComparer.OrdinalIgnoreCase) { "Windows Firewall" };

    public static readonly HashSet<string> RemoteAccess = new(StringComparer.OrdinalIgnoreCase) { "Remote Desktop", "Remote management (WinRM)", "PowerShell", "Event logs" };

    /// <summary>Everything else; stays correct when the extractor adds an area.</summary>
    public static readonly OtherAreas Other = new();

    public sealed class OtherAreas
    {
        public bool Contains(string area) =>
            !Authentication.Contains(area) && !Firewall.Contains(area) && !RemoteAccess.Contains(area);
    }
}
