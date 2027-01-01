namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Captures script engine internet egress and application control posture. <c>null</c> means the setting cannot be determined
/// from Group Policy (firewall rules and application control are not evaluated) and is not judged.
/// </summary>
public sealed record ScriptEnginePolicyStatus(
    bool HasData,
    bool? TierZeroInternetBlocked,
    bool? TierOneInternetBlocked,
    bool? AppControlEnforced,
    bool PowerShellLoggingEnabled,
    bool ProtectedEventLoggingEnabled,
    IReadOnlyCollection<string>? Exceptions,
    string? Detail = null)
{
    public bool HasData { get; } = HasData;

    public bool? TierZeroInternetBlocked { get; } = TierZeroInternetBlocked;

    public bool? TierOneInternetBlocked { get; } = TierOneInternetBlocked;

    public bool? AppControlEnforced { get; } = AppControlEnforced;

    public bool PowerShellLoggingEnabled { get; } = PowerShellLoggingEnabled;

    public bool ProtectedEventLoggingEnabled { get; } = ProtectedEventLoggingEnabled;

    public IReadOnlyCollection<string> Exceptions { get; } = Exceptions ?? Array.Empty<string>();

    public string? Detail { get; } = Detail;
}

