namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Indicates how critical a finding is from a remediation standpoint.
/// </summary>
public enum CheckSeverity
{
    Low,
    Medium,
    High,
    Critical
}
