namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Represents key audit and logging baselines evaluated for AD-0619.
/// </summary>
public sealed record AuditPolicyStatus(
    bool HasData,
    bool ForceAdvancedAuditPolicy,
    bool DirectoryServiceChangesEnabled,
    bool SecurityGroupManagementEnabled,
    bool ProcessCreationEnabled,
    bool CommandLineLoggingEnabled,
    bool ScriptBlockLoggingEnabled,
    bool ModuleLoggingEnabled,
    bool TranscriptionEnabled,
    bool TierZeroSaclCoverage,
    string? Detail = null)
{
    public bool HasData { get; } = HasData;

    public bool ForceAdvancedAuditPolicy { get; } = ForceAdvancedAuditPolicy;

    public bool DirectoryServiceChangesEnabled { get; } = DirectoryServiceChangesEnabled;

    public bool SecurityGroupManagementEnabled { get; } = SecurityGroupManagementEnabled;

    public bool ProcessCreationEnabled { get; } = ProcessCreationEnabled;

    public bool CommandLineLoggingEnabled { get; } = CommandLineLoggingEnabled;

    public bool ScriptBlockLoggingEnabled { get; } = ScriptBlockLoggingEnabled;

    public bool ModuleLoggingEnabled { get; } = ModuleLoggingEnabled;

    public bool TranscriptionEnabled { get; } = TranscriptionEnabled;

    public bool TierZeroSaclCoverage { get; } = TierZeroSaclCoverage;

    public string? Detail { get; } = Detail;

    /// <summary><c>false</c> when the SACLs could not be read; then <see cref="TierZeroSaclCoverage"/> is not judged.</summary>
    public bool SaclReadable { get; init; } = true;
}

