namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Summary of the domain password policy.
/// </summary>
public sealed record PasswordPolicyInfo(
    int MinimumPasswordLength,
    int PasswordHistory,
    TimeSpan MaximumPasswordAge,
    TimeSpan MinimumPasswordAge,
    bool ComplexityEnabled,
    bool ReversibleEncryptionEnabled)
{
    /// <summary>
    /// Failed sign-ins before an account is locked (lockoutThreshold); 0 means accounts are never locked, <c>null</c> that it
    /// could not be read.
    /// </summary>
    public int? LockoutThreshold { get; init; }

    /// <summary>
    /// How long a locked account stays locked (lockoutDuration); <see cref="TimeSpan.Zero"/> means until an administrator
    /// unlocks it, <c>null</c> that it could not be read.
    /// </summary>
    public TimeSpan? LockoutDuration { get; init; }

    /// <summary>
    /// Time after which the counter of failed sign-ins is reset (lockOutObservationWindow); <c>null</c> when unknown.
    /// </summary>
    public TimeSpan? LockoutObservationWindow { get; init; }
}
