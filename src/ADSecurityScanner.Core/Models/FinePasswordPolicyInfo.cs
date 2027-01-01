namespace ADSecurityScanner.Core.Models;

/// <summary>
/// A fine-grained password policy (password settings object, msDS-PasswordSettings).
/// </summary>
public sealed record FinePasswordPolicyInfo
{
    public string Name { get; init; } = string.Empty;

    public int Precedence { get; init; }

    public int MinimumPasswordLength { get; init; }

    public int PasswordHistory { get; init; }

    public bool ComplexityEnabled { get; init; }

    public bool ReversibleEncryptionEnabled { get; init; }

    public TimeSpan MaximumPasswordAge { get; init; }

    /// <summary>
    /// Names of the users and groups the policy applies to.
    /// </summary>
    public IReadOnlyList<string> AppliesTo { get; init; } = Array.Empty<string>();
}
