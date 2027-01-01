namespace ADSecurityScanner.Core.Models;

/// <summary>What stands behind the SID of a permission entry. A managed service account is a user here: something logs on with it.</summary>
public enum PrincipalKind
{
    User,
    Group,
    Computer
}
