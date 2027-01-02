namespace ADSecurityScanner.Core.Models;

/// <summary>
/// User account metadata required for security checks.
/// </summary>
public sealed record UserAccountInfo
{
    public UserAccountInfo(
        string samAccountName,
        bool enabled,
        bool passwordNeverExpires,
        bool passwordNotRequired,
        bool isServiceAccount,
        DateTimeOffset? lastLogon,
        IReadOnlyCollection<string>? groupMembership = null,
        bool doNotRequirePreAuthentication = false,
        bool passwordReversibleEncryption = false,
        bool trustedForDelegation = false,
        bool trustedToAuthForDelegation = false,
        bool sensitiveAndNotDelegated = false,
        bool isProtectedUser = false,
        int supportedEncryptionTypes = 0,
        IReadOnlyCollection<string>? servicePrincipalNames = null,
        IReadOnlyCollection<string>? delegationTargets = null,
        bool hasResourceBasedDelegation = false,
        bool hasShadowCredentials = false,
        IReadOnlyCollection<string>? sidHistory = null,
        bool isAdminCount = false,
        DateTimeOffset? passwordLastSet = null,
        IReadOnlyCollection<string>? passwordAttributes = null)
    {
        SamAccountName = samAccountName ?? throw new ArgumentNullException(nameof(samAccountName));
        Enabled = enabled;
        PasswordNeverExpires = passwordNeverExpires;
        PasswordNotRequired = passwordNotRequired;
        IsServiceAccount = isServiceAccount;
        LastLogon = lastLogon;
        GroupMembership = groupMembership ?? Array.Empty<string>();
        DoNotRequirePreAuthentication = doNotRequirePreAuthentication;
        PasswordReversibleEncryption = passwordReversibleEncryption;
        TrustedForDelegation = trustedForDelegation;
        TrustedToAuthForDelegation = trustedToAuthForDelegation;
        SensitiveAndNotDelegated = sensitiveAndNotDelegated;
        IsProtectedUser = isProtectedUser;
        SupportedEncryptionTypes = supportedEncryptionTypes;
        ServicePrincipalNames = servicePrincipalNames ?? Array.Empty<string>();
        DelegationTargets = delegationTargets ?? Array.Empty<string>();
        HasResourceBasedDelegation = hasResourceBasedDelegation;
        HasShadowCredentials = hasShadowCredentials;
        SidHistory = sidHistory ?? Array.Empty<string>();
        IsAdminCount = isAdminCount;
        PasswordLastSet = passwordLastSet;
        PasswordAttributes = passwordAttributes ?? Array.Empty<string>();
    }

    public string SamAccountName { get; }

    public bool Enabled { get; }

    public bool PasswordNeverExpires { get; }

    public bool PasswordNotRequired { get; }

    public bool IsServiceAccount { get; }

    public DateTimeOffset? LastLogon { get; }

    public IReadOnlyCollection<string> GroupMembership { get; init; }

    public bool DoNotRequirePreAuthentication { get; }

    public bool PasswordReversibleEncryption { get; }

    public bool TrustedForDelegation { get; }

    public bool TrustedToAuthForDelegation { get; }

    public bool SensitiveAndNotDelegated { get; }

    public bool IsProtectedUser { get; }

    public int SupportedEncryptionTypes { get; }

    public IReadOnlyCollection<string> ServicePrincipalNames { get; }

    public IReadOnlyCollection<string> DelegationTargets { get; }

    public bool HasResourceBasedDelegation { get; }

    public bool HasShadowCredentials { get; }

    public IReadOnlyCollection<string> SidHistory { get; }

    public bool IsAdminCount { get; }

    public DateTimeOffset? PasswordLastSet { get; }

    public string? DistinguishedName { get; init; }

    /// <summary>
    /// <c>true</c> while the account is locked out.
    /// </summary>
    public bool IsLockedOut { get; init; }

    /// <summary>
    /// Names (never values) of legacy password attributes that are populated and readable for the assessing account,
    /// for example userPassword or unixUserPassword.
    /// </summary>
    public IReadOnlyCollection<string> PasswordAttributes { get; }

    /// <summary>
    /// Names (never the text) of the free-text attributes, <c>description</c> and <c>info</c>, that look like they contain a password. Every
    /// authenticated user can read these attributes.
    /// </summary>
    public IReadOnlyCollection<string> PasswordHintAttributes { get; init; } = Array.Empty<string>();

    /// <summary>
    /// primaryGroupID of the account (513 Domain Users by default); 0 when it was not collected.
    /// </summary>
    public int PrimaryGroupId { get; init; }

    /// <summary>
    /// <c>true</c> when the account must log on with a smart card (UF_SMARTCARD_REQUIRED).
    /// </summary>
    public bool SmartCardRequired { get; init; }

    /// <summary>UF_USE_DES_KEY_ONLY (userAccountControl 0x200000): the account only gets DES keys, whatever msDS-SupportedEncryptionTypes says.</summary>
    public bool UseDesKeyOnly { get; init; }

    /// <summary><c>true</c> when the account was found, but the scan account may not read its state (userAccountControl).</summary>
    public bool AccessDenied { get; init; }

    /// <summary>
    /// Explicit certificate mappings (altSecurityIdentities), for example <c>X509:&lt;RFC822&gt;user@contoso.com</c>.
    /// </summary>
    public IReadOnlyCollection<string> AltSecurityIdentities { get; init; } = Array.Empty<string>();

    /// <summary>
    /// Creation time of the account (whenCreated), <c>null</c> when it was not collected.
    /// </summary>
    public DateTimeOffset? WhenCreated { get; init; }

    /// <summary>
    /// <c>true</c> when the account has an Exchange mailbox, on-premises (homeMDB) or in Exchange Online (msExchRecipientTypeDetails).
    /// An administrator account with a mailbox reads mail and opens attachments with its privileges.
    /// </summary>
    public bool HasMailbox { get; init; }

    /// <summary>The primary e-mail address (mail), <c>null</c> when it is empty or was not collected.</summary>
    public string? Mail { get; init; }
}
