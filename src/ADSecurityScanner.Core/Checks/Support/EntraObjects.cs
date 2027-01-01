namespace ADSecurityScanner.Core.Checks.Support;

/// <summary>
/// Objects that Microsoft Entra creates in the directory and that need other recommendations than ordinary objects: the read-only domain
/// controller object of Microsoft Entra Kerberos (Cloud Kerberos Trust, computer AzureADKerberos with its krbtgt_AzureAD account and the
/// trusted-domain object kerberos.microsoftonline.com) and the synchronisation accounts of Microsoft Entra Connect (MSOL_…, Sync_…).
/// Removing them breaks the hybrid sign-in; their keys and passwords are rotated with the Entra cmdlets instead.
/// </summary>
public static class EntraObjects
{
    /// <summary>The computer object, the krbtgt account or the trusted-domain object of Microsoft Entra Kerberos.</summary>
    public static bool IsEntraKerberos(string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return false;
        }

        var n = name.Trim().TrimEnd('$');
        return n.Equals("AzureADKerberos", StringComparison.OrdinalIgnoreCase)
            || n.StartsWith("krbtgt_AzureAD", StringComparison.OrdinalIgnoreCase)
            || n.Equals("kerberos.microsoftonline.com", StringComparison.OrdinalIgnoreCase)
            || n.StartsWith("CN=AzureADKerberos,", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>A synchronisation account of Microsoft Entra Connect (MSOL_&lt;id&gt; or Sync_&lt;server&gt;_&lt;id&gt;).</summary>
    public static bool IsEntraConnectAccount(string? samAccountName) =>
        !string.IsNullOrWhiteSpace(samAccountName)
        && (samAccountName.StartsWith("MSOL_", StringComparison.OrdinalIgnoreCase) || samAccountName.StartsWith("Sync_", StringComparison.OrdinalIgnoreCase));
}
