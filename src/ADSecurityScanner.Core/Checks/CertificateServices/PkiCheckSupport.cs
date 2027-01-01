using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.CertificateServices;

/// <summary>
/// Shared preconditions of the PKI checks: AD CS data must be readable and at least one enterprise CA must exist.
/// </summary>
internal static class PkiCheckSupport
{
    public const string Category = "PKI";

    /// <summary>OID of the szOID_NTDS_CA_SECURITY_EXT certificate extension (the SID mapping that strong binding relies on).</summary>
    public const string SecurityExtensionOid = "1.3.6.1.4.1.311.25.2";

    private static readonly string[] PrivilegedGroupNames =
    {
        "Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators", "Account Operators", "Server Operators",
        "Backup Operators", "Print Operators", "Key Admins", "Enterprise Key Admins", "DnsAdmins", "Group Policy Creator Owners"
    };

    /// <summary>
    /// Reads the AD CS data. Returns <c>null</c> when the check can run; otherwise the result is already marked "not applicable".
    /// </summary>
    public static async Task<(CertificateServicesInfo? Info, CheckResult? Done)> LoadAsync(IActiveDirectoryAdapter adapter, CheckResult result, CancellationToken cancellationToken)
    {
        var info = await adapter.GetCertificateServicesAsync(cancellationToken);
        if (!info.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The certificate services configuration could not be read.";
            result.AddFindingDetail(info.Detail ?? "No details available.");
            return (null, result);
        }

        if (info.Authorities.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No enterprise certification authority is registered in Active Directory; AD CS is not in use.";
            return (null, result);
        }

        return (info, null);
    }

    /// <summary>One warning per CA that was not read: a check must not pass on the strength of the other CAs.</summary>
    public static IEnumerable<string> NotAssessed(IEnumerable<CaHostInfo> all, IEnumerable<CaHostInfo> read) => all.Except(read)
        .OrderBy(h => h.Name, StringComparer.OrdinalIgnoreCase)
        .Select(h => $"{h.Name} on {h.Host}: the CA configuration could not be read, the CA was not assessed");

    public static bool IsPrivilegedGroup(string? name) =>
        name is not null && PrivilegedGroupNames.Contains(name, StringComparer.OrdinalIgnoreCase);
}
