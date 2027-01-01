using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Support;

/// <summary>
/// One principal that may enroll in a template.
/// </summary>
internal sealed record TemplateEnrollee(string Name, string Sid, PrincipalClass Class);

/// <summary>
/// Interpretation of certificate template settings for the AD CS checks. Flag values come from [MS-CRTD] 2.26
/// (msPKI-Certificate-Name-Flag, msPKI-Enrollment-Flag, msPKI-Private-Key-Flag) and the extended right GUIDs from
/// [MS-ADTS] 5.1.3.2.1.
/// </summary>
internal static class AdcsAnalysis
{
    public static readonly Guid EnrollRight = Guid.Parse("0e10c968-78fb-11d2-90d4-00c04f79dc55");
    public static readonly Guid AutoEnrollRight = Guid.Parse("a05b8cc2-17bc-4802-a710-e7c15ab866a2");

    // msPKI-Certificate-Name-Flag
    public const uint EnrolleeSuppliesSubject = 0x00000001;
    public const uint EnrolleeSuppliesSubjectAltName = 0x00010000;

    // msPKI-Enrollment-Flag
    public const uint PendAllRequests = 0x00000002;
    public const uint NoSecurityExtension = 0x00080000;

    // msPKI-Private-Key-Flag
    public const uint ExportableKey = 0x00000010;

    public const string ClientAuthentication = "1.3.6.1.5.5.7.3.2";
    public const string PkinitClientAuthentication = "1.3.6.1.5.2.3.4";
    public const string SmartCardLogon = "1.3.6.1.4.1.311.20.2.2";
    public const string AnyPurpose = "2.5.29.37.0";
    public const string CertificateRequestAgent = "1.3.6.1.4.1.311.20.2.1";

    public static bool IsPublished(CertificateTemplateInfo template) => template.PublishedOn.Count > 0;

    /// <summary>The template contains no extended key usage, so the certificate is valid for every purpose.</summary>
    public static bool HasNoUsageRestriction(CertificateTemplateInfo template) =>
        template.ExtendedKeyUsages.Count == 0 || template.ExtendedKeyUsages.Contains(AnyPurpose);

    /// <summary>The certificate can be used to log on (client authentication, smart card logon, PKINIT) or is valid for any purpose.</summary>
    public static bool IsAuthenticationCapable(CertificateTemplateInfo template) =>
        HasNoUsageRestriction(template)
        || template.ExtendedKeyUsages.Any(oid => oid is ClientAuthentication or PkinitClientAuthentication or SmartCardLogon);

    public static bool IsEnrollmentAgent(CertificateTemplateInfo template) =>
        template.ExtendedKeyUsages.Contains(CertificateRequestAgent);

    /// <summary>The requester decides the subject or the subject alternative name of the certificate.</summary>
    public static bool SuppliesSubject(CertificateTemplateInfo template) =>
        (template.NameFlags & (EnrolleeSuppliesSubject | EnrolleeSuppliesSubjectAltName)) != 0;

    /// <summary>
    /// The request has to carry an authorized signature of an enrollment agent certificate (msPKI-RA-Signature with the Certificate
    /// Request Agent application policy; templates of schema version 4 keep it as one text of name`type`value entries). Anybody who holds such a certificate can satisfy it, so it is no protection (ESC3).
    /// </summary>
    public static bool RequiresEnrollmentAgentSignature(CertificateTemplateInfo template) =>
        template.RaSignatureCount > 0 && template.RaApplicationPolicies.Any(p => p.Split('`').Contains(CertificateRequestAgent));

    /// <summary>A manager has to approve the request or authorized signatures (other than an enrollment agent) are required.</summary>
    public static bool HasIssuanceControl(CertificateTemplateInfo template) =>
        (template.EnrollmentFlags & PendAllRequests) != 0
        || (template.RaSignatureCount > 0 && !RequiresEnrollmentAgentSignature(template));

    /// <summary>
    /// Principals other than the Tier 0 owners that may enroll (enroll or autoenroll right, all extended rights or full
    /// control) and are not denied.
    /// </summary>
    public static IReadOnlyList<TemplateEnrollee> GetEnrollees(CertificateTemplateInfo template)
    {
        if (template.Acl is null)
        {
            return Array.Empty<TemplateEnrollee>();
        }

        bool IsEnrollRight(DirectoryAclEntry e) =>
            AclAnalysis.HasFullControl(e.Rights)
            || (e.Rights.HasFlag(DirectoryAccessRights.ExtendedRight)
                && (e.ObjectType is null || e.ObjectType == EnrollRight || e.ObjectType == AutoEnrollRight));

        var denied = template.Acl.Entries
            .Where(e => !e.IsAllow && IsEnrollRight(e))
            .Select(e => e.PrincipalSid)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        return template.Acl.Entries
            .Where(e => e.IsAllow && IsEnrollRight(e) && !denied.Contains(e.PrincipalSid))
            .GroupBy(e => e.PrincipalSid, StringComparer.OrdinalIgnoreCase)
            .Select(g => new TemplateEnrollee(
                string.IsNullOrWhiteSpace(g.First().Principal) ? g.Key : g.First().Principal,
                g.Key,
                AclAnalysis.Classify(g.Key, template.Acl.Kind)))
            .Where(e => e.Class != PrincipalClass.Expected)
            .OrderBy(e => e.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public static string FormatEnrollees(IEnumerable<TemplateEnrollee> enrollees) =>
        string.Join(", ", enrollees.Select(e => e.Class == PrincipalClass.Broad ? $"{e.Name} (broad group)" : e.Name));

    public static string Describe(CertificateTemplateInfo template) =>
        string.IsNullOrWhiteSpace(template.DisplayName) || template.DisplayName == template.Name
            ? template.Name
            : $"{template.Name} ({template.DisplayName})";
}
