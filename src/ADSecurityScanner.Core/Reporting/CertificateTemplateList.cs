using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Localization;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Reporting;

/// <summary>The active certificate templates (<c>scannerData.certificateTemplates</c>): the templates that at least one enterprise CA publishes.</summary>
public sealed class CertificateTemplateList
{
    private static readonly Dictionary<string, (string De, string En)> Purposes = new(StringComparer.Ordinal)
    {
        ["1.3.6.1.5.5.7.3.1"] = ("Serverauthentifizierung", "Server authentication"),
        [AdcsAnalysis.ClientAuthentication] = ("Clientauthentifizierung", "Client authentication"),
        ["1.3.6.1.5.5.7.3.3"] = ("Codesignatur", "Code signing"),
        ["1.3.6.1.5.5.7.3.4"] = ("Sichere E-Mail", "Secure email"),
        ["1.3.6.1.5.5.7.3.8"] = ("Zeitstempel", "Time stamping"),
        ["1.3.6.1.5.5.7.3.9"] = ("OCSP-Signatur", "OCSP signing"),
        [AdcsAnalysis.PkinitClientAuthentication] = ("PKINIT-Clientauthentifizierung", "PKINIT client authentication"),
        ["1.3.6.1.5.2.3.5"] = ("KDC-Authentifizierung", "KDC authentication"),
        [AdcsAnalysis.SmartCardLogon] = ("Smartcard-Anmeldung", "Smart card logon"),
        [AdcsAnalysis.CertificateRequestAgent] = ("Zertifikatanforderungs-Agent", "Certificate request agent"),
        ["1.3.6.1.4.1.311.10.3.4"] = ("Verschlüsselndes Dateisystem (EFS)", "Encrypting file system (EFS)"),
        ["1.3.6.1.4.1.311.10.3.4.1"] = ("EFS-Wiederherstellung", "EFS recovery"),
        [AdcsAnalysis.AnyPurpose] = ("Alle Zwecke", "Any purpose")
    };

    private readonly CertificateServicesInfo _services;

    private CertificateTemplateList(CertificateServicesInfo services) => _services = services;

    public static async Task<CertificateTemplateList> BuildAsync(IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        try
        {
            return new(await adapter.GetCertificateServicesAsync(cancellationToken));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return new(CertificateServicesInfo.NoData(ex.Message));
        }
    }

    /// <summary>The list in the current language.</summary>
    internal object ToFindings(bool anonymize) => new
    {
        lead = T("Alle Vorlagen, die mindestens eine Zertifizierungsstelle veröffentlicht. Ein Klick auf den Namen zeigt alle Attribute.",
            "All templates that at least one certification authority publishes. A click on the name shows all attributes."),
        note = _services.HasData ? null : T("Die Zertifikatvorlagen waren nicht lesbar, oder es gibt keine AD CS.", "The certificate templates could not be read, or there is no AD CS."),
        templates = _services.Templates.Where(AdcsAnalysis.IsPublished)
            .OrderBy(t => t.Name, StringComparer.OrdinalIgnoreCase)
            .Select(t => new
            {
                name = t.Name,
                displayName = t.DisplayName,
                purposes = AdcsAnalysis.HasNoUsageRestriction(t) ? new[] { T("Alle Zwecke", "Any purpose") }
                    : t.ExtendedKeyUsages.Select(oid => Purposes.TryGetValue(oid, out var p) ? T(p.De, p.En) : oid).ToArray(),
                logon = AdcsAnalysis.IsAuthenticationCapable(t),
                enrollees = Enrollees(t),
                suppliesSubject = AdcsAnalysis.SuppliesSubject(t),
                approval = AdcsAnalysis.HasIssuanceControl(t),
                signatures = t.RaSignatureCount,
                exportableKey = (t.PrivateKeyFlags & AdcsAnalysis.ExportableKey) != 0,
                noSecurityExtension = (t.EnrollmentFlags & AdcsAnalysis.NoSecurityExtension) != 0,
                // null: the template does not say it
                minimalKeySize = t.MinimalKeySize > 0 ? t.MinimalKeySize : (int?)null,
                validityDays = t.ValidityPeriod is { } period ? (int)Math.Round(period.TotalDays) : (int?)null,
                publishedOn = t.PublishedOn,
                schemaVersion = t.SchemaVersion > 0 ? t.SchemaVersion : (int?)null,
                issuancePolicies = t.IssuancePolicies,
                owner = string.IsNullOrWhiteSpace(t.Acl?.OwnerName) ? t.Acl?.OwnerSid : t.Acl.OwnerName,
                distinguishedName = anonymize ? null : t.DistinguishedName
            }).ToList()
    };

    /// <summary>Who may enroll, without the administrators that always may; <c>null</c> when the rights could not be read.</summary>
    private static IReadOnlyList<string>? Enrollees(CertificateTemplateInfo template)
    {
        if (template.Acl is null)
        {
            return null;
        }

        var names = AdcsAnalysis.GetEnrollees(template).Select(e => e.Name).ToList();
        return names.Count > 0 ? names : new[] { T("Nur Administratoren", "Administrators only") };
    }

    private static string T(string german, string english) => Loc.IsGerman ? german : english;
}
