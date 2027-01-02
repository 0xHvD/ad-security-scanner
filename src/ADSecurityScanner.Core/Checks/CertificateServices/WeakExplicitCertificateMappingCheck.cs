using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.CertificateServices;

/// <summary>
/// PKI-ESC14 – weak explicit certificate mappings (altSecurityIdentities). Mappings by subject, issuer plus subject or e-mail name can
/// be reproduced by anybody who may influence the matching attribute of another account or request a certificate with that name.
/// Strong mappings use the issuer and serial number, the subject key identifier or the SHA1 public key hash.
/// </summary>
public sealed class WeakExplicitCertificateMappingCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "PKI-ESC14",
        Title: "Weak Explicit Certificate Mappings on Accounts (ESC14)",
        Category: PkiCheckSupport.Category,
        Description: "Finds accounts whose altSecurityIdentities contain weak mappings (subject, issuer and subject, RFC822 name) and highlights privileged accounts.",
        Severity: CheckSeverity.High)
    {
        CvssScore = 7.2m,
        ExtendedDescription = "The altSecurityIdentities attribute maps certificates explicitly to an account. Weak formats (subject, issuer plus subject, RFC822 name) can be reproduced by anybody who can set the matching attribute of another account or obtain a certificate with that name. On privileged accounts this gives an escalation path (ESC14).",
        MitigationGuidance = "Replace weak mappings by X509:<I>..<SR>, X509:<SKI> or X509:<SHA1-PUKEY>, remove unused mappings and restrict write access to altSecurityIdentities, mail and userPrincipalName to Tier 0.",
        MitreAttackTechniques = new[] { "T1649" }
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var result = new CheckResult(Definition)
        {
            Remediation = "Replace weak mappings by strong ones (X509:<I>…<SR>, X509:<SKI> or X509:<SHA1-PUKEY>), remove mappings that are no longer used and restrict write access to altSecurityIdentities (and to mail and userPrincipalName) to Tier 0.",
            TechnicalBackground = "A weak mapping such as X509:<RFC822>user@contoso.com matches every certificate that carries this e-mail name. An attacker who can set the mail attribute of one account, or who obtains a certificate with that name, can authenticate as the mapped account. On privileged accounts this is an escalation path (ESC14, scenarios A to D). The assessment reads the mappings only; the write permissions on the mapping attribute are covered by the ACL checks.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-cs/certificate-template-concepts"
        };

        var (info, done) = await PkiCheckSupport.LoadAsync(adapter, result, cancellationToken);
        if (done is not null)
        {
            return done;
        }

        var users = await adapter.GetUserAccountsAsync(cancellationToken);
        var failures = new List<string>();
        var warnings = new List<string>();
        foreach (var user in users.Where(u => u.AltSecurityIdentities.Count > 0).OrderBy(u => u.SamAccountName, StringComparer.OrdinalIgnoreCase))
        {
            var weak = user.AltSecurityIdentities.Where(IsWeak).ToList();
            if (weak.Count == 0)
            {
                continue;
            }

            var privileged = user.IsAdminCount || user.GroupMembership.Any(PkiCheckSupport.IsPrivilegedGroup);
            var line = $"{user.SamAccountName}{(privileged ? " (privileged)" : string.Empty)}: weak mapping {string.Join(", ", weak)}";
            (privileged ? failures : warnings).Add(line);
        }

        var mapped = users.Count(u => u.AltSecurityIdentities.Count > 0);
        return result.Conclude(failures, warnings,
            mapped == 0 ? "No account has an explicit certificate mapping." : $"Accounts with explicit certificate mappings: {mapped}. All mappings are strong.",
            (f, w) => $"Accounts with weak explicit certificate mappings: {f} privileged, {w} other.", warningRisk: 55)
            .NoPassWithout("account data", users.Count);
    }

    /// <summary>
    /// Weak: X509:&lt;RFC822&gt;, X509:&lt;S&gt; and X509:&lt;I&gt;…&lt;S&gt; without a serial number. Strong: &lt;I&gt;…&lt;SR&gt;, &lt;SKI&gt;, &lt;SHA1-PUKEY&gt;.
    /// </summary>
    internal static bool IsWeak(string mapping)
    {
        if (!mapping.StartsWith("X509:", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var body = mapping[5..];
        if (body.StartsWith("<SKI>", StringComparison.OrdinalIgnoreCase) || body.StartsWith("<SHA1-PUKEY>", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return !body.Contains("<SR>", StringComparison.OrdinalIgnoreCase);
    }
}
