using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Localization;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Trusts;

/// <summary>
/// AD-0102 – stale, downlevel and RC4-only trusts.
/// </summary>
public sealed class LegacyTrustCheck : IHealthCheck
{
    /// <summary>Trust passwords rotate every 30 days; three missed cycles mean nobody maintains the trust.</summary>
    private const int StaleAfterDays = 90;

    /// <summary>Unchanged for a year: the trust password is practically a long-lived shared secret.</summary>
    private const int AbandonedAfterDays = 365;

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0102",
        Title: "Inactive or Legacy Trusts",
        Category: "Trusts",
        Description: "Detects trusts whose object has not been touched by the 30-day password rotation, NT4-style downlevel trusts and trusts without AES.",
        Severity: CheckSeverity.High);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var trusts = await adapter.GetDomainTrustsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Remove trusts without a business owner or confirmed usage, replace downlevel trusts by forest or external trusts and enable AES (msDS-SupportedEncryptionTypes = 24) on the remaining ones.",
            TechnicalBackground = "A healthy trust changes its shared password about every 30 days and thereby updates the trusted-domain object. An unchanged object points to an unused or unmanaged relationship whose secret can be stolen and reused indefinitely. Downlevel trusts use legacy protocols and trusts without AES fall back to RC4.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/plan/forest-design-models"
        };

        if (trusts.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "The domain has no trust relationships.";
            return result;
        }

        var now = DateTimeOffset.UtcNow;
        var failures = new List<string>();
        var warnings = new List<string>();
        var issues = new List<string>();
        var affected = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var entraKerberos = new List<string>();

        foreach (var trust in trusts)
        {
            // an MIT realm trust has no automatic password rotation: its age says nothing about abandonment
            var age = trust.Type == TrustType.Mit ? null : TrustSecurity.DaysSinceChange(trust, now);
            // the trusted-domain object of Microsoft Entra Kerberos is expected; its key is rotated with the Entra cmdlets, not by the trust
            var isEntra = EntraObjects.IsEntraKerberos(trust.TargetName);
            if (age > StaleAfterDays && isEntra)
            {
                warnings.Add($"{trust.TargetName}: Microsoft Entra Kerberos trust object unchanged for {age} days; its key is rotated with the Entra Kerberos cmdlets");
                issues.Add($"the trust object {trust.TargetName} is unchanged for {age} days");
                entraKerberos.Add(trust.TargetName);
                affected.Add(trust.TargetName);
            }
            else if (age > AbandonedAfterDays)
            {
                failures.Add($"{trust.TargetName}: trust object unchanged for {age} days (password rotation has stopped)");
                issues.Add($"the trust object {trust.TargetName} is unchanged for {age} days (password rotation has stopped)");
                affected.Add(trust.TargetName);
            }
            else if (age > StaleAfterDays)
            {
                warnings.Add($"{trust.TargetName}: trust object unchanged for {age} days");
                issues.Add($"the trust object {trust.TargetName} is unchanged for {age} days");
                affected.Add(trust.TargetName);
            }

            if (trust.IsLegacyDownlevel)
            {
                warnings.Add($"{trust.TargetName}: downlevel (NT4-style) trust");
                issues.Add($"{trust.TargetName} is a downlevel (NT4-style) trust");
                affected.Add(trust.TargetName);
            }

            // intra-forest trusts use the domain's own Kerberos settings and are not configured through the trust object
            if (!trust.Attributes.HasFlag(TrustAttributes.WithinForest) && TrustSecurity.LacksAes(trust))
            {
                warnings.Add($"{trust.TargetName}: AES is not enabled for the trust (msDS-SupportedEncryptionTypes = {trust.SupportedEncryptionTypes})");
                issues.Add($"AES is not enabled for {trust.TargetName} (msDS-SupportedEncryptionTypes = {trust.SupportedEncryptionTypes})");
                affected.Add(trust.TargetName);
            }
        }

        if (failures.Count == 0 && warnings.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = trusts.Count == 1
                ? "The only trust is maintained, modern and uses AES."
                : $"All {trusts.Count} trusts are maintained, modern and use AES.";
            return result;
        }

        result.AddDetails(failures.Concat(warnings).ToList());
        result.Outcome = failures.Count > 0 ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = failures.Count > 0 ? CheckHelpers.CvssRisk(Definition, 80) : 45;
        var list = issues.Count == 2 ? $"{issues[0]} and {issues[1]}" : string.Join("; ", issues);
        result.Summary = affected.Count == 1
            ? $"1 trust shows legacy issues: {list}."
            : $"{affected.Count} trusts show legacy issues: {list}.";
        if (entraKerberos.Count > 0)
        {
            result.TextValues["entraKerberos"] = string.Join(", ", entraKerberos);
        }
        return result;
    }
}
