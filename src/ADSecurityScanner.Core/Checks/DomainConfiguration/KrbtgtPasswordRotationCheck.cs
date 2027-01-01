using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.DomainConfiguration;

/// <summary>
/// AD-0109 – age of the krbtgt password. The key of this account signs every Kerberos ticket of the domain, so an
/// unchanged password keeps a stolen key (golden ticket) usable for as long as it exists.
/// </summary>
public sealed class KrbtgtPasswordRotationCheck : IHealthCheck
{
    /// <summary>The risk pack asks for an (at least) annual rotation cadence.</summary>
    private const int PassUpToDays = 365;

    /// <summary>Beyond two years every domain backup ever taken still yields a usable signing key.</summary>
    private const int FailAfterDays = 730;

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0109",
        Title: "KRBTGT Password Rotation (Golden Ticket Resilience)",
        Category: "Domain Configuration",
        Description: "Verifies that the password of the krbtgt account, which signs every Kerberos ticket, is rotated regularly.",
        Severity: CheckSeverity.High);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var domain = await adapter.GetDomainInfoAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Introduce a krbtgt rotation cadence (at least yearly). Rotate twice, with a pause longer than the maximum ticket lifetime between both resets, and only while replication is healthy.",
            TechnicalBackground = "Each domain controller derives ticket signatures from the krbtgt keys. Anyone who obtains them (for example from a DC backup or through DCSync) can mint tickets for any identity, and the keys stay valid until the password has been changed twice.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/manage/ad-forest-recovery-resetting-the-krbtgt-password"
        };

        if (!domain.IsReadable(DomainInfoParts.Krbtgt) || domain.KrbtgtPasswordLastSet is null)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = domain.HasData ? "The krbtgt account could not be read." : "Domain information could not be collected.";
            return result;
        }

        var ageDays = (int)(DateTimeOffset.UtcNow - domain.KrbtgtPasswordLastSet.Value).TotalDays;

        if (ageDays <= PassUpToDays)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = $"The krbtgt password was changed {ageDays} days ago.";
            return result;
        }

        result.AddFindingDetail($"krbtgt password last set {domain.KrbtgtPasswordLastSet.Value:u} ({ageDays} days ago).");
        result.AffectedCount = 1;
        result.Outcome = ageDays > FailAfterDays ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = result.Outcome == CheckOutcome.Fail ? CheckHelpers.CvssRisk(Definition, 80) : 50;
        result.Summary = $"The krbtgt password is {ageDays} days old (expected: at most {PassUpToDays} days).";
        result.TextValues["lastSet.de"] = domain.KrbtgtPasswordLastSet.Value.UtcDateTime.ToString("dd.MM.yyyy", System.Globalization.CultureInfo.InvariantCulture);
        result.TextValues["lastSet.en"] = domain.KrbtgtPasswordLastSet.Value.UtcDateTime.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
        result.TextValues["age"] = ageDays.ToString(System.Globalization.CultureInfo.InvariantCulture);
        result.TextValues["limit"] = PassUpToDays.ToString(System.Globalization.CultureInfo.InvariantCulture);
        return result;
    }
}
