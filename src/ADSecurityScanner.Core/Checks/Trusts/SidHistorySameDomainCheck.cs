using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Trusts;

/// <summary>
/// AD-0104 – sIDHistory containing a SID of the account's own domain. A migration never produces this; it is
/// the signature of SID-history injection.
/// </summary>
public sealed class SidHistorySameDomainCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0104",
        Title: "sIDHistory Contains SIDs of the Own Domain",
        Category: "Trusts",
        Description: "Detects accounts whose sIDHistory holds a SID issued by their own domain.",
        Severity: CheckSeverity.Critical)
    {
        // Scanner estimate: the risk packs contain no entry for this check yet.
        CvssScore = 9.1m,
        CvssVector = "AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H",
        ExtendedDescription = "sIDHistory is meant to carry the SID of an account from a different (former) domain. An entry that belongs to the own domain - for example the SID of Domain Admins - cannot come from a migration and grants the account hidden membership in that group in every access token.",
        MitigationGuidance = "1. Treat every hit as a potential compromise: identify who changed the attribute (Directory Service Changes audit, replication metadata).\n2. Remove the entry and reset the credentials of the account.\n3. Review the domain for further persistence (AdminSDHolder, ACLs, GPOs) and hunt for SID-history injection tooling."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var users = await adapter.GetUserAccountsAsync(cancellationToken);
        var computers = await adapter.GetComputerAccountsAsync(cancellationToken);
        var domain = await adapter.GetDomainInfoAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Remove the sIDHistory entry, investigate the change and reset the account credentials.",
            TechnicalBackground = "Tokens built for the account include every SID in sIDHistory without any trust boundary or SID filtering involved, so same-domain entries are a covert way to hold privileged group membership.",
            BestPracticeReference = "https://attack.mitre.org/techniques/T1134/005/"
        };

        if (!domain.HasData || string.IsNullOrEmpty(domain.DomainSid))
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The domain SID could not be determined.";
            return result;
        }

        if (users.Count == 0 && computers.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No user or computer accounts were returned, so sIDHistory could not be inspected.";
            return result;
        }

        var hits = users
            .SelectMany(u => u.SidHistory.Select(sid => (Account: u.SamAccountName, Sid: sid)))
            .Concat(computers.SelectMany(c => c.SidHistory.Select(sid => (Account: c.Name + "$", Sid: sid))))
            .Where(e => string.Equals(CheckHelpers.DomainPartOfSid(e.Sid), domain.DomainSid, StringComparison.OrdinalIgnoreCase))
            .Select(e => $"{e.Account}: sIDHistory contains {e.Sid}")
            .OrderBy(e => e, StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (hits.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "No sIDHistory entry references the own domain.";
            return result.NoPassWithout("account data", users.Count, computers.Count);
        }

        result.AddDetails(hits);
        result.Outcome = CheckOutcome.Fail;
        result.RiskScore = CheckHelpers.CvssRisk(Definition, 91);
        result.Summary = hits.Count == 1 ? "1 sIDHistory entry references the own domain (possible SID-history injection)." : $"{hits.Count} sIDHistory entries reference the own domain (possible SID-history injection).";
        return result;
    }
}
