using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.DomainConfiguration;

/// <summary>
/// AD-0107 – membership of the legacy "Pre-Windows 2000 Compatible Access" group (S-1-5-32-554).
/// </summary>
public sealed class PreWindows2000CompatibleAccessCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0107",
        Title: "Pre-Windows 2000 Compatible Access Group Exposure",
        Category: "Domain Configuration",
        Description: "Detects Anonymous Logon, Everyone or other unexpected members in the legacy 'Pre-Windows 2000 Compatible Access' group.",
        Severity: CheckSeverity.Medium);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var domain = await adapter.GetDomainInfoAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Remove Anonymous Logon and Everyone from the group and review every other member. Keep Authenticated Users only while legacy applications need it.",
            TechnicalBackground = "Members of this group can read most user and group objects. If Anonymous Logon or Everyone belong to it, the directory can be enumerated without credentials.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-groups#pre-windows-2000-compatible-access"
        };

        if (!domain.IsReadable(DomainInfoParts.PreWindows2000))
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = domain.HasData ? "The Pre-Windows 2000 Compatible Access group could not be read." : "Domain information could not be collected.";
            return result;
        }

        var findings = new List<string>();
        if (domain.PreWindows2000AnonymousAccess)
        {
            findings.Add("Anonymous Logon or Everyone is a member: the directory can be enumerated anonymously.");
        }

        findings.AddRange(domain.PreWindows2000NonDefaultMembers.Select(m => $"Unexpected member: {m}"));

        if (findings.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "The group contains no Anonymous/Everyone or unexpected members.";
            return result;
        }

        result.AddDetails(findings);
        var members = domain.PreWindows2000NonDefaultMembers.ToList();
        if (members.Count > 0)
        {
            static string Quote(string name, string open, string close) => name.Contains(' ', StringComparison.Ordinal) ? $"{open}{name}{close}" : name;
            string Join(string open, string close, string and) => members.Count == 1
                ? Quote(members[0], open, close)
                : string.Join(", ", members.Take(members.Count - 1).Select(m => Quote(m, open, close))) + and + Quote(members[^1], open, close);
            result.TextValues["members.de"] = Join("\u201E", "\u201C", " und ");
            result.TextValues["members.en"] = Join("\u201C", "\u201D", " and ");
        }

        result.Outcome = domain.PreWindows2000AnonymousAccess ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = domain.PreWindows2000AnonymousAccess ? CheckHelpers.CvssRisk(Definition, 43) : 40;
        result.Summary = domain.PreWindows2000AnonymousAccess
            ? "Anonymous users can enumerate the directory through Pre-Windows 2000 Compatible Access."
            : domain.PreWindows2000NonDefaultMembers.Count == 1
                ? "1 unexpected member in Pre-Windows 2000 Compatible Access."
                : $"{domain.PreWindows2000NonDefaultMembers.Count} unexpected members in Pre-Windows 2000 Compatible Access.";
        return result;
    }
}
