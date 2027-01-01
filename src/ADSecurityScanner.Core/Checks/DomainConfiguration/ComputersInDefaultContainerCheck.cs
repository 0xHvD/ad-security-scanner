using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.DomainConfiguration;

/// <summary>
/// AD-0112 – member computers that sit in the default Computers container. Group policies cannot be linked to that container, so
/// these machines only receive the domain policy and none of the hardening that is linked to server or workstation OUs.
/// </summary>
public sealed class ComputersInDefaultContainerCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0112",
        Title: "Computer Accounts in the Default Computers Container",
        Category: "Domain Configuration",
        Description: "Counts enabled member computers that are still in CN=Computers and therefore receive no OU-linked Group Policy.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 5.3m,
        MitreAttackTechniques = new[] { "T1484.001" },
        ExtendedDescription = "The default Computers container is not an organizational unit, so no GPO can be linked to it. A computer in this container receives only the policies linked to the domain root. Security baselines, LAPS, audit policy and application control that are linked to server and workstation OUs never reach these machines, and they are easy to overlook in reviews.",
        MitigationGuidance = "Move the computers to the matching OUs and redirect new computer accounts with redircmp.exe so that new joins land in a managed OU. Link the security baselines to those OUs."
    };

    private const int ListedExamples = 20;

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var result = new CheckResult(Definition)
        {
            Remediation = "Move the listed computers to managed OUs and run redircmp.exe <OU> so that new computers are created there.",
            TechnicalBackground = "The container is taken from the distinguished name of each enabled non-DC computer (CN=<name>,CN=Computers,<domain>). Computers without a collected distinguished name are not counted.",
            BestPracticeReference = "https://learn.microsoft.com/troubleshoot/windows-server/identity/redirect-users-computers-containers"
        };

        var computers = (await adapter.GetComputerAccountsAsync(cancellationToken))
            .Where(c => c.Enabled && !c.IsDomainController && !c.IsReplicationConflict)
            .ToList();
        var withDn = computers.Where(c => !string.IsNullOrWhiteSpace(c.DistinguishedName)).ToList();
        if (withDn.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The computer accounts could not be read with their distinguished names.";
            return result;
        }

        var inDefault = withDn
            .Where(c => c.DistinguishedName!.Contains(",CN=Computers,DC=", StringComparison.OrdinalIgnoreCase))
            .OrderBy(c => c.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (inDefault.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = withDn.Count == 1
                ? "The only enabled member computer is not in the default Computers container."
                : $"None of the {withDn.Count} enabled member computers is in the default Computers container.";
            return result;
        }

        result.AddDetails(inDefault.Take(ListedExamples).Select(c => $"{c.Name}: {c.DistinguishedName}").ToList());
        if (inDefault.Count > ListedExamples)
        {
            result.AddFindingDetail($"... and {inDefault.Count - ListedExamples} more");
        }

        result.AffectedCount = inDefault.Count;
        result.Table = new DetailTable(
            new[] { "Computer", "Distinguished name" },
            inDefault.Select(c => (IReadOnlyList<string>)new[] { c.Name, c.DistinguishedName! }).ToList());
        result.TextValues["affected"] = inDefault.Count.ToString(System.Globalization.CultureInfo.InvariantCulture);
        result.TextValues["total"] = withDn.Count.ToString(System.Globalization.CultureInfo.InvariantCulture);
        result.Outcome = CheckOutcome.Warning;
        result.RiskScore = 45;
        result.Summary = $"{inDefault.Count} of {withDn.Count} enabled member computers are in the default Computers container and receive no OU-linked policy.";
        return result;
    }
}
