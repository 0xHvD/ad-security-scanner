using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Operations;

/// <summary>
/// AD-0608 — evaluates Print Spooler/WebClient exposure on domain controllers.
/// </summary>
public sealed class PassTheCredentialSurfaceCheck : IHealthCheck, IRequiresActiveProbe
{
    public string ProbeDescription => "reads the service start type of the domain controllers through the remote registry";

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0608",
        Title: "Pass-the-Credential Surface (Spooler/WebClient)",
        Category: "Operations",
        Description: "Ensures high-risk services such as Print Spooler and WebClient are disabled on Tier 0 hosts.",
        Severity: CheckSeverity.High); 

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var services = await adapter.GetDomainControllerServiceStatusAsync(cancellationToken);

        var result = new CheckResult(Definition)
        {
            Remediation = "Disable the Print Spooler service on all Domain Controllers and WebClient on Tier 0 systems unless explicitly required and isolated.",
            TechnicalBackground = "Print Spooler and WebClient have been repeatedly abused to coerce or host NTLM relay attacks; running them on DCs directly exposes Tier 0 credentials.",
            BestPracticeReference = "https://learn.microsoft.com/defender-for-identity/recommendations/disable-print-spooler-service-on-domain-controllers"
        };

        if (services.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "Domain controller service telemetry unavailable.";
            return result;
        }

        var spoolerEnabled = services.Where(s => s.SpoolerEnabled).ToList();
        var webClientEnabled = services.Where(s => s.WebClientEnabled).ToList();

        foreach (var svc in spoolerEnabled.Take(10))
        {
            result.AddFindingDetail($"{svc.Name}: Print Spooler enabled");
        }

        if (spoolerEnabled.Count > 10)
        {
            result.AddFindingDetail($"... {spoolerEnabled.Count - 10} additional DCs with Spooler enabled");
        }

        foreach (var svc in webClientEnabled.Take(10))
        {
            result.AddFindingDetail($"{svc.Name}: WebClient enabled");
        }

        if (webClientEnabled.Count > 10)
        {
            result.AddFindingDetail($"... {webClientEnabled.Count - 10} additional DCs with WebClient enabled");
        }

        if (spoolerEnabled.Count == 0 && webClientEnabled.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.RiskScore = 0;
            result.Summary = "Spooler and WebClient are disabled on Tier 0 hosts.";
            return result;
        }

        result.AffectedCount = spoolerEnabled.Concat(webClientEnabled).Select(s => s.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count();

        result.Outcome = CheckOutcome.Fail;
        result.RiskScore = 80;
        result.Summary = "High-risk services remain enabled on Domain Controllers.";

        return result;
    }
}
