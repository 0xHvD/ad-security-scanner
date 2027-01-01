using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.GroupPolicy;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Operations;

/// <summary>
/// AD-0602 – how domain controllers receive updates: a WSUS server reached over HTTP lets a network attacker inject
/// updates, and a policy that switches automatic updates off leaves domain controllers unpatched. Installed hotfixes are
/// not readable from the directory, so patch compliance itself is out of scope and stated as such.
/// </summary>
public sealed class UpdateManagementCheck : IHealthCheck
{
    private const string WindowsUpdate = @"software\policies\microsoft\windows\windowsupdate";
    private const string AutomaticUpdates = @"software\policies\microsoft\windows\windowsupdate\au";

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0602",
        Title: "Vulnerability & Patch Management Gaps (DC Patch Compliance / WSUS Security)",
        Category: "Operations",
        Description: "Checks the update source and automatic update policy that apply to domain controllers (WSUS over HTTPS, updates not disabled).",
        Severity: CheckSeverity.High);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var policy = await adapter.GetPolicySettingsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Point domain controllers at a WSUS server over HTTPS (https://server:8531) with a certificate from the enterprise PKI, never disable automatic updates, patch domain controllers within a defined window after a test ring and monitor patch compliance with the update management tool (WSUS, Configuration Manager or Intune).",
            TechnicalBackground = "Domain controllers are Tier 0. A WSUS server addressed over HTTP exposes the update metadata to a man in the middle who can then deliver binaries that Windows executes as SYSTEM; unpatched domain controllers are exposed to well-known remote exploits. The directory does not record installed updates, so this check judges the update policy only.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/administration/windows-server-update-services/deploy/2-configure-wsus"
        };

        if (!policy.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The Group Policy settings could not be read.";
            return result;
        }

        var failures = new List<string>();
        var notes = new List<string>();

        // an HTTP update server is dangerous wherever its GPO is linked
        foreach (var server in policy.FindAnywhere(PolicyHive.Machine, WindowsUpdate, "WUServer"))
        {
            if (server.Value.Text is { Length: > 0 } url && url.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
            {
                failures.Add($"Updates are fetched from {url} over unencrypted HTTP by {server.Container.Split("; ")[0].Split(',')[0]} via GPO '{server.GpoName}'; a network attacker can tamper with the update metadata");
            }
        }

        var effectiveServer = policy.ForDomainControllers(PolicyHive.Machine, WindowsUpdate, "WUServer");
        var effectiveAuto = policy.ForDomainControllers(PolicyHive.Machine, AutomaticUpdates, "NoAutoUpdate");
        var useServer = policy.ForDomainControllers(PolicyHive.Machine, AutomaticUpdates, "UseWUServer");
        var autoOption = policy.ForDomainControllers(PolicyHive.Machine, AutomaticUpdates, "AUOptions");

        if (PolicyValues.Number(effectiveAuto) == 1)
        {
            failures.Add($"Automatic updates are disabled for the domain controllers by {PolicyValues.Source(effectiveAuto!)}");
        }
        else if (PolicyValues.Number(autoOption) == 1)
        {
            failures.Add($"The domain controllers are set to \"Keep my computer up to date has been disabled\" (AUOptions = 1) by {PolicyValues.Source(autoOption!)}");
        }

        if (effectiveServer is not null && PolicyValues.Number(useServer) == 0)
        {
            notes.Add($"{PolicyValues.Source(effectiveServer)} names a WSUS server, but \"Use a WSUS server\" (UseWUServer) is switched off");
        }

        var governed = effectiveServer is not null || effectiveAuto is not null || autoOption is not null;
        if (failures.Count == 0 && !governed)
        {
            result.Outcome = CheckOutcome.Warning;
            result.RiskScore = 40;
            result.Summary = "No Group Policy governs how domain controllers receive updates; update source, schedule and patch compliance cannot be verified from the directory.";
            result.Assessment = CheckAssessment.Partial;   // the patch level is not visible in the directory: a gap of the assessment, not a finding
            result.AddFindingDetail("Domain controllers rely on local settings (Windows Update defaults or manual updates). Confirm the patch process with the update management tool and consider a policy on the Domain Controllers OU.");
            return result;
        }

        var findings = failures.Concat(notes).ToList();
        if (findings.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = effectiveServer is null
                ? "A policy governs automatic updates on the domain controllers and no unencrypted update server is configured."
                : $"Domain controllers use the update server {effectiveServer.Value.Text} over a protected channel by {PolicyValues.Source(effectiveServer)}.";
            result.AddFindingDetail("Installed updates are not readable from the directory; verify patch compliance with the update management tool.");
            return result;
        }

        result.AddDetails(findings);
        result.Outcome = failures.Count > 0 ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = failures.Count > 0 ? CheckHelpers.CvssRisk(Definition, 81) : 40;
        result.Summary = failures.Count switch
        {
            0 => "The update policy for domain controllers is inconsistent.",
            1 => "1 update management weakness on domain controllers.",
            _ => $"{failures.Count} update management weaknesses on domain controllers."
        };
        return result;
    }
}
