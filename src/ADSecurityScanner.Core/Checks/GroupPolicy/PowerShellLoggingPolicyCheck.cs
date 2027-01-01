using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0915 – PowerShell script block logging, module logging and command line capture of process creation events on the
/// domain controllers and on the rest of the domain.
/// </summary>
public sealed class PowerShellLoggingPolicyCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0915",
        Title: "PowerShell and Command Line Logging Not Enforced",
        Category: "Logging",
        Description: "Checks that Group Policy turns on PowerShell script block and module logging and command line capture for process creation.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 5.3m,
        CvssVector = "AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L",
        ExtendedDescription = "Most post-exploitation tooling in Active Directory runs as PowerShell or as a child process with revealing arguments. Without script block logging and the command line of process creation events (4688) an investigation sees that something ran, but not what it did. Attackers also know that unlogged systems are the quiet ones.",
        MitigationGuidance = "1. Enable *Turn on PowerShell Script Block Logging* and *Turn on Module Logging* for the whole domain.\n2. Enable *Include command line in process creation events* (Administrative Templates > System > Audit Process Creation) and the Process Creation audit subcategory.\n3. Forward the PowerShell Operational and Security logs to a central collector and size them for the volume."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var policy = await adapter.GetPolicySettingsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Create a GPO linked to the domain that enables script block logging, module logging and command line capture, and forward the resulting events to a central log collector.",
            TechnicalBackground = "Script block logging records the code PowerShell actually executes after de-obfuscation, and the command line of a process creation event shows its arguments. Both are policy settings, so they are evaluated here from the effective Group Policy of the domain controllers and of the domain root.",
            BestPracticeReference = "https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_logging_windows"
        };

        if (!policy.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The Group Policy settings could not be read.";
            return result;
        }

        var failures = new List<string>();
        var warnings = new List<string>();

        void Evaluate(string label, string key, string name)
        {
            var domainControllers = policy.ForDomainControllers(PolicyHive.Machine, key, name);
            var domain = policy.ForDomain(PolicyHive.Machine, key, name);
            if (domainControllers is null && domain is null)
            {
                warnings.Add($"{label}: not configured by Group Policy");
                return;
            }

            Judge($"{label} on domain controllers", domainControllers);
            if (domain is not null && !(domainControllers is not null && domainControllers.GpoName == domain.GpoName && domainControllers.Value == domain.Value))
            {
                Judge($"{label} on domain members", domain);
            }
        }

        void Judge(string label, EffectivePolicyValue? value)
        {
            if (value is null)
            {
                warnings.Add($"{label}: not configured by Group Policy");
            }
            else if (value.Value.Number != 1)
            {
                failures.Add($"{label}: switched off by {PolicyValues.Source(value)}");
            }
        }

        Evaluate("Script block logging", PolicyKeys.ScriptBlockLogging, "EnableScriptBlockLogging");
        Evaluate("Module logging", PolicyKeys.ModuleLogging, "EnableModuleLogging");
        Evaluate("Command line in process creation events", PolicyKeys.ProcessCreationAudit, "ProcessCreationIncludeCmdLine_Enabled");

        return result.Conclude(failures, warnings,
            "Script block logging, module logging and command line capture are enforced for domain controllers and members.",
            (f, w) => (f, w) switch
            {
                (0, 1) when warnings[0].EndsWith(": not configured by Group Policy", StringComparison.Ordinal)
                    => $"{warnings[0][..warnings[0].IndexOf(": not configured", StringComparison.Ordinal)]} is not configured by Group Policy. No logging setting is switched off.",
                _ => $"Logging settings: {f} switched off, {w} not configured by Group Policy."
            });
    }
}
