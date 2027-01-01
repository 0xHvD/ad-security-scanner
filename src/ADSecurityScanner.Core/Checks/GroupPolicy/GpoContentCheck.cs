using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0919 – what a GPO has the computers run: startup, shutdown, logon and logoff scripts, scheduled tasks and file copies of the
/// Group Policy Preferences and Software Installation packages. Whoever may change such a file runs code on every computer or user the GPO
/// applies to (SYSTEM for computer scripts); a password in a command line or script is readable by the whole domain.
/// </summary>
public sealed class GpoContentCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: GpoAnalysis.ContentCheckId,
        Title: "GPO Scripts, Tasks and Packages That Can Be Changed or Carry Passwords",
        Category: "Group Policy",
        Description: "Reads the scripts, scheduled tasks, file copies and software packages that GPOs deliver and reports targets that principals outside the administrators may change, passwords in command lines and scripts, targets outside the domain and missing targets.",
        Severity: CheckSeverity.High)
    {
        CvssScore = 8.4m,
        CvssVector = "AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        ExtendedDescription = "A GPO does not run code itself; it points to a script, a command or an installer package. If the target sits on a share that a help desk group or all domain users can write to, whoever replaces the file gets its code executed by every computer of the GPO at startup, as SYSTEM, or at the logon of every user. That is the shortest path from write access on a file server to Domain Admin when the GPO is linked to the domain controllers or the domain root. Scripts are also where administrators put the credentials of a service account for mapping a drive or joining a share; the script is readable by every authenticated user. This check follows the references found in scripts.ini, psscripts.ini, ScheduledTasks.xml, Files.xml and the Software Installation packages. It reads the ACL of each target and scans scripts inside the GPO folder for password assignments; it never prints the password.",
        MitigationGuidance = "1. Remove the write permission of every principal outside Domain Admins, Administrators and SYSTEM from the listed files, and from the folder they are in.\n2. Keep scripts and packages in the policy folder of the GPO in SYSVOL, or on a file server share that only Tier 0 administrators can change when the GPO is linked to Tier 0 targets.\n3. Remove passwords from scripts and command lines: use group managed service accounts, machine accounts or a secret store instead, and change every password that was exposed.\n4. Do not run code from servers outside the domain.\n5. Remove scripts and tasks that point to files that no longer exist.",
        ValidationSteps = "Get-Acl <path> | Select -Expand Access for each listed target; Get-ChildItem \\\\<domain>\\SYSVOL\\<domain>\\Policies -Recurse -Include scripts.ini,psscripts.ini,ScheduledTasks.xml,Files.xml to find the references.",
        TierImpact = "Tier 0 / Tier 1 / Tier 2",
        MitreAttackTechniques = new[] { "T1484.001", "T1037.001", "T1053.005", "T1552.001" },
        AdditionalReferences = new[] { "https://learn.microsoft.com/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc753404(v=ws.10)" }
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var content = await adapter.GetGpoContentAsync(cancellationToken);
        var domain = await adapter.GetDomainInfoAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Make every referenced file writable for Tier 0 administrators only, keep it in SYSVOL or on a protected share, and remove passwords from scripts and command lines.",
            TechnicalBackground = "The targets are resolved from the policy files in SYSVOL. The ACL of a target in SYSVOL, NETLOGON or on another server's share is read with the rights of the assessing account (not for other servers in passive mode); a principal that has a write right and is no administrator counts as able to change it unless a deny entry cancels it. A target on a local drive of the computer that applies the policy cannot be inspected from here.",
            BestPracticeReference = "https://learn.microsoft.com/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc753404(v=ws.10)"
        };

        if (!content.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "SYSVOL could not be read, so the content of the GPOs is unknown.";
            return result;
        }

        var domains = new[] { domain.DomainName }.Concat(domain.ForestDomains).Where(d => !string.IsNullOrWhiteSpace(d)).ToArray();
        var failures = new List<string>();
        var warnings = new List<string>();
        foreach (var item in content.Items.OrderBy(i => i.GpoName, StringComparer.OrdinalIgnoreCase).ThenBy(i => i.Path, StringComparer.OrdinalIgnoreCase))
        {
            foreach (var issue in GpoAnalysis.ContentIssues(item, domains))
            {
                (issue.Level == GpoIssueLevel.Fail ? failures : warnings).Add($"GPO '{item.GpoName}': {issue.Text}");
            }
        }

        return result.Conclude(failures, warnings,
            content.Items.Count == 1
                ? "The only item (script, task, file copy or package) in the GPOs cannot be changed by non-administrators and carries no password."
                : $"The {content.Items.Count} scripts, tasks, file copies and packages in the GPOs cannot be changed by non-administrators and carry no password.",
            (f, w) => (f, w) switch
            {
                (0, 1) => "1 item to review in what the GPOs deliver; no critical problem.",
                (1, 0) => "1 critical problem in what the GPOs deliver.",
                _ => $"Problems in what the GPOs deliver: {f} critical, {w} to review."
            }, warningRisk: 50);
    }
}
