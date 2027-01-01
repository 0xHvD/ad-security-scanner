using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Infrastructure;

/// <summary>
/// AD-0906 – write access to SYSVOL policies, logon scripts and NETLOGON. Everything in these folders is executed on
/// clients and domain controllers, so write access equals code execution.
/// </summary>
public sealed class SysvolWritePermissionsCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0906",
        Title: "Insecure SYSVOL / NETLOGON Write Permissions",
        Category: "Infrastructure Security",
        Description: "Detects broad groups and unexpected principals with write, delete or permission-change rights on SYSVOL Policies, scripts and NETLOGON.",
        Severity: CheckSeverity.Critical);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var folders = await adapter.GetSysvolAclsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Reset the NTFS permissions of the folders to the defaults (Authenticated Users read & execute; SYSTEM, Administrators and Domain Admins full control; Group Policy Creator Owners modify on Policies) and remove every other write permission. Compare the AD and SYSVOL permissions of each GPO afterwards.",
            TechnicalBackground = "Group Policy templates, startup scripts and logon scripts are executed by every client and domain controller. Anyone who can change them can run code as SYSTEM or as any user who logs on, which gives a direct path to Domain Admin.",
            BestPracticeReference = "https://learn.microsoft.com/troubleshoot/windows-server/group-policy/mismatch-group-policy-object-user-permissions"
        };

        if (folders.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The permissions of SYSVOL and NETLOGON could not be read.";
            return result;
        }

        var failures = new List<string>();
        var warnings = new List<string>();
        foreach (var folder in folders)
        {
            foreach (var entry in folder.Entries.Where(e => e.IsAllow && e.CanWrite))
            {
                var classification = AclAnalysis.ClassifyForSysvol(entry.PrincipalSid);
                var line = $"{folder.Path}: {entry.Principal} has {entry.Rights}";
                if (classification == PrincipalClass.Broad)
                {
                    failures.Add($"{line} (broad group)");
                }
                else if (classification == PrincipalClass.Delegated)
                {
                    warnings.Add(line);
                }
            }
        }

        if (failures.Count == 0 && warnings.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = $"Only Tier 0 principals can write to the {folders.Count} inspected SYSVOL/NETLOGON folders.";
            return result;
        }

        result.AddDetails(failures.Concat(warnings).ToList());
        result.Outcome = failures.Count > 0 ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = failures.Count > 0 ? CheckHelpers.CvssRisk(Definition, 99) : 65;
        result.Summary = $"Write permissions for broad groups: {failures.Count}; for further delegated principals: {warnings.Count}.";
        return result;
    }
}
