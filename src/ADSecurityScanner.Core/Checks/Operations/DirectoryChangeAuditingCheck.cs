using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Operations;

/// <summary>
/// AD-0621 – directory change events (5136 and related) only exist when two things are in place: the Directory Service Changes
/// subcategory is audited on the domain controllers, and the sensitive objects carry a SACL that selects the changes to log. The
/// check tests both, because the subcategory without a SACL (or the SACL without the subcategory) writes nothing.
/// </summary>
public sealed class DirectoryChangeAuditingCheck : IHealthCheck
{
    private static readonly DirectoryAclKind[] Watched =
    {
        DirectoryAclKind.DomainRoot, DirectoryAclKind.AdminSdHolder, DirectoryAclKind.PrivilegedGroup, DirectoryAclKind.DomainControllersOu
    };

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0621",
        Title: "Directory Service Changes Not Logged for Tier 0 Objects",
        Category: "Logging",
        Description: "Checks that Directory Service Changes auditing is enabled on the domain controllers and that the domain root, AdminSDHolder, the privileged groups and the Domain Controllers OU have a SACL that logs changes.",
        Severity: CheckSeverity.Medium);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var policy = await adapter.GetPolicySettingsAsync(cancellationToken);
        var acls = (await adapter.GetDirectoryAclsAsync(cancellationToken)).Where(a => Watched.Contains(a.Kind)).ToList();

        var result = new CheckResult(Definition)
        {
            Remediation = "Enable the Advanced Audit Policy subcategory Directory Service Changes (success) on the domain controllers and add auditing entries (SACL) for Everyone that log successful writes, WriteDACL and WriteOwner on the domain root, AdminSDHolder, the privileged groups and the Domain Controllers OU, with inheritance to descendants. Forward events 5136, 5137, 5138, 5139 and 5141 to the central log store.",
            TechnicalBackground = "A directory change event is written only when the changed object has a SACL entry that matches the change and the Directory Service Changes subcategory is audited. A SACL is read with the security privilege; when it cannot be read, only the audit policy is assessed.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations"
        };

        if (!policy.HasData && acls.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "Neither the audit policy nor the security descriptors could be read.";
            return result;
        }

        var failures = new List<string>();
        var warnings = new List<string>();

        if (policy.HasData && !AuditPolicy.DirectoryChangesAudited(policy))
        {
            failures.Add("Directory Service Changes is not audited for success on the domain controllers: no change event is written for any object");
        }

        var readable = acls.Where(a => a.AuditCollected).ToList();
        foreach (var acl in readable.Where(a => !AuditPolicy.LogsChanges(a)))
        {
            failures.Add($"{CheckHelpers.ShortDn(acl.DistinguishedName)} has {(acl.AuditEntries.Count == 0 ? "no auditing entry" : "no auditing entry that logs changes by everyone")}: changes are not logged");
        }

        if (acls.Count > 0 && readable.Count == 0)
        {
            warnings.Add("The SACLs of the sensitive objects could not be read (the security privilege is required): only the audit policy was assessed");
        }
        else if (acls.Count == 0)
        {
            warnings.Add("No sensitive object was collected, so its SACL was not assessed: only the audit policy was judged");
        }

        if (!policy.HasData)
        {
            warnings.Add("The audit policy could not be read: only the SACLs of the sensitive objects were assessed");
        }

        if (warnings.Any(w => w.StartsWith("The SACLs of the sensitive objects could not be read", StringComparison.Ordinal) || w.StartsWith("No sensitive object was collected", StringComparison.Ordinal) || w.StartsWith("The audit policy could not be read", StringComparison.Ordinal)))
        {
            result.Assessment = CheckAssessment.Partial;   // a part that could not be read is not assessed, it is no finding
        }

        return result.Conclude(failures, warnings,
            readable.Count == 1
                ? "Directory change auditing is enabled and the only sensitive object logs changes."
                : $"Directory change auditing is enabled and the {readable.Count} sensitive objects log changes.",
            (f, w) => f switch
            {
                0 => "The SACLs of the sensitive objects could not be checked.",
                1 => "Changes to Tier 0 objects are not logged (1 gap).",
                _ => $"Changes to Tier 0 objects are not logged ({f} gaps)."
            });
    }
}
