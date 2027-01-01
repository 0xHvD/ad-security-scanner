using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-0811 – Configuration Manager publishes its sites and management points in CN=System Management,CN=System. Clients look there for their
/// management point. Only the site servers and the directory administrators need write access.
/// </summary>
public sealed class ConfigurationManagerContainerCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0811",
        Title: "Configuration Manager Container Writable by Unexpected Principals",
        Category: "Privileged Access",
        Description: "Finds the System Management container of Microsoft Configuration Manager (SCCM/MECM) and checks who else than the site servers controls it and the management points published in it.",
        Severity: CheckSeverity.High)
    {
        CvssScore = 8.5m,
        CvssVector = "AV:N/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:H",
        ExtendedDescription = "Configuration Manager installs software with the highest rights on every computer it manages. Its sites publish their management points in the container System Management, and clients of the domain use this information to find the server they take their policy from. Setup asks for Full Control on the container for the computer account of each site server. In practice the right is often given to a whole group, to an administrator's own account or to every computer, and it stays when a site server is replaced. Whoever can write there can change or replace the published management points and mislead clients.",
        DetectionGuidance = "Data used: owner and ACL of CN=System Management,CN=System,<domain> and of the objects of class mSSMSManagementPoint below it. Computer accounts with rights on the container are taken for site servers; they are listed by check AD-1107. Expected are also SYSTEM, Administrators, Domain Admins and Enterprise Admins.",
        RiskAndImpact = "An attacker who controls the published data can point computers that look for their management point to a server of their own. In the worst case this affects every managed computer, including servers.",
        MitigationGuidance = "1. List the site servers of the hierarchy, the passive ones included.\n2. Give Full Control on the container to their computer accounts only, directly or through a group that holds nothing else.\n3. Remove personal accounts, broad groups and the accounts of retired site servers from the ACL.\n4. Delete the container's published objects of sites that no longer exist.",
        ValidationSteps = "(Get-Acl \"AD:CN=System Management,CN=System,DC=corp,DC=local\").Access | Where-Object { $_.ActiveDirectoryRights -match 'GenericAll|Write' }",
        TierImpact = "Tier 0 when domain controllers are clients of the site, otherwise Tier 1",
        MitreAttackTechniques = new[] { "T1222.001", "T1072" },
        AdditionalReferences = new[] { "https://learn.microsoft.com/intune/configmgr/core/plan-design/network/extend-the-active-directory-schema" }
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var acls = await adapter.GetDirectoryAclsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Leave Full Control on the System Management container to the computer accounts of the current site servers and remove every other write access.",
            TechnicalBackground = "The site server writes its site, boundaries and management points into the container. No other account needs write access, and clients only read.",
            BestPracticeReference = "https://learn.microsoft.com/intune/configmgr/core/plan-design/network/extend-the-active-directory-schema"
        };

        if (acls.Count == 0)
        {
            return result.NoData("directory ACLs");
        }

        var objects = ConfigurationManager.Objects(acls);
        if (objects.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Assessment = CheckAssessment.NotPresent;
            result.Summary = "No System Management container of Configuration Manager was found in the domain.";
            return result;
        }

        if (ConfigurationManager.IsUnreadable(objects))
        {
            return result.NoData("ACL of the System Management container");
        }

        var knownDomains = AclAnalysis.KnownDomains(await adapter.GetDomainInfoAsync(cancellationToken));
        var users = await adapter.GetUserAccountsAsync(cancellationToken);
        var computers = await adapter.GetComputerAccountsAsync(cancellationToken);
        var failures = new List<string>();
        var warnings = new List<string>();
        foreach (var finding in objects.SelectMany(o => AclAnalysis.FindExcessiveControl(o, includeChildManagement: true, knownDomains)))
        {
            var name = ConfigurationManager.NameOf(finding.Principal);
            if (finding.Class != PrincipalClass.Broad && ConfigurationManager.IsComputer(finding.Principal))
            {
                if (computers.Any(c => !c.Enabled && c.Name.TrimEnd('$').Equals(name, StringComparison.OrdinalIgnoreCase)))
                {
                    warnings.Add($"{finding.Principal}: the computer account is disabled but still controls the System Management container");
                }

                continue;
            }

            if (finding.Class == PrincipalClass.Broad || users.Any(u => u.SamAccountName.Equals(name, StringComparison.OrdinalIgnoreCase)))
            {
                failures.Add(AclAnalysis.Format(finding));
            }
            else
            {
                warnings.Add($"{AclAnalysis.Format(finding)}; verify that it holds only the site servers");
            }
        }

        return result.Conclude(failures.Distinct().ToList(), warnings.Distinct().ToList(),
            "Only the site servers and the directory administrators control the System Management container.",
            (f, w) => $"Unexpected control of the System Management container: {f}, entries to verify: {w}.");
    }
}
