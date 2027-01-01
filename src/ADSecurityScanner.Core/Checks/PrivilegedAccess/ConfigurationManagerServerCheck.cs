using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-1107 – the site servers and management points of Configuration Manager run software on every client. This check looks for what puts them
/// below the tier of the computers they manage, and for Configuration Manager accounts in privileged groups.
/// </summary>
public sealed class ConfigurationManagerServerCheck : IHealthCheck
{
    /// <summary>Parts of account names that are common for the service accounts of Configuration Manager.</summary>
    private static readonly string[] AccountNameParts = { "sccm", "mecm", "configmgr" };

    public CheckDefinition Definition { get; } = new(
        Id: "AD-1107",
        Title: "Configuration Manager Servers Not Protected Like the Computers They Manage",
        Category: "Privileged Access",
        Description: "Finds the site servers and management points of Microsoft Configuration Manager (SCCM/MECM) in the directory and checks their placement, delegation, group memberships and who controls their OU.",
        Severity: CheckSeverity.High)
    {
        CvssScore = 7.5m,
        CvssVector = "AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H",
        ExtendedDescription = "Whoever controls a site server controls every computer that is a client of the site: Configuration Manager runs programs and scripts there with the highest local rights. When domain controllers or administration workstations are clients, the site server is as critical as a domain controller. It is often placed among ordinary servers, where the server team or a help desk can change its computer object, and its accounts are often members of Domain Admins because the installation of clients then simply works.",
        DetectionGuidance = "Data used: the computer accounts with Full Control on the System Management container (site servers), dNSHostName of the published management points, the computer and user accounts, the privileged groups and the ACLs of the OUs. Accounts of Configuration Manager are recognised only by their name (sccm, mecm, configmgr).\n\nNot visible in the directory and to be checked in the console: automatic client push and its fallback to NTLM, the network access account, the password for PXE boot, the roles of the administrators and whether domain controllers are clients.",
        RiskAndImpact = "Control of the site server leads to code execution on all of its clients. A privileged installation account is exposed on every computer it signs in to and gives the domain away when it is stolen.",
        MitigationGuidance = "1. Decide whether domain controllers and other Tier 0 computers are clients. If they are, treat the site servers, the site database and their administrators as Tier 0; better, take Tier 0 computers out of the site.\n2. Put the servers into an OU that only the responsible administrators control.\n3. Remove Configuration Manager accounts from privileged groups; the installation account needs only local administrator rights on the target computers.\n4. Do not install roles of Configuration Manager on domain controllers and remove unconstrained delegation.\n5. Turn off automatic client push, or at least its fallback to NTLM, and stop using the network access account.",
        ValidationSteps = "Get-ADObject -LDAPFilter '(objectClass=mSSMSManagementPoint)' -Properties dNSHostName and Get-ADComputer <site server> -Properties memberOf,TrustedForDelegation,DistinguishedName; compare with the list of site systems in the Configuration Manager console.",
        TierImpact = "Tier 0 when domain controllers are clients of the site, otherwise Tier 1",
        MitreAttackTechniques = new[] { "T1072", "T1078.002" },
        AdditionalReferences = new[]
        {
            "https://learn.microsoft.com/intune/configmgr/core/clients/deploy/deploy-clients-to-windows-computers",
            "https://attack.mitre.org/techniques/T1072/"
        }
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var acls = await adapter.GetDirectoryAclsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Protect the Configuration Manager servers like the most critical computer they manage, take their accounts out of privileged groups and keep the roles off domain controllers.",
            TechnicalBackground = "Site servers are recognised by their Full Control on the System Management container, management points by the host name they publish there. Sites that publish nothing in this domain are not seen.",
            BestPracticeReference = "https://learn.microsoft.com/intune/configmgr/core/clients/deploy/deploy-clients-to-windows-computers"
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

        var servers = ConfigurationManager.Servers(objects);
        if (servers.Count == 0)
        {
            return result.NoData("site servers of Configuration Manager");
        }

        var computers = await adapter.GetComputerAccountsAsync(cancellationToken);
        var groups = await adapter.GetPrivilegedGroupsAsync(cancellationToken);
        var users = await adapter.GetUserAccountsAsync(cancellationToken);
        var knownDomains = AclAnalysis.KnownDomains(await adapter.GetDomainInfoAsync(cancellationToken));
        var organizationalUnits = acls.Where(a => a.Kind == DirectoryAclKind.OrganizationalUnit).ToList();
        var failures = new List<string>();
        var warnings = new List<string>();
        var unknown = new List<string>();
        foreach (var server in servers)
        {
            var computer = computers.FirstOrDefault(c => c.Name.TrimEnd('$').Equals(server, StringComparison.OrdinalIgnoreCase));
            var name = computer?.Name.TrimEnd('$') ?? server;
            foreach (var group in groups.Where(g => !g.IsInformational && g.ComputerMembers.Any(m => ConfigurationManager.NameOf(m).Equals(name, StringComparison.OrdinalIgnoreCase))))
            {
                failures.Add($"{name}: the Configuration Manager server is a member of {group.Name}");
            }

            if (computer is null)
            {
                unknown.Add(name);
                continue;
            }

            if (computer.IsDomainController)
            {
                failures.Add($"{name}: a domain controller runs a role of Configuration Manager; the administrators of the site control the domain controller");
                continue;
            }

            if (computer.TrustedForDelegation)
            {
                failures.Add($"{name}: the Configuration Manager server is trusted for unconstrained delegation");
            }

            foreach (var ou in organizationalUnits.Where(o => computer.DistinguishedName?.EndsWith("," + o.DistinguishedName, StringComparison.OrdinalIgnoreCase) == true))
            {
                foreach (var finding in AclAnalysis.FindExcessiveControl(ou, includeChildManagement: true, knownDomains))
                {
                    if (finding.Class == PrincipalClass.Broad)
                    {
                        failures.Add($"{name}: {finding.Principal} (broad group) controls {CheckHelpers.ShortDn(ou.DistinguishedName)}, which holds the Configuration Manager server");
                    }
                    else
                    {
                        warnings.Add($"{name}: {finding.Principal} controls {CheckHelpers.ShortDn(ou.DistinguishedName)}, which holds the Configuration Manager server");
                    }
                }
            }
        }

        foreach (var user in users.Where(u => u.Enabled && PrivilegedAccounts.IsPrivileged(u)
                     && AccountNameParts.Any(p => u.SamAccountName.Contains(p, StringComparison.OrdinalIgnoreCase))))
        {
            failures.Add($"{user.SamAccountName}: by its name an account of Configuration Manager, in a privileged group or protected by AdminSDHolder");
        }

        result.Conclude(failures.Distinct().ToList(), warnings.Distinct().ToList(),
            $"The Configuration Manager servers found ({string.Join(", ", servers)}) show no weak placement, delegation or privileged membership.",
            (f, w) => $"Configuration Manager servers: {servers.Count}, weaknesses: {f}, points to verify: {w}.", warningRisk: 50);

        if (unknown.Count == servers.Count && failures.Count == 0)
        {
            return result.NoData("computer accounts of the Configuration Manager servers");
        }

        if (unknown.Count > 0)
        {
            result.Assessment = CheckAssessment.Partial;
            result.AddFindingDetail($"Not assessed: no computer account in this domain for {string.Join(", ", unknown)}");
        }

        return result;
    }
}
