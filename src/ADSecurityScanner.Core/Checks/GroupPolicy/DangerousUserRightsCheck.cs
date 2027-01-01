using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0913 – user rights that Group Policy grants to everyone-like groups: powerful privileges (debug, take ownership, load
/// drivers, backup and restore, act as part of the operating system), logon rights on domain controllers and the right to use
/// stored credentials as a trusted caller.
/// </summary>
public sealed class DangerousUserRightsCheck : IHealthCheck
{
    private static readonly (string Right, string Label)[] DangerousRights =
    {
        ("sedebugprivilege", "Debug programs"),
        ("setcbprivilege", "Act as part of the operating system"),
        ("seloaddriverprivilege", "Load and unload device drivers"),
        ("sebackupprivilege", "Back up files and directories"),
        ("serestoreprivilege", "Restore files and directories"),
        ("setakeownershipprivilege", "Take ownership of files or other objects"),
        ("secreatetokenprivilege", "Create a token object"),
        ("seenabledelegationprivilege", "Enable accounts to be trusted for delegation"),
        ("sesyncagentprivilege", "Synchronize directory service data")
    };

    private static readonly (string Right, string Label)[] DomainControllerLogonRights =
    {
        ("seinteractivelogonright", "Allow log on locally"),
        ("seremoteinteractivelogonright", "Allow log on through Remote Desktop Services")
    };

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0913",
        Title: "Dangerous User Rights Granted to Broad Groups",
        Category: "Group Policy",
        Description: "Finds Group Policy user rights assignments that give powerful privileges, or logon access to domain controllers, to Everyone, Authenticated Users, Users or Domain Users.",
        Severity: CheckSeverity.Critical)
    {
        CvssScore = 8.8m,
        CvssVector = "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        ExtendedDescription = "A user right is a capability the operating system grants to an account: debug any process, take ownership of any object, back up files regardless of their permissions, load drivers. Every one of these allows a local user to become SYSTEM or to read secrets such as the SAM and NTDS databases. Granting them to a group that contains every user turns any ordinary account into a path to full control of the machine, and for a domain controller to the whole domain. The same applies to the right to log on to a domain controller.",
        MitigationGuidance = "1. Remove Everyone, Authenticated Users, Users, Domain Users and Domain Computers from the listed rights.\n2. Grant privileged rights only to named administrative groups of the matching tier.\n3. Keep *Allow log on locally* and *Allow log on through Remote Desktop Services* on domain controllers limited to Administrators, and leave *Access Credential Manager as a trusted caller* empty."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var policy = await adapter.GetPolicySettingsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Edit the listed GPOs under Computer Configuration > Windows Settings > Security Settings > Local Policies > User Rights Assignment and replace the broad groups by the administrative groups that need the right.",
            TechnicalBackground = "The rights are read from the security templates of the GPOs. A right that a GPO defines replaces the list of lower-precedence policies, so the effective value for domain controllers is resolved through the domain and Domain Controllers OU links.",
            BestPracticeReference = "https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/user-rights-assignment"
        };

        if (!policy.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The Group Policy settings could not be read.";
            return result;
        }

        var failures = new List<string>();
        var warnings = new List<string>();

        foreach (var (right, label) in DangerousRights)
        {
            foreach (var value in policy.FindAnywhere(PolicyHive.Machine, PolicyValue.UserRightsKey, right))
            {
                var broad = PolicyAccounts.Accounts(value).Where(PolicyAccounts.IsBroad).ToList();
                if (broad.Count > 0)
                {
                    failures.Add($"{label}: granted to {PolicyAccounts.DescribeAll(broad)} by {PolicyValues.Source(value)}");
                }
            }
        }

        foreach (var (right, label) in DomainControllerLogonRights)
        {
            var effective = policy.ForDomainControllers(PolicyHive.Machine, PolicyValue.UserRightsKey, right);
            var broad = PolicyAccounts.Accounts(effective).Where(PolicyAccounts.IsBroad).ToList();
            if (effective is not null && broad.Count > 0)
            {
                failures.Add($"{label} on domain controllers: granted to {PolicyAccounts.DescribeAll(broad)} by {PolicyValues.Source(effective)}");
            }
        }

        foreach (var value in policy.FindAnywhere(PolicyHive.Machine, PolicyValue.UserRightsKey, "setrustedcredmanaccessprivilege"))
        {
            var accounts = PolicyAccounts.Accounts(value);
            if (accounts.Count > 0)
            {
                warnings.Add($"Access Credential Manager as a trusted caller is granted to {PolicyAccounts.DescribeAll(accounts)} by {PolicyValues.Source(value)}; the right should stay empty");
            }
        }

        return result.Conclude(failures, warnings,
            "No Group Policy grants powerful privileges or domain controller logon to broad groups such as Everyone or Authenticated Users.",
            (f, w) => $"User right assignments to broad groups: {f} with powerful access, {w} with access to the credential manager.");
    }
}
