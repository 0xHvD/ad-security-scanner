using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.GroupPolicy;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.DomainConfiguration;

/// <summary>
/// AD-0111 – Kerberos armoring (FAST). It needs "KDC support for claims, compound authentication and Kerberos armoring" on
/// the domain controllers and "Kerberos client support for claims, compound authentication and Kerberos armoring" on the clients.
/// </summary>
public sealed class KerberosArmoringPolicyCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0111",
        Title: "Kerberos Armoring (FAST) Not Enabled",
        Category: "Domain Configuration",
        Description: "Checks whether Group Policy enables Kerberos armoring on the KDCs and on the clients.",
        Severity: CheckSeverity.Medium);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var policy = await adapter.GetPolicySettingsAsync(cancellationToken);
        var domain = await adapter.GetDomainInfoAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Enable 'KDC support for claims, compound authentication and Kerberos armoring' (Supported) in the Domain Controllers policy and 'Kerberos client support for claims, compound authentication and Kerberos armoring' in the policy of the clients, then raise the KDC setting to 'Always provide claims' / 'Fail unarmored authentication requests' after validation.",
            TechnicalBackground = "Kerberos armoring wraps the pre-authentication exchange in a protected channel built from the computer's own ticket. It prevents offline guessing of pre-authentication data captured on the network and is a prerequisite for authentication policies that need compound identity.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/manage/how-to-configure-protected-accounts"
        };

        if (!policy.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "Group Policy settings could not be collected.";
            return result;
        }

        if (domain.HasData && domain.DomainFunctionalLevel < DomainInfo.FunctionalLevels.Windows2012)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "Kerberos armoring requires a domain functional level of Windows Server 2012 or higher.";
            return result;
        }

        var kdc = policy.ForDomainControllers(PolicyHive.Machine, PolicyKeys.KdcParameters, "EnableCbacAndArmor");
        var client = policy.ForDomain(PolicyHive.Machine, PolicyKeys.KerberosParameters, "EnableCbacAndArmor");
        var kdcLevel = policy.ForDomainControllers(PolicyHive.Machine, PolicyKeys.KdcParameters, "CbacAndArmorLevel");
        var kdcOn = PolicyValues.Number(kdc) == 1;
        var clientOn = PolicyValues.Number(client) == 1;

        var details = new List<string>
        {
            PolicyValues.Describe("KDC armoring support (EnableCbacAndArmor)", kdc),
            PolicyValues.Describe("Client armoring support (EnableCbacAndArmor)", client),
            PolicyValues.Describe("KDC armoring level (CbacAndArmorLevel)", kdcLevel)
        };
        result.AddDetails(details);

        if (kdcOn && clientOn)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "Kerberos armoring is enabled on the KDCs and on the clients.";
            return result;
        }

        result.Outcome = CheckOutcome.Warning;
        result.RiskScore = 50;
        result.Summary = !kdcOn && !clientOn
            ? "Kerberos armoring is not enabled by Group Policy."
            : $"Kerberos armoring is only enabled on the {(kdcOn ? "KDCs" : "clients")}; both sides are required.";
        return result;
    }
}
