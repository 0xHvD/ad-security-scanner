using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.DomainConfiguration;

/// <summary>
/// AD-0113 – new computer and user accounts land in the default CN=Computers / CN=Users containers, where no OU-linked Group
/// Policy applies, until the containers are redirected with <c>redircmp</c> and <c>redirusr</c>.
/// </summary>
public sealed class DefaultContainersCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0113",
        Title: "New Accounts Land in Containers Without OU Policy",
        Category: "Domain Configuration",
        Description: "Checks whether the default containers for new computers and users have been redirected to organizational units.",
        Severity: CheckSeverity.Low)
    {
        CvssScore = 4.3m,
        CvssVector = "AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N",
        ExtendedDescription = "A computer that joins the domain without a prepared account is created in the CN=Computers container. Containers cannot have Group Policy linked, so the machine gets only the domain-wide policies: no hardening, no logging, no local administrator or LAPS settings that live on OUs. Machines joined by users under the MachineAccountQuota end up there. Redirecting the default containers to OUs (redircmp, redirusr) makes new objects start with the policies of a defined tier.",
        MitigationGuidance = "1. Create OUs for new, unmanaged computers and users and link a restrictive baseline policy to them.\n2. Run `redircmp <OU DN>` and `redirusr <OU DN>`.\n3. Move the objects that are still in CN=Computers and CN=Users into the right OUs and review them regularly."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var domain = await adapter.GetDomainInfoAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Redirect the default computer and user containers to OUs that carry a baseline policy.",
            TechnicalBackground = "The containers are read from the wellKnownObjects attribute of the domain object. Domain controllers and built-in accounts are not affected.",
            BestPracticeReference = "https://learn.microsoft.com/troubleshoot/windows-server/active-directory/redirect-users-computers-containers"
        };

        if (!domain.IsReadable(DomainInfoParts.DefaultContainers) || (string.IsNullOrWhiteSpace(domain.DefaultComputersContainer) && string.IsNullOrWhiteSpace(domain.DefaultUsersContainer)))
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The default containers could not be read.";
            return result;
        }

        // one container can be unreadable while the other is known: only what was read is judged
        var warnings = new List<string>();
        var unread = new List<string>();
        if (string.IsNullOrWhiteSpace(domain.DefaultComputersContainer))
        {
            unread.Add("computer");
        }

        if (string.IsNullOrWhiteSpace(domain.DefaultUsersContainer))
        {
            unread.Add("user");
        }

        if (IsDefault(domain.DefaultComputersContainer, "CN=Computers,"))
        {
            warnings.Add($"New computer accounts are created in {domain.DefaultComputersContainer}, where only domain-wide linked GPOs apply");
        }

        if (IsDefault(domain.DefaultUsersContainer, "CN=Users,"))
        {
            warnings.Add($"New user accounts are created in {domain.DefaultUsersContainer}, where only domain-wide linked GPOs apply");
        }

        return result.Conclude(Array.Empty<string>(), warnings,
            unread.Count == 0
                ? "New computers and users are created in organizational units."
                : $"The default {string.Join(" and ", unread)} container could not be read; the other one is redirected to an organizational unit.",
            (_, w) => w == 1
                ? "1 default container has not been redirected to an organizational unit."
                : $"{w} default containers have not been redirected to an organizational unit.", warningRisk: 30);
    }

    private static bool IsDefault(string? container, string prefix) =>
        container?.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) == true;
}
