using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Operations;

/// <summary>
/// AD-1205 – organizational units without the "protect from accidental deletion" entry (an explicit deny of Delete and Delete
/// Subtree for Everyone). One wrong click then removes a whole OU with its objects.
/// </summary>
public sealed class OuDeletionProtectionCheck : IHealthCheck
{
    private const string EveryoneSid = "S-1-1-0";
    private const int DisplayedOus = 25;

    public CheckDefinition Definition { get; } = new(
        Id: "AD-1205",
        Title: "Organizational Units Not Protected From Accidental Deletion",
        Category: "Operations",
        Description: "Lists organizational units that lack the deny entry for Everyone that protects them from accidental deletion.",
        Severity: CheckSeverity.Low)
    {
        CvssScore = 3.8m,
        CvssVector = "AV:N/AC:L/PR:H/UI:R/S:U/C:N/I:N/A:L",
        ExtendedDescription = "Deleting an organizational unit deletes everything below it. Active Directory offers a flag, \"Protect object from accidental deletion\", that adds a deny entry for Everyone on the OU, so that the deletion first needs a deliberate change of the permissions. It is a safeguard against mistakes and against scripts that run with administrative rights, and costs nothing to enable.",
        MitigationGuidance = "1. Enable *Protect object from accidental deletion* on the OU properties (Object tab in Active Directory Users and Computers, advanced features on), or run `Get-ADOrganizationalUnit -Filter * | Set-ADObject -ProtectedFromAccidentalDeletion $true`.\n2. Create new OUs with `New-ADOrganizationalUnit -ProtectedFromAccidentalDeletion $true` (the default).\n3. Enable the Recycle Bin (AD-1203) so that deleted objects can be restored."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var organizationalUnits = (await adapter.GetDirectoryAclsAsync(cancellationToken)).Where(a => a.Kind == DirectoryAclKind.OrganizationalUnit).ToList();
        var result = new CheckResult(Definition)
        {
            Remediation = "Enable the accidental deletion protection on every organizational unit.",
            TechnicalBackground = "An OU counts as protected when its own (non-inherited) permissions deny Everyone both Delete and Delete Subtree (in one entry or two). The Domain Controllers OU is protected by default and not part of this check.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/active-directory-domain-services"
        };

        if (organizationalUnits.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No organizational unit permissions were returned.";
            return result;
        }

        var unprotected = organizationalUnits.Where(ou => !IsProtected(ou)).OrderBy(ou => ou.DistinguishedName, StringComparer.OrdinalIgnoreCase).ToList();
        if (unprotected.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = organizationalUnits.Count == 1
                ? "The only organizational unit is protected from accidental deletion."
                : $"All {organizationalUnits.Count} organizational units are protected from accidental deletion.";
            return result;
        }

        result.AddDetails(unprotected.Select(ou => ou.DistinguishedName).ToList(), DisplayedOus);
        result.Table = new DetailTable(
            new[] { "OU", "Distinguished name", "Protected" },
            unprotected.Select(ou => (IReadOnlyList<string>)new[] { CheckHelpers.ShortDn(ou.DistinguishedName), ou.DistinguishedName, "No" }).ToList())
        {
            TranslatedColumns = new HashSet<int> { 2 }
        };
        result.Outcome = CheckOutcome.Warning;
        result.RiskScore = CheckHelpers.CvssRisk(Definition, 38) - 8;
        result.Summary = unprotected.Count == 1
            ? $"1 of {organizationalUnits.Count} organizational units can be deleted with a single operation."
            : $"{unprotected.Count} of {organizationalUnits.Count} organizational units can be deleted with a single operation.";
        return result;
    }

    /// <summary>
    /// Protected when Everyone is denied both Delete and Delete Subtree on the OU (together in one entry or in two, which is what
    /// "Protect object from accidental deletion" writes): denying only Delete leaves Delete Subtree as a way around the protection,
    /// and the other way round.
    /// </summary>
    private static bool IsProtected(DirectoryObjectAcl ou)
    {
        var denied = ou.Entries
            .Where(e => !e.IsAllow && string.Equals(e.PrincipalSid, EveryoneSid, StringComparison.OrdinalIgnoreCase))
            .Aggregate(DirectoryAccessRights.None, (rights, e) => rights | e.Rights);
        return denied.HasFlag(DirectoryAccessRights.Delete) && denied.HasFlag(DirectoryAccessRights.DeleteTree);
    }
}
