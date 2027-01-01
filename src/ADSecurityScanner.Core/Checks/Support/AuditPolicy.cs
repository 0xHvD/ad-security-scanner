using ADSecurityScanner.Core.Checks.GroupPolicy;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Support;

/// <summary>
/// Looks up the effective audit setting of an Advanced Audit Policy subcategory on the domain controllers.
/// </summary>
internal static class AuditPolicy
{
    public const int Success = 1;
    public const int Failure = 2;

    public const string DirectoryServiceChangesGuid = "0cce923c-69ae-11d9-bed3-505054503030";

    /// <summary>
    /// The audit setting (bit mask of <see cref="Success"/> and <see cref="Failure"/>) that applies to the domain controllers, or
    /// <c>null</c> when nothing is configured. An advanced subcategory wins; the legacy category only applies when the advanced
    /// policy is not forced by "Audit: Force audit policy subcategory settings".
    /// </summary>
    public static int? EffectiveForDomainControllers(PolicySettingsSnapshot policy, string subcategoryName, string subcategoryGuid, string legacyCategory) =>
        EffectiveFor(policy, policy.DomainControllerChain, subcategoryName, subcategoryGuid, legacyCategory);

    /// <summary>Like <see cref="EffectiveForDomainControllers"/> for the computers that the containers of <paramref name="chain"/> apply to.</summary>
    public static int? EffectiveFor(PolicySettingsSnapshot policy, IReadOnlyList<string> chain, string subcategoryName, string subcategoryGuid, string legacyCategory)
    {
        var advanced = policy.Resolve(chain, PolicyHive.Machine, PolicyValue.AdvancedAuditKey, subcategoryGuid)
                       ?? policy.Resolve(chain, PolicyHive.Machine, PolicyValue.AdvancedAuditKey, subcategoryName.ToLowerInvariant());
        if (advanced?.Value.Number is { } value)
        {
            return (int)value;
        }

        if (PolicyValues.Number(policy.Resolve(chain, PolicyHive.Machine, PolicyKeys.Lsa, "SCENoApplyLegacyAuditPolicy")) == 1)
        {
            return null;
        }

        var legacy = policy.Resolve(chain, PolicyHive.Machine, PolicyValue.LegacyAuditKey, legacyCategory);
        return legacy?.Value.Number is { } legacyValue ? (int)legacyValue : null;
    }

    public static bool LegacyOverridden(PolicySettingsSnapshot policy) =>
        PolicyValues.Number(policy.ForDomainControllers(PolicyHive.Machine, PolicyKeys.Lsa, "SCENoApplyLegacyAuditPolicy")) == 1;

    /// <summary>
    /// Directory Service Changes (event 5136 and related) audits successful changes on the domain controllers. Only the advanced
    /// subcategory counts: the legacy category "Audit directory service access" predates the subcategory and is documented as access
    /// auditing (event 4662), so it is not taken as proof that changes are logged. The result is a finding with a harmless remedy
    /// (set the subcategory), whereas accepting the legacy category could hide that no change event is written.
    /// </summary>
    public static bool DirectoryChangesAudited(PolicySettingsSnapshot policy) =>
        ((EffectiveForDomainControllers(policy, "Directory Service Changes", DirectoryServiceChangesGuid, string.Empty) ?? 0) & Success) != 0;

    /// <summary>
    /// <c>true</c> when the SACL contains an entry that logs successful changes by a broad principal, which is what generates
    /// the directory change events for the object.
    /// </summary>
    public static bool LogsChanges(DirectoryObjectAcl acl) =>
        acl.AuditEntries.Any(entry => entry.Success
            && AclAnalysis.Classify(entry.PrincipalSid) == PrincipalClass.Broad
            && (entry.Rights & (DirectoryAccessRights.WriteProperty | DirectoryAccessRights.WriteDacl | DirectoryAccessRights.WriteOwner
                                | DirectoryAccessRights.CreateChild | DirectoryAccessRights.DeleteChild | DirectoryAccessRights.Delete
                                | DirectoryAccessRights.DeleteTree)) != 0);

    public static string Describe(int setting) => setting switch
    {
        Success => "success",
        Failure => "failure",
        Success | Failure => "success and failure",
        _ => "no auditing"
    };
}
