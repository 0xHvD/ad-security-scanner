using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Support;

/// <summary>
/// How much control over a Tier 0 object a principal is expected to have.
/// </summary>
internal enum PrincipalClass
{
    /// <summary>SYSTEM, Administrators, Domain/Enterprise Admins, domain controllers and similar built-in owners of the object.</summary>
    Expected,

    /// <summary>Everyone, Authenticated Users, Domain Users and other groups that contain (almost) every account.</summary>
    Broad,

    /// <summary>Any other principal: a delegated group, a service account or a user.</summary>
    Delegated
}

/// <summary>
/// One ACL entry that grants more than it should, with a human readable reason.
/// </summary>
internal sealed record AclFinding(string ObjectName, DirectoryAclKind Kind, string Principal, PrincipalClass Class, string Reason, bool Inherited);

/// <summary>
/// Classification of principals and access rights for the ACL checks. SID values come from the Windows well-known SID list,
/// the rights-GUIDs from [MS-ADTS] 5.1.3.2.1 and the Active Directory schema.
/// </summary>
internal static class AclAnalysis
{
    public static readonly Guid ReplicationGetChanges = Guid.Parse("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2");
    public static readonly Guid ReplicationGetChangesAll = Guid.Parse("1131f6ad-9c07-11d1-f79f-00c04fc2dcd2");
    public static readonly Guid ReplicationGetChangesInFilteredSet = Guid.Parse("89e95b76-444d-4c62-991a-0facbeda640c");

    /// <summary>
    /// Schema classes (schemaIDGUID) whose objects carry no authority of their own: control over them does not lead to control
    /// over an identity. An inherit-only entry that is limited to these classes is ignored.
    /// </summary>
    private static readonly Dictionary<Guid, string> HarmlessClasses = new()
    {
        [Guid.Parse("5cb41ed0-0e4c-11d0-a286-00aa003049e2")] = "contact",
        [Guid.Parse("bf967aa8-0de6-11d0-a285-00aa003049e2")] = "printQueue",
        [Guid.Parse("bf967abb-0de6-11d0-a285-00aa003049e2")] = "volume",
        [Guid.Parse("e0fa1e8c-9b45-11d0-afdd-00c04fd930c9")] = "dnsNode"
    };

    /// <summary>Classes whose name is shown in the scope of an entry; any other class is shown by its GUID.</summary>
    private static readonly Dictionary<Guid, string> KnownClasses = new(HarmlessClasses)
    {
        [Guid.Parse("bf967aba-0de6-11d0-a285-00aa003049e2")] = "user",
        [Guid.Parse("bf967a86-0de6-11d0-a285-00aa003049e2")] = "computer",
        [Guid.Parse("bf967a9c-0de6-11d0-a285-00aa003049e2")] = "group",
        [Guid.Parse("bf967aa5-0de6-11d0-a285-00aa003049e2")] = "organizationalUnit",
        [Guid.Parse("bf967a8b-0de6-11d0-a285-00aa003049e2")] = "container",
        [Guid.Parse("4828cc14-1437-45bc-9b07-ad6f015e5f28")] = "inetOrgPerson",
        [Guid.Parse("7b8b558a-93a5-4af7-adca-c017e67f1057")] = "msDS-GroupManagedServiceAccount",
        [Guid.Parse("ce206244-5827-4a86-ba1c-1c0c386c1b64")] = "msDS-ManagedServiceAccount",
        [Guid.Parse("f30e3bc2-9ff0-11d1-b603-0000f80367c1")] = "groupPolicyContainer",
        [Guid.Parse("5df2b673-6d41-4774-b3e8-d52e8ee9ff99")] = "msDS-Device"
    };

    private static readonly HashSet<string> ExpectedSids = new(StringComparer.OrdinalIgnoreCase)
    {
        "S-1-5-18",      // SYSTEM
        "S-1-5-32-544",  // Administrators
        "S-1-5-9",       // Enterprise Domain Controllers
        "S-1-3-0",       // Creator Owner
        "S-1-5-10"       // Self
    };

    /// <summary>Domain RIDs: 500 Administrator, 512 Domain Admins, 516 Domain Controllers, 518 Schema Admins, 519 Enterprise Admins,
    /// 498 Enterprise Read-only DCs, 521 Read-only DCs, 526/527 Key Admins / Enterprise Key Admins.</summary>
    private static readonly HashSet<int> ExpectedRids = new() { 500, 512, 516, 518, 519, 498, 521, 526, 527 };

    private static readonly HashSet<string> BroadSids = new(StringComparer.OrdinalIgnoreCase)
    {
        "S-1-1-0",       // Everyone
        "S-1-5-11",      // Authenticated Users
        "S-1-5-7",       // Anonymous Logon
        "S-1-5-32-545",  // Users
        "S-1-5-32-546",  // Guests
        "S-1-5-32-554",  // Pre-Windows 2000 Compatible Access
        "S-1-5-4",       // Interactive
        "S-1-5-2"        // Network
    };

    /// <summary>513 Domain Users, 514 Domain Guests, 515 Domain Computers.</summary>
    private static readonly HashSet<int> BroadRids = new() { 513, 514, 515 };

    /// <summary>RID 520 Group Policy Creator Owners may create and modify the GPOs they own.</summary>
    private const int GroupPolicyCreatorOwnersRid = 520;

    /// <summary>RID 517 Cert Publishers is the group of the certification authorities and manages their directory objects.</summary>
    private const int CertPublishersRid = 517;

    private static readonly Dictionary<Guid, string> DangerousExtendedRights = new()
    {
        [Guid.Parse("00299570-246d-11d0-a768-00aa006e0529")] = "reset password",
        [ReplicationGetChanges] = "replicate directory changes",
        [ReplicationGetChangesAll] = "replicate directory changes (all)",
        [ReplicationGetChangesInFilteredSet] = "replicate directory changes (filtered set)"
    };

    private static readonly Dictionary<Guid, string> DangerousProperties = new()
    {
        [Guid.Parse("bf9679c0-0de6-11d0-a285-00aa003049e2")] = "write group membership (member)",
        [Guid.Parse("5b47d60f-6090-40b2-9f37-2a4de88f3063")] = "write msDS-KeyCredentialLink",
        [Guid.Parse("3f78c3e5-f79a-46bd-a0b8-9d18116ddc79")] = "write msDS-AllowedToActOnBehalfOfOtherIdentity",
        [Guid.Parse("f30e3bbe-9ff0-11d1-b603-0000f80367c1")] = "write gPLink",
        [Guid.Parse("bf967a68-0de6-11d0-a285-00aa003049e2")] = "write userAccountControl",
        [Guid.Parse("f3a64788-5306-11d1-a9c5-0000f80367c1")] = "write servicePrincipalName",
        [Guid.Parse("bf9679e1-0de6-11d0-a285-00aa003049e2")] = "write unicodePwd",
        [Guid.Parse("800d94d7-b7a1-42a1-b14d-7cae1423d07f")] = "write msDS-AllowedToDelegateTo",
        [Guid.Parse("00fbf30c-91fe-11d1-aebc-0000f80367c1")] = "write altSecurityIdentities",
        [Guid.Parse("17eb4278-d167-11d0-b002-0000f80367c1")] = "write sIDHistory",
        [Guid.Parse("28630ebb-41d5-11d1-a9c1-0000f80367c1")] = "write userPrincipalName",
        [Guid.Parse("72e39547-7b18-11d1-adef-00c04fd8d5cd")] = "write dNSHostName",
        // property sets ([MS-ADTS] 3.1.1.2.3.3): an entry that names the set grants every property in it
        [Guid.Parse("bc0ac240-79a9-11d0-9020-00c04fc2d4cf")] = "write the property set Membership (member)",
        [Guid.Parse("4c164200-20c0-11d0-a768-00aa006e0529")] = "write the property set User-Account-Restrictions (userAccountControl, msDS-AllowedToActOnBehalfOfOtherIdentity)",
        [Guid.Parse("e48d0154-bcf8-11d1-8702-00c04fb96050")] = "write the property set Public-Information (servicePrincipalName, altSecurityIdentities)"
    };

    /// <summary>Validated write "Self-Membership": lets the principal add itself to the group.</summary>
    private static readonly Guid SelfMembership = Guid.Parse("bf9679c0-0de6-11d0-a285-00aa003049e2");

    /// <summary>
    /// The SIDs that identify this domain and the forest root; a well-known RID is only expected when it belongs to one of them.
    /// Empty when the domain could not be read (the RID alone then decides).
    /// </summary>
    public static IReadOnlyCollection<string> KnownDomains(DomainInfo domain) =>
        domain.HasData
            ? new[] { domain.DomainSid, domain.ForestRootSid }.Where(s => !string.IsNullOrWhiteSpace(s)).ToArray()
            : Array.Empty<string>();

    public static PrincipalClass Classify(string sid, DirectoryAclKind? kind = null, IReadOnlyCollection<string>? knownDomains = null)
    {
        if (ExpectedSids.Contains(sid) || BroadSids.Contains(sid))
        {
            return ExpectedSids.Contains(sid) ? PrincipalClass.Expected : PrincipalClass.Broad;
        }

        if (TryGetDomainRid(sid, out var rid))
        {
            // "Domain Admins" of a foreign or stale domain is not this domain's Domain Admins
            if (knownDomains is { Count: > 0 } && !knownDomains.Contains(CheckHelpers.DomainPartOfSid(sid), StringComparer.OrdinalIgnoreCase))
            {
                return PrincipalClass.Delegated;
            }

            if (ExpectedRids.Contains(rid)
                || (rid == GroupPolicyCreatorOwnersRid && kind == DirectoryAclKind.GroupPolicyContainer)
                || (rid == CertPublishersRid && kind == DirectoryAclKind.PublicKeyInfrastructure))
            {
                return PrincipalClass.Expected;
            }

            if (BroadRids.Contains(rid))
            {
                return PrincipalClass.Broad;
            }
        }

        return PrincipalClass.Delegated;
    }

    /// <summary>
    /// Classification for file system ACLs (Group Policy Creator Owners legitimately modify SYSVOL policies).
    /// </summary>
    public static PrincipalClass ClassifyForSysvol(string sid)
    {
        var classification = Classify(sid);
        return classification == PrincipalClass.Delegated && TryGetDomainRid(sid, out var rid) && rid == GroupPolicyCreatorOwnersRid
            ? PrincipalClass.Expected
            : classification;
    }

    /// <summary>
    /// <c>true</c> for SIDs of the form S-1-5-21-a-b-c-RID; the RID is returned.
    /// </summary>
    public static bool TryGetDomainRid(string sid, out int rid)
    {
        rid = 0;
        if (!sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var index = sid.LastIndexOf('-');
        return index > 0 && int.TryParse(sid[(index + 1)..], out rid);
    }

    public static bool HasFullControl(DirectoryAccessRights rights) =>
        (rights & DirectoryAccessRights.GenericAll) == DirectoryAccessRights.GenericAll;

    /// <summary>
    /// <c>true</c> when the entry allows replicating directory data (DCSync building block).
    /// </summary>
    public static bool GrantsReplication(DirectoryAclEntry entry) =>
        entry.IsAllow
        && (HasFullControl(entry.Rights)
            || (entry.Rights.HasFlag(DirectoryAccessRights.ExtendedRight)
                && (entry.ObjectType is null
                    || entry.ObjectType == ReplicationGetChanges
                    || entry.ObjectType == ReplicationGetChangesAll
                    || entry.ObjectType == ReplicationGetChangesInFilteredSet)));

    /// <summary>
    /// Describes why the entry gives control over the object, or <c>null</c> when it only grants harmless rights.
    /// Replication rights are reported by the DCSync check and ignored here.
    /// </summary>
    public static string? DescribeControl(DirectoryAclEntry entry, bool includeChildManagement)
    {
        if (!entry.IsAllow)
        {
            return null;
        }

        var rights = entry.Rights;
        if (HasFullControl(rights))
        {
            return "full control (GenericAll)";
        }

        if (rights.HasFlag(DirectoryAccessRights.WriteDacl))
        {
            return "WriteDacl (can change the permissions)";
        }

        if (rights.HasFlag(DirectoryAccessRights.WriteOwner))
        {
            return "WriteOwner (can take ownership)";
        }

        if (rights.HasFlag(DirectoryAccessRights.WriteProperty))
        {
            if (entry.ObjectType is null)
            {
                return "write access to all properties (GenericWrite)";
            }

            if (DangerousProperties.TryGetValue(entry.ObjectType.Value, out var property))
            {
                return property;
            }
        }

        if (rights.HasFlag(DirectoryAccessRights.Self) && entry.ObjectType == SelfMembership)
        {
            return "add itself to the group (validated write on member)";
        }

        if (rights.HasFlag(DirectoryAccessRights.ExtendedRight))
        {
            if (entry.ObjectType is null)
            {
                return "all extended rights";
            }

            if (entry.ObjectType != ReplicationGetChanges && entry.ObjectType != ReplicationGetChangesAll
                && entry.ObjectType != ReplicationGetChangesInFilteredSet
                && DangerousExtendedRights.TryGetValue(entry.ObjectType.Value, out var extended))
            {
                return extended;
            }
        }

        if (includeChildManagement
            && entry.ObjectType is null
            && (rights.HasFlag(DirectoryAccessRights.CreateChild) || rights.HasFlag(DirectoryAccessRights.DeleteChild)
                || rights.HasFlag(DirectoryAccessRights.DeleteTree) || rights.HasFlag(DirectoryAccessRights.Delete)))
        {
            return "create or delete child objects of any type";
        }

        return null;
    }

    /// <summary>
    /// Collects the entries of an ACL that grant control to principals other than the expected owners, plus a finding when
    /// the owner itself is unexpected (the owner can always rewrite the ACL).
    /// </summary>
    public static IEnumerable<AclFinding> FindExcessiveControl(DirectoryObjectAcl acl, bool includeChildManagement = true, IReadOnlyCollection<string>? knownDomains = null)
    {
        var name = acl.DistinguishedName;
        if (!string.IsNullOrEmpty(acl.OwnerSid) && Classify(acl.OwnerSid, acl.Kind, knownDomains) != PrincipalClass.Expected)
        {
            yield return new AclFinding(name, acl.Kind, DisplayName(acl.OwnerName, acl.OwnerSid),
                Classify(acl.OwnerSid, acl.Kind, knownDomains), "is the owner and can therefore rewrite the ACL", false);
        }

        // a group or computer object has no descendants: an inherit-only entry on it grants nothing
        var leaf = acl.Kind is DirectoryAclKind.PrivilegedGroup or DirectoryAclKind.DomainControllerObject;
        foreach (var entry in acl.Entries)
        {
            if (leaf && entry.InheritOnly)
            {
                continue;
            }

            // inherit-only and limited to classes without authority: nothing of the object itself and no identity below it is reachable
            if (entry.InheritOnly && entry.InheritedObjectType is { } scoped && HarmlessClasses.ContainsKey(scoped))
            {
                continue;
            }

            var classification = Classify(entry.PrincipalSid, acl.Kind, knownDomains);
            if (classification == PrincipalClass.Expected)
            {
                continue;
            }

            var reason = DescribeControl(entry, includeChildManagement);
            if (reason is not null)
            {
                yield return new AclFinding(name, acl.Kind, DisplayName(entry.Principal, entry.PrincipalSid), classification, reason + DescribeScope(entry), entry.IsInherited);
            }
        }
    }

    /// <summary>
    /// Where the entry applies when it does not cover the object itself or all of its descendants: " on child objects only" or
    /// " on child objects of class user only". Empty for an entry that applies to the object and everything below it.
    /// </summary>
    public static string DescribeScope(DirectoryAclEntry entry)
    {
        if (entry.InheritedObjectType is { } scoped)
        {
            var type = KnownClasses.TryGetValue(scoped, out var known) ? known : scoped.ToString();
            return entry.InheritOnly ? $" on child objects of class {type} only" : $" (inherited by objects of class {type} only)";
        }

        return entry.InheritOnly ? " on child objects only" : string.Empty;
    }

    public static string Format(AclFinding finding) =>
        $"{ShortName(finding.ObjectName)}: {finding.Principal}{(finding.Class == PrincipalClass.Broad ? " (broad group)" : string.Empty)} {finding.Reason}{(finding.Inherited ? " [inherited]" : string.Empty)}";

    private static string ShortName(string distinguishedName) => CheckHelpers.ShortDn(distinguishedName);

    private static string DisplayName(string name, string sid) => string.IsNullOrWhiteSpace(name) ? sid : name;
}
