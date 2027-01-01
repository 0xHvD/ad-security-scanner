namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Registry hive a policy value is written to.
/// </summary>
public enum PolicyHive
{
    /// <summary>Computer configuration (HKLM).</summary>
    Machine,

    /// <summary>User configuration (HKCU).</summary>
    User
}

/// <summary>
/// One registry based policy value of a Group Policy Object, taken from the Security Options of GptTmpl.inf or from Registry.pol.
/// </summary>
public sealed record PolicyValue
{
    public PolicyHive Hive { get; init; } = PolicyHive.Machine;

    /// <summary>
    /// Pseudo registry key under which the Advanced Audit Policy (audit.csv) of a GPO is stored: the value name is the
    /// subcategory GUID (lower case, no braces) or the subcategory name without "Audit " and the number is 0 (none),
    /// 1 (success), 2 (failure) or 3 (success and failure).
    /// </summary>
    public const string AdvancedAuditKey = @"audit\advanced";

    /// <summary>
    /// Pseudo registry key for the legacy audit categories of the <c>[Event Audit]</c> section of GptTmpl.inf
    /// (value name = lower case setting name such as "auditdsaccess", number as for <see cref="AdvancedAuditKey"/>).
    /// </summary>
    public const string LegacyAuditKey = @"audit\legacy";

    /// <summary>
    /// Pseudo registry key for the user rights assignment of a security template (value name = lower case right such as
    /// "seinteractivelogonright", text = the accounts joined by '|': SIDs without the leading '*', names as written).
    /// </summary>
    public const string UserRightsKey = @"rights";

    /// <summary>
    /// Pseudo registry key for restricted groups (value name = lower case group SID or name followed by "__members" or
    /// "__memberof", text = the accounts joined by '|').
    /// </summary>
    public const string GroupMembershipKey = @"groupmembership";

    /// <summary>
    /// Pseudo registry key for the <c>[Kerberos Policy]</c> section of a security template (value name = lower case setting such as
    /// "maxticketage" in hours, "maxrenewage" in days, "maxserviceage" and "maxclockskew" in minutes, "ticketvalidateclient" 0/1).
    /// </summary>
    public const string KerberosKey = @"kerberos";

    /// <summary>
    /// Pseudo registry key for the <c>[System Access]</c> section of a security template (account policy and security options such as
    /// "minimumpasswordlength", "passwordcomplexity", "lockoutbadcount" or "lsaanonymousnamelookup"; numeric values as number, others as text).
    /// </summary>
    public const string SystemAccessKey = @"systemaccess";

    /// <summary>Registry key without hive, lower case, backslash separated (see <see cref="NormalizeKey"/>).</summary>
    public string Key { get; init; } = string.Empty;

    /// <summary>Value name, lower case.</summary>
    public string Name { get; init; } = string.Empty;

    /// <summary>
    /// A "**del.&lt;name&gt;" entry of a Registry.pol: the policy removes the value that a GPO of lower precedence set. It carries
    /// no data and makes the setting "not configured" where it wins.
    /// </summary>
    public bool Deleted { get; init; }

    /// <summary>Numeric data of a DWORD (or QWORD) value.</summary>
    public long? Number { get; init; }

    /// <summary>String data of a REG_SZ / REG_MULTI_SZ value (multi strings joined by '|').</summary>
    public string? Text { get; init; }

    /// <summary>
    /// Normalises a registry path for lookups: lower case, backslashes, no leading/trailing separators.
    /// </summary>
    public static string NormalizeKey(string key) => key.Replace('/', '\\').Trim('\\').ToLowerInvariant();
}

/// <summary>
/// The registry values set by one Group Policy Object.
/// </summary>
public sealed record GpoPolicySettings
{
    public Guid Id { get; init; }

    public string Name { get; init; } = string.Empty;

    /// <summary>False when the computer configuration of the GPO is disabled (its machine values do not apply).</summary>
    public bool ComputerConfigurationEnabled { get; init; } = true;

    /// <summary>False when the user configuration of the GPO is disabled.</summary>
    public bool UserConfigurationEnabled { get; init; } = true;

    public IReadOnlyList<PolicyValue> Values { get; init; } = Array.Empty<PolicyValue>();
}

/// <summary>
/// A link of a GPO to a domain or OU.
/// </summary>
public sealed record GpoLink(Guid GpoId, bool Enabled = true, bool Enforced = false);

/// <summary>
/// A container (domain, OU) that has GPO links.
/// </summary>
public sealed record GpoContainer
{
    public string DistinguishedName { get; init; } = string.Empty;

    /// <summary>"Block inheritance" is set (gPOptions bit 1).</summary>
    public bool BlocksInheritance { get; init; }

    /// <summary>
    /// Links in the order of the gPLink attribute (the last link has the highest precedence, i.e. link order 1 in the GPMC).
    /// </summary>
    public IReadOnlyList<GpoLink> Links { get; init; } = Array.Empty<GpoLink>();
}

/// <summary>
/// A policy value together with the GPO that sets it.
/// </summary>
public sealed record EffectivePolicyValue(PolicyValue Value, string GpoName, string Container);

/// <summary>
/// All registry based policy settings of the domain with the information needed to work out which value applies where.
/// </summary>
public sealed record PolicySettingsSnapshot
{
    /// <summary>False when the settings could not be collected; checks then report "not applicable".</summary>
    public bool HasData { get; init; }

    public string Detail { get; init; } = string.Empty;

    /// <summary>GPOs whose SYSVOL folder could not be read: a setting that is "not configured" may sit in one of them.</summary>
    public int UnreadableGpoCount { get; init; }

    /// <summary>The collection stopped at its GPO limit; the remaining GPOs are missing.</summary>
    public bool Truncated { get; init; }

    public string DomainDn { get; init; } = string.Empty;

    public string DomainControllersOuDn { get; init; } = string.Empty;

    public IReadOnlyList<GpoPolicySettings> Gpos { get; init; } = Array.Empty<GpoPolicySettings>();

    public IReadOnlyList<GpoContainer> Containers { get; init; } = Array.Empty<GpoContainer>();

    /// <summary>
    /// Effective value for the domain controllers (domain root, then the Domain Controllers OU).
    /// </summary>
    /// <summary>The containers whose policy applies to a domain controller, from the domain root down.</summary>
    public IReadOnlyList<string> DomainControllerChain => new[] { DomainDn, DomainControllersOuDn };

    /// <summary>
    /// The containers whose policy applies to a computer in <paramref name="containerDn"/>: the domain root and every OU on the way down.
    /// </summary>
    public IReadOnlyList<string> ChainTo(string containerDn)
    {
        var chain = new List<string> { DomainDn };
        if (string.IsNullOrWhiteSpace(containerDn) || string.Equals(containerDn, DomainDn, StringComparison.OrdinalIgnoreCase))
        {
            return chain;
        }

        // "OU=A,OU=B,DC=x,DC=y" -> DC=x,DC=y | OU=B,DC=x,DC=y | OU=A,OU=B,DC=x,DC=y
        var parts = containerDn.Split(',');
        var domainParts = DomainDn.Split(',').Length;
        for (var depth = parts.Length - domainParts - 1; depth >= 0; depth--)
        {
            chain.Add(string.Join(',', parts[depth..]));
        }

        return chain;
    }

    public EffectivePolicyValue? ForDomainControllers(PolicyHive hive, string key, string name) =>
        Resolve(new[] { DomainDn, DomainControllersOuDn }, hive, key, name);

    /// <summary>
    /// Effective value that every computer in the domain receives (GPOs linked to the domain root).
    /// </summary>
    public EffectivePolicyValue? ForDomain(PolicyHive hive, string key, string name) =>
        Resolve(new[] { DomainDn }, hive, key, name);

    /// <summary>
    /// Every enabled setting of the value in a GPO that is linked (enabled) anywhere, with the containers it is linked to.
    /// Use it for values that are dangerous wherever they apply, regardless of the OU structure.
    /// </summary>
    public IReadOnlyList<EffectivePolicyValue> FindAnywhere(PolicyHive hive, string key, string name)
    {
        var normalizedKey = PolicyValue.NormalizeKey(key);
        var normalizedName = name.ToLowerInvariant();
        var found = new List<EffectivePolicyValue>();
        foreach (var gpo in Gpos)
        {
            if (!IsHiveEnabled(gpo, hive))
            {
                continue;
            }

            var value = gpo.Values.LastOrDefault(v => v.Hive == hive && v.Key == normalizedKey && v.Name == normalizedName);
            if (value is null || value.Deleted)
            {
                continue;
            }

            var containers = Containers
                .Where(c => c.Links.Any(l => l.GpoId == gpo.Id && l.Enabled))
                .Select(c => c.DistinguishedName)
                .ToList();
            if (containers.Count > 0)
            {
                found.Add(new EffectivePolicyValue(value, gpo.Name, string.Join("; ", containers)));
            }
        }

        return found;
    }

    /// <summary>
    /// Works out the value that wins for a container chain ordered from the domain root down to the OU.
    /// Group Policy applies local, site, domain and OU policies in that order, later ones override earlier ones; enforced links
    /// override everything below them and "block inheritance" discards the non-enforced policies of the parents.
    /// Security filtering, WMI filters, loopback processing and site GPOs are not evaluated.
    /// </summary>
    public EffectivePolicyValue? Resolve(IReadOnlyList<string> chain, PolicyHive hive, string key, string name)
    {
        var normalizedKey = PolicyValue.NormalizeKey(key);
        var normalizedName = name.ToLowerInvariant();
        var gposById = Gpos.GroupBy(g => g.Id).ToDictionary(g => g.Key, g => g.First());

        EffectivePolicyValue? Lookup(GpoLink link, string container)
        {
            if (!link.Enabled || !gposById.TryGetValue(link.GpoId, out var gpo) || !IsHiveEnabled(gpo, hive))
            {
                return null;
            }

            var value = gpo.Values.LastOrDefault(v => v.Hive == hive && v.Key == normalizedKey && v.Name == normalizedName);
            return value is null ? null : new EffectivePolicyValue(value, gpo.Name, container);
        }

        var containers = chain
            .Select(dn => Containers.FirstOrDefault(c => string.Equals(c.DistinguishedName, dn, StringComparison.OrdinalIgnoreCase)))
            .Select((container, index) => (Container: container, Dn: chain[index]))
            .ToList();

        EffectivePolicyValue? effective = null;

        // non-enforced links, top-down; later links override earlier ones
        foreach (var (container, dn) in containers)
        {
            if (container is null)
            {
                continue;
            }

            if (container.BlocksInheritance)
            {
                effective = null;
            }

            foreach (var link in container.Links.Where(l => !l.Enforced))
            {
                effective = Lookup(link, dn) ?? effective;
            }
        }

        // enforced links, bottom-up so that the highest container wins
        for (var i = containers.Count - 1; i >= 0; i--)
        {
            var (container, dn) = containers[i];
            if (container is null)
            {
                continue;
            }

            foreach (var link in container.Links.Where(l => l.Enforced))
            {
                effective = Lookup(link, dn) ?? effective;
            }
        }

        // a winning "delete" entry leaves the setting unconfigured
        return effective is { Value.Deleted: true } ? null : effective;
    }

    private static bool IsHiveEnabled(GpoPolicySettings gpo, PolicyHive hive) =>
        hive == PolicyHive.Machine ? gpo.ComputerConfigurationEnabled : gpo.UserConfigurationEnabled;
}
