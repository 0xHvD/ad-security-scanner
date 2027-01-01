namespace ADSecurityScanner.Core.Models;

/// <summary>
/// The computers that are members of the groups a GPO is filtered to (security filtering). A GPO applies to a computer only if the computer
/// holds the right "Apply group policy" directly or through a group; the membership is resolved on the server, nested groups included.
/// </summary>
public sealed record GpoFilterMembership
{
    /// <summary>False when the membership could not be collected; a GPO that is filtered to a group is then "conditional".</summary>
    public bool HasData { get; init; }

    public string Detail { get; init; } = string.Empty;

    /// <summary>Group SID → distinguished names of the computers that belong to the group.</summary>
    public IReadOnlyDictionary<string, IReadOnlyList<string>> ComputersByGroup { get; init; } = new Dictionary<string, IReadOnlyList<string>>();
}

/// <summary>Whether a GPO that is linked on the way to a computer reaches it.</summary>
public enum GpoReach
{
    /// <summary>The GPO is applied.</summary>
    Applies,

    /// <summary>The GPO is applied if a condition holds that the assessment cannot evaluate (WMI filter, group membership not collected).</summary>
    Conditional,

    /// <summary>The GPO is linked on the way but does not reach the computer; <see cref="AppliedGpo.Reason"/> says why.</summary>
    NotApplied
}

/// <summary>One GPO on the policy path of a group of computers.</summary>
public sealed record AppliedGpo
{
    public Guid GpoId { get; init; }

    public string Name { get; init; } = string.Empty;

    /// <summary>The container (domain, OU) the GPO is linked to.</summary>
    public string LinkedAt { get; init; } = string.Empty;

    public bool Enforced { get; init; }

    public GpoReach Reach { get; init; }

    /// <summary>Precedence among the GPOs that apply: 1 wins. 0 for a GPO that does not apply.</summary>
    public int Precedence { get; init; }

    /// <summary>Why a GPO does not apply, or what makes it conditional.</summary>
    public string Reason { get; init; } = string.Empty;
}

/// <summary>A gap in the policy coverage of a group of computers.</summary>
public sealed record CoverageGap(string Code, GpoIssueLevel Level, string Text);

/// <summary>
/// Computers that receive the same GPOs: same container, same kind (domain controller, member server, Windows 11 and so on), same result of
/// the security filtering.
/// </summary>
public sealed record SystemGroup
{
    public string ContainerDn { get; init; } = string.Empty;

    /// <summary>"Berlin/Clients", or "Domain Controllers"; the distinguished name is in <see cref="ContainerDn"/>.</summary>
    public string Label { get; init; } = string.Empty;

    /// <summary>"Domain controllers", "Member servers", "Windows 11 computers" or "Other computers".</summary>
    public string Kind { get; init; } = string.Empty;

    public IReadOnlyList<string> Computers { get; init; } = Array.Empty<string>();

    /// <summary>The container is not an OU (CN=Computers): no policy can be linked to it.</summary>
    public bool DefaultContainer { get; init; }

    /// <summary>An OU on the path blocks the inheritance of policies.</summary>
    public bool InheritanceBlocked { get; init; }

    /// <summary>The GPOs in the order of their precedence (1 wins), those that do not apply last.</summary>
    public IReadOnlyList<AppliedGpo> Gpos { get; init; } = Array.Empty<AppliedGpo>();

    public IReadOnlyList<CoverageGap> Gaps { get; init; } = Array.Empty<CoverageGap>();

    /// <summary>The baseline used to measure the coverage (empty when no baseline exists for the kind).</summary>
    public string Baseline { get; init; } = string.Empty;

    /// <summary>Baseline settings that a GPO that applies configures.</summary>
    public int BaselineConfigured { get; init; }

    /// <summary>Baseline settings that were assessed for this kind of computer.</summary>
    public int BaselineTotal { get; init; }

    public IEnumerable<AppliedGpo> Applying => Gpos.Where(g => g.Reach != GpoReach.NotApplied);
}

/// <summary>What one GPO reaches.</summary>
public sealed record GpoReachRow
{
    public Guid GpoId { get; init; }

    public string Name { get; init; } = string.Empty;

    public IReadOnlyList<string> LinkedTargets { get; init; } = Array.Empty<string>();

    /// <summary>Computers the GPO applies to (conditional ones included).</summary>
    public int Reached { get; init; }

    /// <summary>Computers below a link of the GPO that it does not reach (filtered, blocked, computer configuration off).</summary>
    public int NotReached { get; init; }

    public int Conditional { get; init; }

    public int EnabledLinks { get; init; }
}

/// <summary>Which GPOs reach which computers, and where policy is missing.</summary>
public sealed record GpoCoverage
{
    /// <summary>False when the links of the GPOs could not be read; nothing can then be said about the coverage.</summary>
    public bool HasData { get; init; }

    public string Detail { get; init; } = string.Empty;

    /// <summary>Enabled computer accounts that were assessed.</summary>
    public int ComputersAssessed { get; init; }

    /// <summary>Enabled computer accounts that are not systems (never authenticated, no operating system) and were left out.</summary>
    public IReadOnlyList<string> IgnoredAccounts { get; init; } = Array.Empty<string>();

    public IReadOnlyList<SystemGroup> Groups { get; init; } = Array.Empty<SystemGroup>();

    public IReadOnlyList<GpoReachRow> Gpos { get; init; } = Array.Empty<GpoReachRow>();

    /// <summary>The membership of the security filter groups was available.</summary>
    public bool FilterMembershipKnown { get; init; }

    public int ComputersWithGaps => Groups.Where(g => g.Gaps.Count > 0).Sum(g => g.Computers.Count);
}
