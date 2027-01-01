namespace ADSecurityScanner.Core.Compliance;

/// <summary>
/// Relates each check to the CIS Controls safeguards it provides evidence for. A safeguard is listed when the check
/// measures a configuration, population or permission that the safeguard asks an organisation to control; a check that
/// only touches the topic indirectly is left out. Checks without a counterpart simply have no entry.
/// </summary>
public static class CisControlMap
{
    private static readonly Dictionary<string, string[]> Map = new(StringComparer.OrdinalIgnoreCase)
    {
        // Account security
        ["AD-0401"] = new[] { "5.3", "5.1" },
        ["AD-0206"] = new[] { "5.2" },
        ["AD-0207"] = new[] { "5.2" },
        ["AD-0501"] = new[] { "5.2", "5.5" },
        ["AD-0208"] = new[] { "5.2", "4.1" },
        ["AD-0701"] = new[] { "6.8", "4.1" },
        ["AD-0702"] = new[] { "6.8", "4.1" },
        ["AD-0810"] = new[] { "6.8" },
        ["AD-0504"] = new[] { "4.1", "4.8", "3.10" },
        ["AD-0502"] = new[] { "5.2", "5.5" },
        ["AD-0105"] = new[] { "5.1", "6.8" },
        ["AD-0203"] = new[] { "5.2", "5.4" },
        ["AD-0204"] = new[] { "5.2" },
        ["AD-0321"] = new[] { "5.4", "5.1" },
        ["AD-1301"] = new[] { "6.8", "5.4", "3.3" },
        ["AD-0317"] = new[] { "5.1", "6.8" },
        ["AD-0703"] = new[] { "6.8", "4.1" },
        ["AD-0212"] = new[] { "5.2", "6.5" },
        ["AD-0205"] = new[] { "3.11", "4.1" },
        ["AD-0201"] = new[] { "5.2" },
        ["AD-0210"] = new[] { "3.11", "3.3" },

        // Privileged access
        ["AD-0318"] = new[] { "5.4", "6.8" },
        ["AD-0802"] = new[] { "3.3", "6.8", "5.4" },
        ["AD-0302"] = new[] { "5.4", "6.8" },
        ["AD-0704"] = new[] { "5.4", "6.8" },
        ["AD-0803"] = new[] { "3.3", "6.8" },
        ["AD-0305"] = new[] { "6.8" },
        ["AD-0306"] = new[] { "5.3", "6.2", "5.1" },
        ["AD-0804"] = new[] { "3.3", "6.8" },
        ["AD-0315"] = new[] { "5.4", "4.1" },
        ["AD-0304"] = new[] { "5.4", "6.8" },
        ["AD-0303"] = new[] { "5.4", "6.8" },
        ["AD-0801"] = new[] { "6.8", "3.3", "5.4" },
        ["AD-1105"] = new[] { "6.8", "4.1" },
        ["AD-0313"] = new[] { "5.4", "6.8", "5.2" },
        ["AD-0312"] = new[] { "5.4", "4.7" },
        ["AD-0311"] = new[] { "5.1", "6.8", "5.4" },
        ["AD-0805"] = new[] { "3.3", "6.8" },
        ["AD-0301"] = new[] { "5.4", "6.8" },
        ["AD-1103"] = new[] { "5.4", "6.8", "12.8" },
        ["AD-0308"] = new[] { "5.4", "6.8" },

        // Domain configuration
        ["AD-1106"] = new[] { "5.2", "4.7" },
        ["AD-1203"] = new[] { "11.1" },
        ["AD-0108"] = new[] { "1.2", "6.8" },
        ["AD-0107"] = new[] { "3.3", "6.8" },
        ["AD-0617"] = new[] { "8.4" },
        ["AD-0319"] = new[] { "6.8", "3.3" },
        ["AD-0113"] = new[] { "4.1" },
        ["AD-0405"] = new[] { "4.7" },
        ["AD-0106"] = new[] { "3.3", "4.1" },
        ["AD-0109"] = new[] { "4.7", "5.2" },
        ["AD-0111"] = new[] { "4.1", "3.10" },

        // Group Policy and registry-based hardening
        ["AD-0909"] = new[] { "4.1", "4.8" },
        ["AD-0618"] = new[] { "10.5", "4.1" },
        ["AD-0905"] = new[] { "3.11", "5.2" },
        ["AD-0907"] = new[] { "4.1", "2.3" },
        ["AD-0915"] = new[] { "8.2", "8.5", "8.8" },
        ["AD-0910"] = new[] { "4.1", "3.10" },
        ["AD-0908"] = new[] { "10.5", "10.1" },
        ["AD-0911"] = new[] { "3.10", "4.1" },
        ["AD-0912"] = new[] { "4.1", "5.2" },
        ["AD-0913"] = new[] { "6.8", "5.4", "4.1" },
        ["AD-0914"] = new[] { "5.4", "6.8" },
        ["AD-1101"] = new[] { "5.4", "12.8", "6.8" },
        ["AD-0901"] = new[] { "3.3", "6.8" },
        ["AD-0902"] = new[] { "5.4", "6.8" },
        ["AD-0619"] = new[] { "8.2", "8.5" },
        ["AD-1104"] = new[] { "4.1", "4.8" },
        ["AD-0903"] = new[] { "3.10", "4.1" },
        ["AD-0904"] = new[] { "3.11", "4.1" },

        // Infrastructure and protocols
        ["AD-0605"] = new[] { "4.1", "4.8" },
        ["AD-0606"] = new[] { "4.8", "4.1" },
        ["AD-0906"] = new[] { "3.3", "6.8" },
        ["AD-0613"] = new[] { "3.3", "4.1" },
        ["AD-0604"] = new[] { "3.10", "4.1" },
        ["AD-0615"] = new[] { "4.1", "3.3" },
        ["AD-0607"] = new[] { "3.10", "4.1" },
        ["AD-0629"] = new[] { "2.2", "4.1" },
        ["AD-0614"] = new[] { "4.8", "4.1" },
        ["AD-0610"] = new[] { "4.8", "4.1", "3.10" },

        // Certificate services
        ["PKI-ESC1"] = new[] { "4.1", "6.8" },
        ["PKI-ESC2"] = new[] { "4.1", "6.8" },
        ["PKI-ESC3"] = new[] { "4.1", "6.8" },
        ["PKI-ESC4"] = new[] { "4.1", "3.3", "6.8" },
        ["PKI-ESC5"] = new[] { "4.1", "3.3", "6.8" },
        ["AD-1004"] = new[] { "3.10", "4.1" },
        ["AD-1002"] = new[] { "3.10", "4.1" },
        ["AD-1003"] = new[] { "3.10", "3.11" },
        ["AD-1005"] = new[] { "4.1", "6.8" },

        // Operations
        ["AD-0402"] = new[] { "1.1", "1.2" },
        ["AD-0403"] = new[] { "1.1", "1.2" },
        ["AD-1205"] = new[] { "11.1", "4.1" },
        ["AD-0404"] = new[] { "5.1", "5.3" },
        ["AD-1201"] = new[] { "11.2", "11.3" },
        ["AD-1202"] = new[] { "11.1", "11.5" },
        ["AD-0601"] = new[] { "2.2" },
        ["AD-0630"] = new[] { "4.1" },
        ["AD-0602"] = new[] { "7.3", "7.7" },
        ["AD-0620"] = new[] { "8.2", "8.5" },
        ["AD-0916"] = new[] { "4.8" },
        ["AD-0406"] = new[] { "2.2", "7.3" },
        ["AD-0608"] = new[] { "4.8", "4.1" },

        // Change auditing, TLS endpoints, CA hosts, hybrid identity
        ["AD-0621"] = new[] { "8.2", "8.5" },
        ["AD-0622"] = new[] { "8.2", "8.5" },
        ["AD-0611"] = new[] { "3.10", "4.1" },
        ["AD-0612"] = new[] { "3.10", "4.8", "12.6" },
        ["PKI-ESC6"] = new[] { "4.1" },
        ["PKI-ESC11"] = new[] { "4.1", "3.10" },
        ["AD-1001"] = new[] { "8.2", "8.5" },
        ["PKI-ESC7"] = new[] { "6.8", "5.4" },
        ["AD-0808"] = new[] { "3.3", "6.8", "5.4" },
        ["AD-0809"] = new[] { "3.3", "6.8", "5.4" },
        ["AD-0806"] = new[] { "3.3", "6.8", "5.4" },
        ["AD-0211"] = new[] { "5.2", "5.1" },
        ["AD-0209"] = new[] { "5.2", "3.3" },
        ["AD-0307"] = new[] { "5.4", "6.8" },
        ["AD-0917"] = new[] { "3.3", "4.1" },
        ["AD-0918"] = new[] { "4.1" },
        ["AD-0919"] = new[] { "3.3", "4.1" },
        ["AD-0920"] = new[] { "4.1" },
        ["PKI-ESC8"] = new[] { "4.1", "4.8", "3.10" },
        ["AD-1006"] = new[] { "3.11", "4.1" },
        ["AD-0623"] = new[] { "4.1", "4.8" },
        ["AD-0624"] = new[] { "5.2", "4.1" },
        ["AD-0625"] = new[] { "5.4", "6.8" },
        ["AD-0626"] = new[] { "8.2", "8.5" },
        ["AD-0921"] = new[] { "4.1", "3.10", "5.4" },
        ["AD-0922"] = new[] { "4.4", "4.1" },
        ["AD-0923"] = new[] { "12.6", "8.3", "8.8" },
        ["AD-0924"] = new[] { "10.1", "10.5" },
        ["AD-0925"] = new[] { "4.1", "4.8" },
        ["AD-0926"] = new[] { "5.2", "4.1" },
        ["AD-0927"] = new[] { "5.4", "6.8" },
        ["AD-0928"] = new[] { "8.2", "8.5" },
        ["AD-0929"] = new[] { "4.1", "3.10", "5.4" },
        ["AD-0930"] = new[] { "4.4", "4.1" },
        ["AD-0931"] = new[] { "12.6", "8.3", "8.8" },
        ["AD-0932"] = new[] { "10.1", "10.5" },
        ["AD-0933"] = new[] { "4.1", "4.8", "3.11" },
        ["AD-0934"] = new[] { "5.2", "4.1" },
        ["AD-0935"] = new[] { "5.4", "6.8" },
        ["AD-0936"] = new[] { "8.2", "8.5" },
        ["AD-0110"] = new[] { "4.1", "5.4" },
        ["AD-1204"] = new[] { "11.2", "11.3" },
        ["AD-1206"] = new[] { "4.1" },
        ["AD-1209"] = new[] { "4.1" },
        ["AD-1102"] = new[] { "5.4", "6.8" },
        ["AD-0310"] = new[] { "5.4", "6.8" },
        ["AD-0609"] = new[] { "7.3", "4.1" },
        ["AD-0627"] = new[] { "7.3" },
        ["AD-0628"] = new[] { "7.3" },
        ["AD-0314"] = new[] { "5.2", "5.4" },
        ["AD-0309"] = new[] { "5.1", "5.4" },
        ["AD-0112"] = new[] { "4.1", "1.1" },
        ["AD-1207"] = new[] { "3.11", "4.1" },
        ["AD-0616"] = new[] { "4.1", "12.2" },
        ["PKI-ESC9"] = new[] { "4.1", "3.10" },
        ["PKI-ESC10"] = new[] { "4.1", "3.10" },
        ["PKI-ESC12"] = new[] { "3.11", "4.1" },
        ["PKI-ESC13"] = new[] { "4.1", "5.4" },
        ["PKI-ESC14"] = new[] { "4.1", "5.4" },
        ["PKI-ESC15"] = new[] { "4.1" },
        ["PKI-ESC16"] = new[] { "4.1", "3.10" },
        ["AD-0316"] = new[] { "5.4", "5.1" },
        ["AD-0320"] = new[] { "5.4", "6.8", "5.5" },
        ["AD-0807"] = new[] { "3.3", "6.8", "5.4" },
        ["AD-0811"] = new[] { "3.3", "6.8" },
        ["AD-1107"] = new[] { "6.8", "5.4", "4.1" },

        // Trusts
        ["AD-0101"] = new[] { "12.2", "6.8" },
        ["AD-0102"] = new[] { "6.2", "12.2" },
        ["AD-0103"] = new[] { "5.2" },
        ["AD-0104"] = new[] { "5.1", "6.8" }
    };

    /// <summary>
    /// Checks that deliberately have no CIS counterpart. Everything else must be mapped; a test enforces the split.
    /// </summary>
    public static IReadOnlySet<string> Unmapped { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        // Replication health is an availability concern of the directory itself; no safeguard asks for it.
        "AD-0603",
        // Duplicate SPNs break Kerberos authentication; they are a reliability issue, not an inventory one.
        "AD-0503",
        // Duplicate computer objects and the number of domain controllers concern reliability in the same way.
        "AD-0505",
        "AD-1208",
        // CIS v8.1 has no safeguard for the lockout policy of domain accounts (4.10 covers portable end-user devices only).
        "AD-0202"
    };

    /// <summary>Check ids with a mapping.</summary>
    public static IEnumerable<string> MappedCheckIds => Map.Keys;

    /// <summary>The safeguard ids a check is related to, in the order of relevance; empty when there is none.</summary>
    public static IReadOnlyList<string> SafeguardIds(string checkId) =>
        Map.TryGetValue(checkId, out var ids) ? ids : Array.Empty<string>();

    /// <summary>The safeguards a check is related to.</summary>
    public static IReadOnlyList<CisSafeguard> For(string checkId) =>
        SafeguardIds(checkId).Select(id => CisControlCatalog.FindSafeguard(id)!).ToList();

    /// <summary>The distinct CIS Controls (by number) a check is related to.</summary>
    public static IReadOnlyList<int> ControlNumbers(string checkId) =>
        For(checkId).Select(s => s.Control).Distinct().OrderBy(n => n).ToList();
}
