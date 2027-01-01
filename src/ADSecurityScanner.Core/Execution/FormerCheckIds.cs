using System.Text.RegularExpressions;

namespace ADSecurityScanner.Core.Execution;

/// <summary>
/// Ids that checks had before: the certificate service checks before they were named by technique, and every other check before the ids were numbered by
/// audit area (AD-0312 is number 12 of PG03). Findings files, exceptions and tracking files of earlier versions still contain them, and the risk packs
/// keep them as their own numbers.
/// </summary>
public static class FormerCheckIds
{
    private static readonly IReadOnlyDictionary<string, string[]> Successors = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase)
    {
        ["CP-AD-061"] = new[] { "PKI-ESC1", "PKI-ESC2", "PKI-ESC3" },
        ["AE010"] = new[] { "PKI-ESC4", "PKI-ESC5" },
        ["CP-AD-123"] = new[] { "PKI-ESC6", "PKI-ESC11" },
        ["CP-AD-124"] = new[] { "PKI-ESC7" },
        ["CP-AD-125"] = new[] { "PKI-ESC8" }
    };

    /// <summary>The former id of every check that was numbered by audit area. A number is never given to another check.</summary>
    private static readonly IReadOnlyDictionary<string, string> Renumbered = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["PC-TRUST-001"] = "AD-0101",
        ["PC-TRUST-002"] = "AD-0102",
        ["PC-TRUST-003"] = "AD-0103",
        ["PC-TRUST-004"] = "AD-0104",
        ["CP-AD-083"] = "AD-0105",
        ["PC-ANON-001"] = "AD-0106",
        ["CP-AD-073"] = "AD-0107",
        ["CP-AD-071"] = "AD-0108",
        ["PC-KRB-003"] = "AD-0109",
        ["PC-KRB-101"] = "AD-0110",
        ["PC-KRB-005"] = "AD-0111",
        ["PC-DOM-101"] = "AD-0112",
        ["CP-AD-115"] = "AD-0113",
        ["PC-ACC-006"] = "AD-0201",
        ["PC-ACC-008"] = "AD-0202",
        ["CP-AD-087"] = "AD-0203",
        ["PC-PWD-101"] = "AD-0204",
        ["PC-ACC-004"] = "AD-0205",
        ["ACC002"] = "AD-0206",
        ["ACC003"] = "AD-0207",
        ["AE002"] = "AD-0208",
        ["CP-AD-130"] = "AD-0209",
        ["PC-PTC-002"] = "AD-0210",
        ["CP-AD-129"] = "AD-0211",
        ["CP-AD-120"] = "AD-0212",
        ["PA001"] = "AD-0301",
        ["AE099"] = "AD-0302",
        ["CP-AD-079"] = "AD-0303",
        ["CP-AD-074"] = "AD-0304",
        ["CP-AD-055"] = "AD-0305",
        ["CP-AD-056"] = "AD-0306",
        ["CP-AD-131"] = "AD-0307",
        ["PC-PA-006"] = "AD-0308",
        ["PC-PA-102"] = "AD-0309",
        ["PC-PA-104"] = "AD-0310",
        ["CP-AD-117"] = "AD-0311",
        ["CP-AD-113"] = "AD-0312",
        ["CP-AD-111"] = "AD-0313",
        ["PC-PA-101"] = "AD-0314",
        ["CP-AD-063"] = "AD-0315",
        ["CP-AD-070"] = "AD-0316",
        ["CP-AD-112"] = "AD-0317",
        ["AE006"] = "AD-0318",
        ["CP-AD-114"] = "AD-0319",
        ["CP-AD-077"] = "AD-0320",
        ["PC-PA-105"] = "AD-0321",
        ["ACC001"] = "AD-0401",
        ["CP-AD-109"] = "AD-0402",
        ["CP-AD-110"] = "AD-0403",
        ["CP-AD-122"] = "AD-0404",
        ["PC-ACC-007"] = "AD-0405",
        ["PC-OPS-008"] = "AD-0406",
        ["AE001"] = "AD-0501",
        ["CP-AD-057"] = "AD-0502",
        ["PC-OPS-006"] = "AD-0503",
        ["AE093"] = "AD-0504",
        ["PC-OPS-002"] = "AD-0601",
        ["PC-OPS-003"] = "AD-0602",
        ["DC001"] = "AD-0603",
        ["INF001"] = "AD-0604",
        ["AE008"] = "AD-0605",
        ["AE092"] = "AD-0606",
        ["PC-INF-003"] = "AD-0607",
        ["PC-PTC-001"] = "AD-0608",
        ["PC-NLG-101"] = "AD-0609",
        ["VA003"] = "AD-0610",
        ["AE097"] = "AD-0611",
        ["PC-ADCS-002"] = "AD-0612",
        ["CP-AD-089"] = "AD-0613",
        ["PC-INF-004"] = "AD-0614",
        ["PC-INF-002"] = "AD-0615",
        ["PC-DNS-101"] = "AD-0616",
        ["CP-AD-076"] = "AD-0617",
        ["CP-AD-068"] = "AD-0618",
        ["PC-GPO-003"] = "AD-0619",
        ["PC-OPS-005"] = "AD-0620",
        ["CP-AD-059"] = "AD-0621",
        ["CP-AD-075"] = "AD-0622",
        ["PC-GPB-101"] = "AD-0623",
        ["PC-GPB-102"] = "AD-0624",
        ["PC-GPB-103"] = "AD-0625",
        ["PC-GPB-104"] = "AD-0626",
        ["AE003"] = "AD-0701",
        ["AE004"] = "AD-0702",
        ["CP-AD-116"] = "AD-0703",
        ["CP-AD-053"] = "AD-0704",
        ["CP-AD-081"] = "AD-0801",
        ["AE009"] = "AD-0802",
        ["CP-AD-054"] = "AD-0803",
        ["CP-AD-062"] = "AD-0804",
        ["CP-AD-118"] = "AD-0805",
        ["CP-AD-128"] = "AD-0806",
        ["CP-AD-078"] = "AD-0807",
        ["CP-AD-126"] = "AD-0808",
        ["CP-AD-127"] = "AD-0809",
        ["AE005"] = "AD-0810",
        ["PC-GPO-001"] = "AD-0901",
        ["PC-GPO-002"] = "AD-0902",
        ["PC-GPO-005"] = "AD-0903",
        ["PC-GPO-006"] = "AD-0904",
        ["CP-AD-069"] = "AD-0905",
        ["CP-AD-086"] = "AD-0906",
        ["CP-AD-085"] = "AD-0907",
        ["CP-AD-103"] = "AD-0908",
        ["CP-AD-067"] = "AD-0909",
        ["CP-AD-102"] = "AD-0910",
        ["CP-AD-104"] = "AD-0911",
        ["CP-AD-105"] = "AD-0912",
        ["CP-AD-106"] = "AD-0913",
        ["CP-AD-107"] = "AD-0914",
        ["CP-AD-101"] = "AD-0915",
        ["PC-OPS-007"] = "AD-0916",
        ["CP-AD-132"] = "AD-0917",
        ["CP-AD-133"] = "AD-0918",
        ["CP-AD-134"] = "AD-0919",
        ["CP-AD-135"] = "AD-0920",
        ["PC-GPB-201"] = "AD-0921",
        ["PC-GPB-202"] = "AD-0922",
        ["PC-GPB-203"] = "AD-0923",
        ["PC-GPB-204"] = "AD-0924",
        ["PC-GPB-205"] = "AD-0925",
        ["PC-GPB-206"] = "AD-0926",
        ["PC-GPB-207"] = "AD-0927",
        ["PC-GPB-208"] = "AD-0928",
        ["PC-GPB-301"] = "AD-0929",
        ["PC-GPB-302"] = "AD-0930",
        ["PC-GPB-303"] = "AD-0931",
        ["PC-GPB-304"] = "AD-0932",
        ["PC-GPB-305"] = "AD-0933",
        ["PC-GPB-306"] = "AD-0934",
        ["PC-GPB-307"] = "AD-0935",
        ["PC-GPB-308"] = "AD-0936",
        ["PKI-DETECT"] = "AD-1001",
        ["PKI-HASH"] = "AD-1002",
        ["PKI-KEYLENGTH"] = "AD-1003",
        ["CP-AD-121"] = "AD-1004",
        ["PC-ADCS-001"] = "AD-1005",
        ["CP-AD-084"] = "AD-1006",
        ["CP-AD-108"] = "AD-1101",
        ["PC-PA-103"] = "AD-1102",
        ["PC-PA-005"] = "AD-1103",
        ["PC-GPO-004"] = "AD-1104",
        ["CP-AD-082"] = "AD-1105",
        ["AE007"] = "AD-1106",
        ["PC-OPS-001"] = "AD-1201",
        ["CP-AD-080"] = "AD-1202",
        ["CP-AD-051"] = "AD-1203",
        ["PC-DOM-102"] = "AD-1204",
        ["CP-AD-119"] = "AD-1205",
        ["PC-OPS-102"] = "AD-1206",
        ["PC-OPS-101"] = "AD-1207",
        ["PC-PATH-001"] = "AD-1301"
    };

    private static readonly IReadOnlyDictionary<string, string> FormerIds = Renumbered.ToDictionary(p => p.Value, p => p.Key, StringComparer.OrdinalIgnoreCase);

    private static readonly Regex RenumberedId = new(@"(?<![A-Za-z0-9-])(" + string.Join("|", Renumbered.Keys) + ")(?![A-Za-z0-9])", RegexOptions.CultureInvariant);

    /// <summary>A text of the risk packs with the current ids of the checks it refers to.</summary>
    public static string InText(string text) => RenumberedId.Replace(text, m => Renumbered[m.Value]);

    /// <summary>The id a check had before the ids were numbered by audit area; <c>null</c> when it had none.</summary>
    public static string? FormerOf(string id) => FormerIds.GetValueOrDefault(id);

    /// <summary>The current id of a check that was only renamed. A check that was split keeps its former id: its result says nothing about the single parts.</summary>
    public static string Current(string id) => Renumbered.TryGetValue(id, out var renumbered) ? renumbered : Successors.TryGetValue(id, out var now) && now.Length == 1 ? now[0] : id;

    /// <summary>The ids that replace a former id, joined for a message; <c>null</c> when the id was never used or is current.</summary>
    public static string? ReplacedBy(string id) => Renumbered.TryGetValue(id, out var renumbered) ? renumbered : Successors.TryGetValue(id, out var now) ? string.Join(", ", now) : null;
}
