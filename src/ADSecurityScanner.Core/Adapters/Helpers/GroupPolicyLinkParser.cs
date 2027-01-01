using System.Text.RegularExpressions;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Adapters.Helpers;

/// <summary>
/// Parses the gPLink attribute of a domain or OU, format [MS-GPOL]: <c>[LDAP://cn={GUID},cn=policies,...;options]</c>.
/// Options: bit 0 = link disabled, bit 1 = enforced.
/// </summary>
internal static class GroupPolicyLinkParser
{
    private static readonly Regex LinkPattern = new(
        @"\[LDAP://[^\]]*?\{(?<guid>[0-9a-fA-F\-]{36})\}[^\];]*;(?<options>\d+)\]",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    public static IReadOnlyList<GpoLink> Parse(string? gpLink)
    {
        if (string.IsNullOrWhiteSpace(gpLink))
        {
            return Array.Empty<GpoLink>();
        }

        var links = new List<GpoLink>();
        foreach (Match match in LinkPattern.Matches(gpLink))
        {
            if (!Guid.TryParse(match.Groups["guid"].Value, out var id) || !int.TryParse(match.Groups["options"].Value, out var options))
            {
                continue;
            }

            links.Add(new GpoLink(id, Enabled: (options & 1) == 0, Enforced: (options & 2) != 0));
        }

        return links;
    }
}
