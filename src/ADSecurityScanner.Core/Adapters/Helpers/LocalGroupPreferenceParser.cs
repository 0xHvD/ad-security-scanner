using System.Xml.Linq;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Adapters.Helpers;

/// <summary>
/// Reads the local group assignments of a Group Policy Preferences Groups.xml document.
/// </summary>
internal static class LocalGroupPreferenceParser
{
    /// <summary>
    /// Local group assignments of a Groups.xml document; items that are switched off in the preference (<c>disabled="1"</c>) do not apply.
    /// </summary>
    internal static IReadOnlyCollection<LocalGroupPolicyAction> Parse(XDocument xmlDoc, AdministrativeTier tier)
    {
        var actions = new List<LocalGroupPolicyAction>();

        // Parse <Group> elements
        foreach (var groupElement in xmlDoc.Descendants("Group"))
        {
            var disabled = groupElement.Attribute("disabled")?.Value;
            if (disabled is "1" || string.Equals(disabled, "true", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var props = groupElement.Element("Properties");
            if (props == null)
            {
                continue;
            }

            var action = props.Attribute("action")?.Value;
            var groupName = CanonicalLocalGroupName(props.Attribute("groupSid")?.Value, props.Attribute("groupName")?.Value ?? props.Attribute("name")?.Value);

            if (string.IsNullOrWhiteSpace(groupName))
            {
                continue;
            }

            // Delete (D) removes the group itself: it grants nothing
            if (string.Equals(action, "D", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            // Only members that are added count; a member entry with action REMOVE takes the account out of the group
            var members = props.Elements("Members")
                .SelectMany(m => m.Elements("Member"))
                .Where(m => !string.Equals(m.Attribute("action")?.Value, "REMOVE", StringComparison.OrdinalIgnoreCase))
                .Select(m => WellKnownGroup.EnglishName(m.Attribute("sid")?.Value ?? string.Empty, m.Attribute("name")?.Value ?? string.Empty))
                .Where(n => !string.IsNullOrWhiteSpace(n))
                .ToArray();

            if (members.Length == 0)
            {
                continue;
            }

            // Determine action type
            var actionType = action?.ToUpperInvariant() switch
            {
                "R" => LocalGroupActionType.Replace,
                "U" => LocalGroupActionType.Add,
                "C" => LocalGroupActionType.Add,  // Create
                _ => LocalGroupActionType.Add
            };

            actions.Add(new LocalGroupPolicyAction(
                groupName,
                actionType,
                members,
                tier,
                Scope: null));
        }

        return actions;
    }

    /// <summary>
    /// Built-in groups are stored as <c>Administrators (built-in)</c> (localized in other languages) together with their well-known
    /// SID; the SID decides, the suffix is dropped.
    /// </summary>
    internal static string? CanonicalLocalGroupName(string? groupSid, string? groupName)
    {
        switch (groupSid?.Trim())
        {
            case "S-1-5-32-544": return "Administrators";
            case "S-1-5-32-555": return "Remote Desktop Users";
            case "S-1-5-32-547": return "Power Users";
            case "S-1-5-32-551": return "Backup Operators";
            case "S-1-5-32-580": return "Remote Management Users";
        }

        var name = groupName?.Trim();
        const string suffix = " (built-in)";
        return name is not null && name.EndsWith(suffix, StringComparison.OrdinalIgnoreCase) ? name[..^suffix.Length].TrimEnd() : name;
    }
}
