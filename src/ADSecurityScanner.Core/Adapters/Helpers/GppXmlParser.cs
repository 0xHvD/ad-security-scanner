using System.Xml;
using System.Xml.Linq;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Adapters.Helpers;

/// <summary>
/// Finds Group Policy Preferences items with a stored password. Preference files such as Groups.xml, Services.xml,
/// ScheduledTasks.xml, DataSources.xml, Drives.xml or Printers.xml keep it in a <c>cpassword</c> attribute of the
/// <c>Properties</c> element (the AES key is public, see [MS-GPPREF] 2.2.1.1.4).
/// </summary>
internal static class GppXmlParser
{
    private static readonly XmlReaderSettings SafeSettings = new()
    {
        // SYSVOL files can be written by many people: never resolve DTDs or external entities
        DtdProcessing = DtdProcessing.Prohibit,
        XmlResolver = null,
        MaxCharactersInDocument = 20_000_000
    };

    /// <summary>Loads a preference file without resolving DTDs or external entities; <c>null</c> when it is not well-formed XML.</summary>
    internal static XDocument? LoadSafe(string xml)
    {
        try
        {
            using var reader = XmlReader.Create(new StringReader(xml), SafeSettings);
            return XDocument.Load(reader);
        }
        catch (XmlException)
        {
            return null;
        }
    }

    public static IReadOnlyList<GppCredentialFinding> FindCredentials(string xml, Guid gpoId, string gpoName, string relativeFile)
    {
        var document = LoadSafe(xml);
        if (document is null)
        {
            return Array.Empty<GppCredentialFinding>();
        }

        var findings = new List<GppCredentialFinding>();
        foreach (var element in document.Descendants())
        {
            var password = element.Attributes().FirstOrDefault(a => a.Name.LocalName.Equals("cpassword", StringComparison.OrdinalIgnoreCase));
            if (password is null || string.IsNullOrWhiteSpace(password.Value))
            {
                continue;
            }

            var item = element.Parent ?? element;
            findings.Add(new GppCredentialFinding
            {
                GpoId = gpoId,
                GpoName = gpoName,
                File = relativeFile,
                ItemType = item.Name.LocalName,
                ItemName = Attribute(item, "name") ?? Attribute(element, "name") ?? string.Empty,
                UserName = Attribute(element, "userName") ?? Attribute(element, "runAs")
                           ?? Attribute(element, "accountName") ?? Attribute(element, "newName") ?? string.Empty
            });
        }

        return findings;
    }

    internal static string? Attribute(XElement element, string name) =>
        element.Attributes().FirstOrDefault(a => a.Name.LocalName.Equals(name, StringComparison.OrdinalIgnoreCase))?.Value is { Length: > 0 } value
            ? value
            : null;
}
