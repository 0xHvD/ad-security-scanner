namespace ADSecurityScanner.Core.Models;

/// <summary>Parts of a distinguished name. A comma inside a name is written as <c>\,</c> and does not end the part.</summary>
internal static class DistinguishedName
{
    /// <summary>The common name of the object; the whole text when it does not start with <c>CN=</c>.</summary>
    public static string CommonName(string distinguishedName)
    {
        if (!distinguishedName.StartsWith("CN=", StringComparison.OrdinalIgnoreCase))
        {
            return distinguishedName;
        }

        var end = 3;
        while (end < distinguishedName.Length && distinguishedName[end] != ',')
        {
            end += distinguishedName[end] == '\\' ? 2 : 1;
        }

        return distinguishedName[3..Math.Min(end, distinguishedName.Length)].Replace("\\,", ",");
    }

    /// <summary>The distinguished name of the container <paramref name="levels"/> above; empty when there is none.</summary>
    public static string Parent(string distinguishedName, int levels = 1)
    {
        for (var i = 0; i < distinguishedName.Length; i++)
        {
            if (distinguishedName[i] == '\\')
            {
                i++;
            }
            else if (distinguishedName[i] == ',' && --levels == 0)
            {
                return distinguishedName[(i + 1)..];
            }
        }

        return string.Empty;
    }
}
