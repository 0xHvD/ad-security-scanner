using System.Text.Json.Nodes;

namespace ADSecurityScanner.Core.Rendering;

/// <summary>
/// Shows every attack path as a finding of its own. The findings file holds one result per check; the dashboard replaces the result of the path check by one
/// entry per path (<c>AD-1301.1</c> ...) and counts them as findings everywhere.
/// </summary>
internal static class PathFindings
{
    /// <summary>The document with one item per path; the same document when the check is no open finding.</summary>
    public static FindingsModel Split(FindingsModel document, string checkId)
    {
        var root = JsonNode.Parse(document.Source)!.AsObject();
        var items = root["items"]!.AsArray();
        var check = items.FirstOrDefault(i => (string?)i?["id"] == checkId);
        if (check is null || (string?)check["displayStatus"] != DisplayStatusFail || check["check"]?["data"]?["attackPaths"] is not JsonArray { Count: > 0 } paths
            || paths.Any(p => p?["title"] is null))
        {
            return document;
        }

        // only the first item keeps the data of the check: the graph and the paths are read from there
        var ids = new List<string>();
        var at = items.IndexOf(check);
        items.RemoveAt(at);
        var data = check["check"]!["data"];
        check["check"]!["data"] = new JsonObject();   // not copied with every item: the time would grow with the square of the paths
        for (var n = 0; n < paths.Count; n++)
        {
            var item = check.DeepClone().AsObject();
            ids.Add($"{checkId}.{n + 1}");
            item["id"] = ids[n];
            foreach (var text in new[] { "title", "summary", "recommendation" })
            {
                item[text] = paths[n]![text]!.DeepClone();
            }

            item["check"]!["riskAndImpact"] = (string?)paths[n]!["risk"];
            item["check"]!["mitigationGuidance"] = (string?)paths[n]!["mitigation"];
            item["check"]!["affectedCount"] = 1;
            if (n == 0)
            {
                item["check"]!["data"] = data;
            }

            items.Insert(at + n, item);
        }

        var more = paths.Count - 1;
        Add(root["rating"]!["counts"]!, more, "total", "fail");
        Add(root["rating"]!["failBySeverity"]!, more, ((string)check["severity"]!).ToLowerInvariant());
        foreach (var area in root["areas"]!.AsArray().Where(a => Replace(a!["itemIds"], checkId, ids)))
        {
            Replace(area!["openItemIds"], checkId, ids);
            Add(area["counts"]!, more, "total", "fail");
        }

        foreach (var package in root["actionPlan"]!["phases"]!.AsArray().SelectMany(p => p!["packages"]!.AsArray()).Where(p => Replace(p!["itemIds"], checkId, ids)))
        {
            Add(package!, more, "fail");
        }

        return new FindingsModel(root.ToJsonString());
    }

    private const string DisplayStatusFail = Reporting.DisplayStatus.Fail;

    private static void Add(JsonNode counts, int more, params string[] names)
    {
        foreach (var name in names)
        {
            counts[name] = (int)counts[name]! + more;
        }
    }

    private static bool Replace(JsonNode? list, string id, IReadOnlyList<string> ids)
    {
        if (list is not JsonArray array || array.FirstOrDefault(x => (string?)x == id) is not { } found)
        {
            return false;
        }

        var at = array.IndexOf(found);
        array.RemoveAt(at);
        for (var n = 0; n < ids.Count; n++)
        {
            array.Insert(at + n, ids[n]);
        }

        return true;
    }
}
