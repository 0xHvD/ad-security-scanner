namespace ADSecurityScanner.Core.History;

/// <summary>The earlier runs that can be compared with the current one, and why other files were left out.</summary>
public sealed record HistoryLoad(IReadOnlyList<RunSnapshot> Runs, IReadOnlyList<string> Notes);

/// <summary>
/// Reads the findings files of earlier runs (<c>--history &lt;folder&gt;</c>). A file is part of the timeline when it is a findings file
/// of the ad-security-scanner, belongs to the same domain, has the same mode (live or simulation) and is older than the current run. Every
/// other file is skipped with a note; a mixed folder must never produce a wrong trend.
/// </summary>
public static class RunHistory
{
    /// <summary>Findings files end like this (see <c>ReportOutput</c>).</summary>
    public const string FindingsSuffix = ".json";

    public static HistoryLoad Load(string path, RunSnapshot current)
    {
        var notes = new List<string>();
        var runs = new List<RunSnapshot>();
        IEnumerable<string> files;
        if (Directory.Exists(path))
        {
            files = Directory.EnumerateFiles(path, "*" + FindingsSuffix, SearchOption.TopDirectoryOnly).Order(StringComparer.OrdinalIgnoreCase);
        }
        else if (File.Exists(path))
        {
            files = new[] { path };
        }
        else
        {
            throw new FileNotFoundException($"The history folder '{path}' was not found.", path);
        }

        foreach (var file in files)
        {
            var name = Path.GetFileName(file);
            RunSnapshot run;
            try
            {
                run = RunSnapshot.FromFile(file);
            }
            catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException)
            {
                notes.Add($"[History] {name}: skipped, {ex.Message}");
                continue;
            }

            if (!string.Equals(run.Domain, current.Domain, StringComparison.OrdinalIgnoreCase))
            {
                notes.Add($"[History] {name}: skipped, it belongs to the domain '{run.Domain}', not '{current.Domain}'.");
            }
            else if (run.Simulation is { } simulated && current.Simulation is { } now && simulated != now)
            {
                notes.Add($"[History] {name}: skipped, it is a {(simulated ? "simulated" : "live")} run and this one is {(now ? "simulated" : "live")}.");
            }
            else if (run.At >= current.At)
            {
                notes.Add($"[History] {name}: skipped, it is not older than this run.");
            }
            else if (runs.Any(r => r.At == run.At && r.Language is { } l && run.Language is { } other && l != other && string.Equals(r.Domain, run.Domain, StringComparison.OrdinalIgnoreCase)))
            {
                // the findings file of the same run in another language (--language en,de): not an error and not worth a note
            }
            else if (runs.Any(r => r.At == run.At))
            {
                notes.Add($"[History] {name}: skipped, another file records a run at the same time.");
            }
            else
            {
                runs.Add(run);
            }
        }

        return new HistoryLoad(runs.OrderBy(r => r.At).ToList(), notes);
    }
}
