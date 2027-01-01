namespace ADSecurityScanner.Core.History;

/// <summary>The earlier runs that can be compared with the current one, and why other files were left out.</summary>
public sealed record HistoryLoad(IReadOnlyList<RunSnapshot> Runs, IReadOnlyList<string> Notes);

/// <summary>
/// Reads the documents of earlier runs: findings files, dashboards and index documents, or folders with them. A run is part of the timeline
/// when it belongs to the same domain, has the same mode (live or simulation) and is older than the current run. Every other one is skipped
/// with a note; a mixed folder must never produce a wrong trend.
/// </summary>
public static class RunHistory
{
    public static HistoryLoad Load(string path, RunSnapshot current) => Load(new[] { path }, current);

    /// <exception cref="FileNotFoundException">One of the paths does not exist.</exception>
    public static HistoryLoad Load(IEnumerable<string> paths, RunSnapshot current)
    {
        var notes = new List<string>();
        var runs = new List<RunSnapshot>();
        foreach (var file in paths.SelectMany(FilesOf).DistinctBy(Path.GetFullPath))
        {
            var name = Path.GetFileName(file);
            try
            {
                foreach (var run in RunFile.Read(file))
                {
                    if (WhyNot(run, current, runs) is { } reason)
                    {
                        notes.Add($"[History] {name}: skipped, {reason}");
                    }
                    else if (!runs.Any(r => r.At == run.At))
                    {
                        runs.Add(run);
                    }
                }
            }
            catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException)
            {
                notes.Add($"[History] {name}: skipped, {ex.Message}");
            }
        }

        return new HistoryLoad(runs.OrderBy(r => r.At).ToList(), notes.Distinct().ToList());
    }

    private static IEnumerable<string> FilesOf(string path) =>
        Directory.Exists(path) ? RunFile.In(path)
        : File.Exists(path) ? new[] { path }
        : throw new FileNotFoundException($"The earlier report or folder '{path}' was not found.", path);

    /// <summary>
    /// Why a run is not part of the timeline, or <c>null</c>. The same run from another document (another language, its page, an index document) is no
    /// reason for a note.
    /// </summary>
    private static string? WhyNot(RunSnapshot run, RunSnapshot current, IReadOnlyList<RunSnapshot> runs)
    {
        if (!string.Equals(run.Domain, current.Domain, StringComparison.OrdinalIgnoreCase))
        {
            return $"it belongs to the domain '{run.Domain}', not '{current.Domain}'.";
        }

        if (run.Simulation is { } simulated && current.Simulation is { } now && simulated != now)
        {
            return $"it is a {(simulated ? "simulated" : "live")} run and this one is {(now ? "simulated" : "live")}.";
        }

        if (run.At >= current.At)
        {
            return "it is not older than this run.";
        }

        return runs.FirstOrDefault(r => r.At == run.At) is { } same && !Results(same).SetEquals(Results(run)) ? "another file records a run at the same time." : null;
    }

    private static HashSet<(string, Models.CheckOutcome)> Results(RunSnapshot run) => run.Findings.Select(f => (f.Id, f.Outcome)).ToHashSet();
}
