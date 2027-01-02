using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Adapters.Helpers;

/// <summary>
/// Scans the Preferences folders of all GPOs in SYSVOL for stored passwords (cpassword).
/// </summary>
internal static class GppPasswordScanner
{
    public static GppScanResult Scan(IReadOnlyList<GpoEntry> gpos, CancellationToken cancellationToken)
    {
        var scans = gpos.Where(g => g.Path.Length > 0)
            .AsParallel().AsOrdered().WithCancellation(cancellationToken).WithDegreeOfParallelism(GpoFolderReader.ParallelFolders)
            .Select(g => GppFolderScanner.Scan(g.Path, g.Id, g.Name, cancellationToken))
            .ToList();
        var filesScanned = scans.Sum(s => s.FilesScanned);
        var unreadable = scans.Sum(s => s.Unreadable);
        return new GppScanResult
        {
            // nothing scanned while folders were unreachable: SYSVOL was not accessible, an empty result would say "clean"
            HasData = !(filesScanned == 0 && unreadable > 0),
            FilesScanned = filesScanned,
            Detail = $"{filesScanned} preference files scanned, {unreadable} unreadable.",
            Findings = scans.SelectMany(s => s.Findings).ToList()
        };
    }
}
