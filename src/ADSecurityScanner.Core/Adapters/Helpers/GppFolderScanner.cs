using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Adapters.Helpers;

/// <summary>
/// Scans the Preferences folders (computer and user configuration) of one GPO folder in SYSVOL for stored passwords. Plain file
/// access, so it works (and is tested) on every platform.
/// </summary>
internal static class GppFolderScanner
{
    private const long MaxFileBytes = 5_000_000;

    public sealed record Result(IReadOnlyList<GppCredentialFinding> Findings, int FilesScanned, int Unreadable);

    public static Result Scan(string root, Guid id, string name, CancellationToken cancellationToken)
    {
        var findings = new List<GppCredentialFinding>();
        var filesScanned = 0;
        var unreadable = 0;

        // an unreachable GPO folder is not an empty one: Directory.Exists is also false for "access denied" and "share not reachable"
        if (!Directory.Exists(root))
        {
            return new Result(findings, 0, 1);
        }

        foreach (var hive in new[] { "Machine", "User" })
        {
            var preferences = Path.Combine(root, hive, "Preferences");
            try
            {
                if (!Directory.Exists(preferences))
                {
                    continue;
                }

                foreach (var file in Directory.EnumerateFiles(preferences, "*.xml", SearchOption.AllDirectories))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    try
                    {
                        if (new FileInfo(file).Length > MaxFileBytes)
                        {
                            unreadable++;   // skipped, not clean
                            continue;
                        }

                        filesScanned++;
                        var relative = Path.GetRelativePath(root, file);
                        findings.AddRange(GppXmlParser.FindCredentials(File.ReadAllText(file), id, name, relative));
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                    {
                        unreadable++;
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                unreadable++;
            }
        }

        return new Result(findings, filesScanned, unreadable);
    }
}
