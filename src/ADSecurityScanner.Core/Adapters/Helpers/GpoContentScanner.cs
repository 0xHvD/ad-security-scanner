using System.Text;
using System.Text.RegularExpressions;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Adapters.Helpers;

/// <summary>
/// Reads one GPO folder in SYSVOL for what the GPO delivers (scripts, scheduled tasks, copied files) and for its state (version, empty,
/// replication leftovers). Plain file access plus a delegate for the file ACLs, so it works (and is tested) on every platform.
/// </summary>
internal static class GpoContentScanner
{
    private const long MaxFileBytes = 5_000_000;
    private const long MaxScriptBytes = 512_000;
    private const int MaxMorphed = 50;

    private static readonly string[] ScriptExtensions = { ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".wsf", ".kix", ".psm1" };

    public sealed record FolderResult(GpoFolderInfo Folder, IReadOnlyList<GpoContentItem> Items, IReadOnlyList<string> Morphed, int FilesScanned);

    /// <summary>Where a path lives, seen from the GPO folder <paramref name="gpoPath"/>.</summary>
    public static (GpoPathLocation Location, string Server) Classify(string? path, string gpoPath)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return (GpoPathLocation.Unresolved, string.Empty);
        }

        var value = path.Trim().Trim('"');
        if (value.StartsWith(gpoPath.TrimEnd('\\', '/'), StringComparison.OrdinalIgnoreCase))
        {
            return (GpoPathLocation.GpoFolder, string.Empty);
        }

        if (value.StartsWith(@"\\", StringComparison.Ordinal))
        {
            var parts = value.TrimStart('\\').Split('\\', StringSplitOptions.RemoveEmptyEntries);
            var server = parts.Length > 0 ? parts[0] : string.Empty;
            var share = parts.Length > 1 ? parts[1] : string.Empty;
            return share.Equals("SYSVOL", StringComparison.OrdinalIgnoreCase) || share.Equals("NETLOGON", StringComparison.OrdinalIgnoreCase)
                ? (GpoPathLocation.Sysvol, server)
                : (GpoPathLocation.Share, server);
        }

        // a drive path, %variable% or a bare command (resolved on the computer that applies the policy)
        return (GpoPathLocation.Local, string.Empty);
    }

    public static FolderResult ScanFolder(
        string gpoPath, string policiesRoot, Guid id, string name, long adVersion,
        Func<string, FileSystemAclInfo?> readAcl, bool readShareAcls, CancellationToken cancellationToken)
    {
        if (!Directory.Exists(gpoPath))
        {
            // a missing folder is only "missing" when SYSVOL itself can be reached
            var unreadable = !Directory.Exists(policiesRoot);
            return new FolderResult(
                new GpoFolderInfo { Id = id, Name = name, AdVersion = adVersion, FolderExists = false, Unreadable = unreadable },
                Array.Empty<GpoContentItem>(), Array.Empty<string>(), 0);
        }

        var items = new List<GpoContentItem>();
        var filesScanned = 0;
        long? sysvolVersion = null;
        var hasSettings = false;
        var morphed = new List<string>();

        try
        {
            var gptIni = Path.Combine(gpoPath, "GPT.INI");
            if (File.Exists(gptIni))
            {
                var versionLine = File.ReadLines(gptIni).FirstOrDefault(l => l.TrimStart().StartsWith("Version=", StringComparison.OrdinalIgnoreCase));
                if (versionLine is not null && long.TryParse(versionLine[(versionLine.IndexOf('=') + 1)..].Trim(), out var parsed))
                {
                    sysvolVersion = parsed;
                }
            }

            // one pass over the folder: every further one costs the same round trips to the file server again
            foreach (var entry in new DirectoryInfo(gpoPath).EnumerateFileSystemInfos("*", SearchOption.AllDirectories))
            {
                hasSettings |= entry is FileInfo && !entry.Name.Equals("GPT.INI", StringComparison.OrdinalIgnoreCase);
                if (morphed.Count < MaxMorphed && entry.Name.Contains("NtFrs", StringComparison.OrdinalIgnoreCase))
                {
                    morphed.Add($"{name}: {Path.GetRelativePath(gpoPath, entry.FullName)}");
                }
            }

            var aclCache = new Dictionary<string, FileSystemAclInfo?>(StringComparer.OrdinalIgnoreCase);
            foreach (var hive in new[] { "Machine", "User" })
            {
                cancellationToken.ThrowIfCancellationRequested();

                foreach (var iniName in new[] { "scripts.ini", "psscripts.ini" })
                {
                    var ini = Path.Combine(gpoPath, hive, "Scripts", iniName);
                    if (TryRead(ini, out var text))
                    {
                        filesScanned++;
                        foreach (var script in GpoPreferenceParsers.ParseScriptsIni(text))
                        {
                            items.Add(ScriptItem(script, gpoPath, hive, id, name, Path.GetRelativePath(gpoPath, ini)));
                        }
                    }
                }

                var tasks = Path.Combine(gpoPath, hive, "Preferences", "ScheduledTasks", "ScheduledTasks.xml");
                if (TryRead(tasks, out var tasksXml))
                {
                    filesScanned++;
                    foreach (var task in GpoPreferenceParsers.ParseScheduledTasks(tasksXml))
                    {
                        var arguments = PasswordHintDetector.MaskCommandLine(task.Arguments, out var leaked);
                        var (location, server) = Classify(task.Command, gpoPath);
                        items.Add(new GpoContentItem
                        {
                            GpoId = id, GpoName = name, Kind = GpoContentKind.ScheduledTask, Source = Path.GetRelativePath(gpoPath, tasks),
                            Name = task.Name, Path = task.Command, Arguments = arguments, RunAs = task.RunAs, Location = location, Server = server,
                            CredentialHints = leaked ? new[] { "the task arguments contain a password" } : Array.Empty<string>()
                        });
                    }
                }

                var files = Path.Combine(gpoPath, hive, "Preferences", "Files", "Files.xml");
                if (TryRead(files, out var filesXml))
                {
                    filesScanned++;
                    foreach (var copy in GpoPreferenceParsers.ParseFileCopies(filesXml))
                    {
                        var (location, server) = Classify(copy.FromPath, gpoPath);
                        items.Add(new GpoContentItem
                        {
                            GpoId = id, GpoName = name, Kind = GpoContentKind.FileCopy, Source = Path.GetRelativePath(gpoPath, files),
                            Name = copy.Name, Path = copy.FromPath, Location = location, Server = server
                        });
                    }
                }
            }

            // what each item points to: who may change it, and whether a script of the GPO carries a password
            for (var i = 0; i < items.Count; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var item = items[i];
                FileSystemAclInfo? acl = null;
                var hints = item.CredentialHints.ToList();

                if (item.Location is GpoPathLocation.GpoFolder or GpoPathLocation.Sysvol || (item.Location == GpoPathLocation.Share && readShareAcls))
                {
                    if (!aclCache.TryGetValue(item.Path, out acl))
                    {
                        aclCache[item.Path] = acl = readAcl(item.Path);
                    }
                }

                if (item.Location == GpoPathLocation.GpoFolder && item.Kind is not GpoContentKind.ScheduledTask
                    && ScriptExtensions.Contains(Path.GetExtension(item.Path), StringComparer.OrdinalIgnoreCase))
                {
                    try
                    {
                        var info = new FileInfo(item.Path);
                        if (info.Exists && info.Length <= MaxScriptBytes)
                        {
                            filesScanned++;
                            hints.AddRange(PasswordHintDetector.InScript(File.ReadAllText(item.Path)).Select(h => $"{Path.GetFileName(item.Path)}, {h}"));
                        }
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                    {
                        // the script is not readable: nothing can be said about its content
                    }
                }

                items[i] = item with { Acl = acl, CredentialHints = hints };
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new FolderResult(
                new GpoFolderInfo { Id = id, Name = name, AdVersion = adVersion, FolderExists = true, Unreadable = true },
                items, morphed, filesScanned);
        }

        return new FolderResult(
            new GpoFolderInfo { Id = id, Name = name, AdVersion = adVersion, SysvolVersion = sysvolVersion, FolderExists = true, HasSettings = hasSettings },
            items, morphed, filesScanned);
    }

    /// <summary>The GUID-named folders of SYSVOL\Policies that no group policy container in Active Directory points to.</summary>
    public static IReadOnlyList<string> FindOrphanedFolders(string policiesRoot, ISet<Guid> knownIds)
    {
        try
        {
            if (!Directory.Exists(policiesRoot))
            {
                return Array.Empty<string>();
            }

            return Directory.EnumerateDirectories(policiesRoot)
                .Select(Path.GetFileName)
                .OfType<string>()
                .Where(n => Guid.TryParse(n, out var id) && !knownIds.Contains(id))
                .OrderBy(n => n, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return Array.Empty<string>();
        }
    }

    private static GpoContentItem ScriptItem(GpoScriptEntry script, string gpoPath, string hive, Guid id, string name, string source)
    {
        var kind = script.Section.ToLowerInvariant() switch
        {
            "startup" => GpoContentKind.StartupScript,
            "shutdown" => GpoContentKind.ShutdownScript,
            "logon" => GpoContentKind.LogonScript,
            _ => GpoContentKind.LogoffScript
        };

        // a name without a path lives in the folder of the script type inside the GPO
        var command = script.CmdLine.Trim().Trim('"');
        var rooted = command.StartsWith(@"\\", StringComparison.Ordinal) || Regex.IsMatch(command, @"^[A-Za-z]:[\\/]") || command.StartsWith('%');
        var path = rooted ? command : Path.Combine(gpoPath, hive, "Scripts", script.Section, command);
        var (location, server) = Classify(path, gpoPath);
        var arguments = PasswordHintDetector.MaskCommandLine(script.Parameters, out var leaked);
        return new GpoContentItem
        {
            GpoId = id, GpoName = name, Kind = kind, Source = source, Path = path, Arguments = arguments, Location = location, Server = server,
            CredentialHints = leaked ? new[] { "the script parameters contain a password" } : Array.Empty<string>()
        };
    }

    private static bool TryRead(string path, out string text)
    {
        text = string.Empty;
        try
        {
            if (!File.Exists(path) || new FileInfo(path).Length > MaxFileBytes)
            {
                return false;
            }

            // scripts.ini is usually UTF-16 with a byte order mark; ReadAllText detects it
            text = File.ReadAllText(path, Encoding.UTF8);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }
}
