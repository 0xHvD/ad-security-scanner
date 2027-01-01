using System.Xml.Linq;

namespace ADSecurityScanner.Core.Adapters.Helpers;

/// <summary>An entry of scripts.ini or psscripts.ini.</summary>
internal sealed record GpoScriptEntry(string Section, string CmdLine, string Parameters);

/// <summary>A task of ScheduledTasks.xml.</summary>
internal sealed record GpoTaskEntry(string Name, string RunAs, string Command, string Arguments);

/// <summary>A file copied by Files.xml.</summary>
internal sealed record GpoFileCopyEntry(string Name, string FromPath, string TargetPath);

/// <summary>
/// Parsers for the files of a GPO folder that name something to run or to copy: the logon, logoff, startup and shutdown scripts and the
/// scheduled tasks and file copies of the Group Policy Preferences. Plain text and XML, so they work (and are tested) on every platform.
/// </summary>
internal static class GpoPreferenceParsers
{
    /// <summary>
    /// Reads scripts.ini / psscripts.ini: sections <c>[Startup]</c>, <c>[Shutdown]</c>, <c>[Logon]</c>, <c>[Logoff]</c> with the keys
    /// <c>0CmdLine</c> and <c>0Parameters</c> (one number per script).
    /// </summary>
    public static IReadOnlyList<GpoScriptEntry> ParseScriptsIni(string text)
    {
        var entries = new List<GpoScriptEntry>();
        string? section = null;
        var commands = new SortedDictionary<int, (string Cmd, string Parameters)>();

        void Flush()
        {
            if (section is not null)
            {
                entries.AddRange(commands.Values.Where(c => c.Cmd.Length > 0).Select(c => new GpoScriptEntry(section, c.Cmd, c.Parameters)));
            }

            commands.Clear();
        }

        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim().TrimStart('﻿');
            if (line.Length == 0 || line.StartsWith(';'))
            {
                continue;
            }

            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                Flush();
                section = line[1..^1].Trim();
                continue;
            }

            var equals = line.IndexOf('=');
            if (section is null || equals <= 0)
            {
                continue;
            }

            var key = line[..equals].Trim();
            var value = line[(equals + 1)..].Trim();
            var digits = new string(key.TakeWhile(char.IsDigit).ToArray());
            if (digits.Length == 0 || !int.TryParse(digits, out var index))
            {
                continue;
            }

            commands.TryGetValue(index, out var current);
            var field = key[digits.Length..];
            if (field.Equals("CmdLine", StringComparison.OrdinalIgnoreCase))
            {
                commands[index] = (value, current.Parameters ?? string.Empty);
            }
            else if (field.Equals("Parameters", StringComparison.OrdinalIgnoreCase))
            {
                commands[index] = (current.Cmd ?? string.Empty, value);
            }
        }

        Flush();
        return entries;
    }

    /// <summary>
    /// Reads ScheduledTasks.xml: <c>TaskV2</c> and <c>ImmediateTaskV2</c> (the action is in <c>Task/Actions/Exec</c>) and the older
    /// <c>Task</c> / <c>ImmediateTask</c> (<c>appName</c> and <c>args</c> attributes).
    /// </summary>
    public static IReadOnlyList<GpoTaskEntry> ParseScheduledTasks(string xml)
    {
        var document = GppXmlParser.LoadSafe(xml);
        if (document is null)
        {
            return Array.Empty<GpoTaskEntry>();
        }

        var tasks = new List<GpoTaskEntry>();
        foreach (var element in document.Descendants().Where(e => e.Name.LocalName is "TaskV2" or "ImmediateTaskV2" or "Task" or "ImmediateTask"))
        {
            var properties = element.Elements().FirstOrDefault(e => e.Name.LocalName == "Properties");
            if (properties is null)
            {
                continue;
            }

            var name = GppXmlParser.Attribute(element, "name") ?? string.Empty;
            var runAs = GppXmlParser.Attribute(properties, "runAs")
                        ?? properties.Descendants().FirstOrDefault(e => e.Name.LocalName == "UserId")?.Value
                        ?? string.Empty;

            var exec = properties.Descendants().Where(e => e.Name.LocalName == "Exec").ToList();
            if (exec.Count > 0)
            {
                foreach (var action in exec)
                {
                    tasks.Add(new GpoTaskEntry(name, runAs,
                        action.Elements().FirstOrDefault(e => e.Name.LocalName == "Command")?.Value.Trim() ?? string.Empty,
                        action.Elements().FirstOrDefault(e => e.Name.LocalName == "Arguments")?.Value.Trim() ?? string.Empty));
                }
            }
            else
            {
                var command = GppXmlParser.Attribute(properties, "appName");
                if (command is not null)
                {
                    tasks.Add(new GpoTaskEntry(name, runAs, command, GppXmlParser.Attribute(properties, "args") ?? string.Empty));
                }
            }
        }

        return tasks;
    }

    /// <summary>Reads Files.xml: the source and the target of every file that the preference copies.</summary>
    public static IReadOnlyList<GpoFileCopyEntry> ParseFileCopies(string xml)
    {
        var document = GppXmlParser.LoadSafe(xml);
        if (document is null)
        {
            return Array.Empty<GpoFileCopyEntry>();
        }

        var copies = new List<GpoFileCopyEntry>();
        foreach (var element in document.Descendants().Where(e => e.Name.LocalName == "File"))
        {
            var properties = element.Elements().FirstOrDefault(e => e.Name.LocalName == "Properties");
            var from = properties is null ? null : GppXmlParser.Attribute(properties, "fromPath");
            if (from is null)
            {
                continue;
            }

            copies.Add(new GpoFileCopyEntry(GppXmlParser.Attribute(element, "name") ?? string.Empty, from,
                GppXmlParser.Attribute(properties!, "targetPath") ?? string.Empty));
        }

        return copies;
    }
}
