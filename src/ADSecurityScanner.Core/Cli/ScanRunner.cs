using ADSecurityScanner.Core.History;
using ADSecurityScanner.Core.Adapters;
using ADSecurityScanner.Core.Compliance;
using ADSecurityScanner.Core.Exceptions;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Localization;
using ADSecurityScanner.Core.Models;
using ADSecurityScanner.Core.Rendering;
using ADSecurityScanner.Core.Reporting;

namespace ADSecurityScanner.Core.Cli;

/// <summary>
/// The command-line front end of the ad-security-scanner. A run writes the findings JSON and, from it, the report, the technical appendix and
/// the dashboard.
/// </summary>
public sealed class ScanRunner
{
    /// <summary>Name of the executable and prefix of the files it writes.</summary>
    public const string ProgramName = "ad-security-scanner";

    /// <summary>Title of the check on the console and on the documents.</summary>
    public const string Title = "AD Security Check";

    /// <summary>Exit codes: 0 done, 1 error, 2 invalid command line, 3 done but too little could be assessed for a grade, 4 done, but <c>--fail-on</c> found open findings.</summary>
    public async Task<int> RunAsync(string[] args)
    {
        try
        {
            return await RunCoreAsync(args);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[ERROR] Unexpected failure: {ex.Message}");
            Console.Error.WriteLine(ex);
            return 1;
        }
    }

    private async Task<int> RunCoreAsync(string[] args)
    {
        if (args.Any(a => a is "--help" or "-h" or "-?"))
        {
            PrintUsage();
            return 0;
        }

        AssessmentContext context;
        try
        {
            context = AssessmentContext.FromCommandLine(args);
        }
        catch (ArgumentException ex)
        {
            Console.Error.WriteLine($"[ERROR] {ex.Message}");
            PrintUsage();
            return 2;
        }

        // the interactive start (menu) opens with the logo, before the first question
        var interactiveStart = args.Length == 0 && !Console.IsInputRedirected;
        if (interactiveStart)
        {
            // the encoding is set first: Console.Out is a new writer afterwards, a writer taken before would still use the old code page
            var unicode = StartBanner.PrepareConsole();
            StartBanner.Write(Console.Out, Title, unicode);
        }

        context = ChooseLanguage(context);
        Loc.SetProcessLanguage(context.Language);

        // without any option and with a terminal the start menu offers the same choices as the flags
        if (interactiveStart)
        {
            var selection = new StartMenu(Console.In, Console.Out, DomainDetector.Detect, context.Language ?? "en").Run();
            if (selection is null)
            {
                return 0;
            }

            context = AssessmentContext.FromCommandLine(selection.ToArguments().ToArray());
            Loc.SetProcessLanguage(context.Language);
        }

        var checks = CheckRegistry.CreateDefaultChecks();
        var adapterFactory = new ActiveDirectoryAdapterFactory();
        var engine = new AssessmentEngine(checks, adapterFactory);
        var jsonExporter = new JsonFindingsExporter();

        WriteConsoleBanner(context, checks.Count);

        if (context.Diagnostics)
        {
            Console.WriteLine("Collector diagnostics");
            Console.WriteLine("---------------------");
            foreach (var line in await ADSecurityScanner.Core.Diagnostics.CollectorDiagnostics.RunAsync(adapterFactory.Create(context)))
            {
                Console.WriteLine(line);
            }

            return 0;
        }

        // the evidence file and the output path are checked before a long (live) run, not after it
        if (!string.IsNullOrWhiteSpace(context.EvidencePath))
        {
            try
            {
                ADSecurityScanner.Core.Evidence.EvidenceFile.Load(context.EvidencePath);
            }
            catch (Exception ex) when (ex is FileNotFoundException or InvalidDataException or IOException or UnauthorizedAccessException)
            {
                Console.Error.WriteLine($"[ERROR] {ex.Message}");
                return 1;
            }
        }

        if (!string.IsNullOrWhiteSpace(context.ExceptionsPath))
        {
            try
            {
                var exceptions = RiskExceptionList.Load(context.ExceptionsPath);
                context.UseExceptions(exceptions);
                Console.WriteLine(string.Format(Loc.T("Exceptions file : {0} ({1} accepted risk(s))"), context.ExceptionsPath, exceptions.Entries.Count));
            }
            catch (Exception ex) when (ex is FileNotFoundException or InvalidDataException or IOException or UnauthorizedAccessException)
            {
                Console.Error.WriteLine($"[ERROR] {ex.Message}");
                return 1;
            }
        }

        if (!string.IsNullOrWhiteSpace(context.TrackingPath))
        {
            try
            {
                var tracking = ADSecurityScanner.Core.Tracking.FindingTracking.Load(context.TrackingPath);
                context.UseTracking(tracking);
                Console.WriteLine(string.Format(Loc.T("Tracking file   : {0} ({1} finding(s))"), context.TrackingPath, tracking.Entries.Count));
            }
            catch (Exception ex) when (ex is FileNotFoundException or InvalidDataException or IOException or UnauthorizedAccessException)
            {
                Console.Error.WriteLine($"[ERROR] {ex.Message}");
                return 1;
            }
        }

        if (context.HistoryPaths.FirstOrDefault(p => !Directory.Exists(p) && !File.Exists(p)) is { } missing)
        {
            Console.Error.WriteLine($"[ERROR] The earlier report or folder '{missing}' was not found.");
            return 1;
        }

        // one findings file per language; a single language keeps the plain file name
        List<(string Language, string JsonPath)> outputs;
        try
        {
            outputs = ReportOutput.ResolveAll(context);
            ReportOutput.EnsureNoInput(
                outputs.SelectMany(o => new[] { Path.ChangeExtension(o.JsonPath, null), IndexDocument.StemOf(o.JsonPath) }).SelectMany(stem => new[] { stem + ".json", stem + ".html" }),
                new[] { context.DataSeedPath, context.EvidencePath, context.ExceptionsPath, context.TrackingPath }.Concat(context.HistoryPaths).ToArray());
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            Console.Error.WriteLine($"[ERROR] The output path '{context.OutputPath}' cannot be used: {ex.Message}");
            return 1;
        }

        AssessmentReport report;
        var bar = ConsoleProgressBar.IsSupported ? new ConsoleProgressBar(Console.Out, Loc.T("Scanning"), ConsoleProgressBar.ConsoleIsUtf8()) : null;

        // While the progress display is drawn in place, nothing else may write to the console: the collectors report warnings on the error
        // stream during the run (for example an unreadable SACL), and a line written into the display is overwritten by its next redraw.
        // The warnings are held back and written in full as soon as the display is finished.
        var originalError = Console.Error;
        var heldBack = bar is null ? null : new StringWriter();
        if (heldBack is not null)
        {
            Console.SetError(heldBack);
        }

        var progressEnded = false;
        void EndProgress()
        {
            if (progressEnded)
            {
                return;
            }

            progressEnded = true;
            bar?.Finish();
            if (heldBack is not null)
            {
                Console.SetError(originalError);
                originalError.Write(heldBack.ToString());
                originalError.Flush();
            }
        }

        try
        {
            report = await engine.RunAsync(context, progress: bar);
            EndProgress();
        }
        catch (Exception ex) when (ex is NotSupportedException or FileNotFoundException or InvalidDataException)
        {
            EndProgress();
            Console.Error.WriteLine($"[ERROR] {ex.Message}");
            return 1;
        }
        catch (Exception ex)
        {
            EndProgress();
            Console.Error.WriteLine("[ERROR] Unexpected failure during assessment.");
            Console.Error.WriteLine(ex);
            return 1;
        }

        report.Scope = $"{Title}: {checks.Count} checks, {AuditAreaCatalog.Areas.Count} audit areas";

        // without --history the folder of the results is searched; an anonymized run has no domain name to compare
        var chosen = context.HistoryPaths.Count > 0;
        if (chosen || (context.Documents is not null && !context.Anonymize))
        {
            try
            {
                var timeline = Timeline.For(report, chosen ? context.HistoryPaths.ToArray() : new[] { Path.GetDirectoryName(Path.GetFullPath(outputs[0].JsonPath))! });
                if (timeline.HasHistory)
                {
                    report.Timeline = timeline;
                    Console.WriteLine(string.Format(Loc.T("History        : {0} earlier run(s) compared"), timeline.Runs.Count - 1));
                }

                // in the folder of the results other files are normal; the index dashboard names them
                foreach (var note in chosen ? timeline.Notes : Array.Empty<string>())
                {
                    Console.Error.WriteLine("[WARNING] " + Loc.T(note));
                }

                if (chosen && !timeline.HasHistory)
                {
                    Console.Error.WriteLine(Loc.T("[WARNING] None of the given reports can be compared with this run: there is no index dashboard."));
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                Console.Error.WriteLine($"[{(chosen ? "ERROR" : "WARNING")}] {ex.Message}");
                if (chosen)
                {
                    return 1;
                }
            }
        }

        try
        {
            // the name of the domain is part of the default file name and is known only now
            outputs = ReportOutput.ResolveAll(context, report.DomainName);
            foreach (var (language, jsonPath) in outputs)
            {
                await jsonExporter.WriteFindingsAsync(report, jsonPath, language);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"[ERROR] The findings file could not be written: {ex.Message}");
            return 1;
        }

        Console.WriteLine();
        Console.WriteLine(string.Format(Loc.T("Domain: {0}"), report.DisplayDomain));
        foreach (var (_, jsonPath) in outputs)
        {
            Console.WriteLine(string.Format(Loc.T("Findings JSON written to {0}"), jsonPath));
        }

        var documentsWritten = true;
        if (context.Documents is { } documents)
        {
            foreach (var (_, jsonPath) in outputs)
            {
                documentsWritten &= await DocumentWriter.WriteAsync(jsonPath, documents, (d, o) => new AdDashboard(d, o), Console.Out, Console.Error, Loc.T);
                if (report.Timeline is { HasHistory: true } timeline)
                {
                    documentsWritten &= await IndexDocument.WriteAsync(jsonPath, documents, timeline, Console.Out, Console.Error);
                }
            }
        }

        Console.WriteLine(string.Format(Loc.T("Total findings: {0} | Average risk: {1}"), report.TotalFindings(), report.AverageRiskScore().ToString("0.0", System.Globalization.CultureInfo.InvariantCulture)));
        Console.WriteLine(Loc.T("The files contain confidential information about your directory: store them encrypted and share them only with those who fix the findings."));
        if (context.Anonymize)
        {
            Console.WriteLine(Loc.T("Account, computer and domain names were replaced by pseudonyms (--anonymize)."));
        }

        if (context.Passive)
        {
            var skipped = report.Results.Count(r => r.Summary.StartsWith("Skipped in passive mode", StringComparison.Ordinal));
            Console.WriteLine(string.Format(Loc.T("Passive mode: {0} check(s) that need a connection to individual servers were skipped."), skipped));
        }

        Console.WriteLine(Loc.T("Thank you for using ad-security-scanner."));

        if (!documentsWritten)
        {
            return 1;
        }

        var posture = report.Posture();
        if (posture.Grade == "N/A")
        {
            Console.Error.WriteLine(string.Format(Loc.T("[WARNING] Only {0}% of the checks could be assessed: there is no grade. See the collection warnings in the findings file."), posture.Coverage));
            return 3;
        }

        if (context.FailOn is { } failOn)
        {
            var open = report.Results.Count(r => r.Definition.Severity >= failOn && DisplayStatus.Of(r) == DisplayStatus.Fail);
            if (open > 0)
            {
                Console.Error.WriteLine(string.Format(Loc.T("[WARNING] Open findings that count for --fail-on: {0}."), open));
                return 4;
            }
        }

        return 0;
    }

    /// <summary>
    /// Asks which language to use when <c>--language</c> was not given. Enter chooses English (the default); without a terminal
    /// (redirected input, scheduled task) there is no question and English is used.
    /// </summary>
    private static AssessmentContext ChooseLanguage(AssessmentContext context)
    {
        if (context.Language is not null)
        {
            return context;
        }

        if (Console.IsInputRedirected || context.Diagnostics)
        {
            return context.WithLanguage("en");
        }

        Console.WriteLine("Select the language / Sprache wählen:");
        Console.WriteLine("  [1] English (default)");
        Console.WriteLine("  [2] Deutsch");
        Console.Write("Choice / Auswahl (Enter = English): ");
        var answer = (Console.ReadLine() ?? string.Empty).Trim().ToLowerInvariant();
        Console.WriteLine();
        return context.WithLanguage(answer is "2" or "de" or "d" or "deutsch" or "german" ? "de" : "en");
    }

    private void PrintUsage()
    {
        Console.WriteLine($"{ToolInfo.Product} {ToolInfo.Version()}");
        Console.WriteLine($"{ToolInfo.AdName}: {Title}");
        Console.WriteLine();
        Console.WriteLine($"Usage: {ProgramName} [--domain <name>] [--output <findings>] [--language en|de|en,de] [--passive] [--exceptions <file.json>] [--anonymize]");
        Console.WriteLine("                      [--simulate [--data-seed <seed.json>]] [--evidence <evidence.json>] [--diagnostics]");
        Console.WriteLine("                      [--history <folder>] [--tracking <file.json>] [--customer <name>] [--author <name>] [--no-report]");
        Console.WriteLine("                      [--fail-on critical|high|medium|any]");
        Console.WriteLine("The result is a findings file (JSON) and, made from it, the dashboard (HTML and Markdown).");
        Console.WriteLine("Without any option the program shows a start menu (start with a choice of the domain, simulation mode, timeline over earlier runs, languages).");
        Console.WriteLine("  --domain       domain to assess (default: the domain of the current user)");
        Console.WriteLine("  --output       path of the findings file; its extension is replaced by .json (default: ./reports/ad-security_<domain>_<yyyyMMdd-HHmm>.json)");
        Console.WriteLine("  --language     languages of the findings file and the console: en (default), de, several as en,de or all (one findings file each); without it the program asks");
        Console.WriteLine("  --passive      read only the directory (LDAP) and SYSVOL: no remote registry, no TLS/HTTP probes, no unsigned LDAP bind, no replication RPC");
        Console.WriteLine("  --exceptions   JSON file with accepted risks that leave the posture index (see docs/EXCEPTIONS.md)");
        Console.WriteLine("  --tracking     JSON file with the status of open findings: planned fixes and risks that another control covers (see docs/TRACKING.md)");
        Console.WriteLine("  --history      folder with the findings files (*.json) of earlier runs: the findings file then contains the timeline (see docs/TIMELINE.md)");
        Console.WriteLine("  --anonymize    replace account, computer and domain names in the findings file by pseudonyms");
        Console.WriteLine("  --customer     name of the customer on the dashboard (default: the domain)");
        Console.WriteLine("  --author       author on the dashboard");
        Console.WriteLine("  --no-report    write only the findings file");
        Console.WriteLine("  --fail-on      exit code 4 when a finding of at least that severity is open (default: never; accepted risks do not count)");
        Console.WriteLine("  --simulate     use simulated data instead of the live directory (live collection needs Windows)");
        Console.WriteLine("  --data-seed    JSON file that replaces sections of the simulated data");
        Console.WriteLine("  --evidence     JSON file with evidence about processes the directory cannot show (forest recovery plan, see docs/EVIDENCE.md)");
        Console.WriteLine("  --diagnostics  print how much data each collector returns instead of running the checks");
        Console.WriteLine();
        Console.WriteLine("Exit codes: 0 done, 1 error, 2 invalid command line, 3 done, but too little could be assessed for a grade, 4 done, findings are open (--fail-on).");
    }

    private static void WriteConsoleBanner(AssessmentContext context, int checkCount)
    {
        Console.WriteLine(Loc.T("ad-security-scanner Active Directory Assessment"));
        Console.WriteLine("--------------------------------------");
        Console.WriteLine(string.Format(Loc.T("Scope          : {0} checks, {1} audit areas"), checkCount, AuditAreaCatalog.Areas.Count));

        if (!string.IsNullOrWhiteSpace(context.Domain))
        {
            Console.WriteLine(string.Format(Loc.T("Target domain : {0}"), context.Domain));
        }

        Console.WriteLine(string.Format(Loc.T("Simulation mode: {0}"), context.UseSimulation ? Loc.T("enabled") : Loc.T("disabled")));
        if (context.UseSimulation && !string.IsNullOrWhiteSpace(context.DataSeedPath))
        {
            Console.WriteLine(string.Format(Loc.T("Simulation seed: {0}"), context.DataSeedPath));
        }

        if (!string.IsNullOrWhiteSpace(context.EvidencePath))
        {
            Console.WriteLine(string.Format(Loc.T("Evidence file : {0}"), context.EvidencePath));
        }

        if (context.Passive)
        {
            Console.WriteLine(Loc.T("Passive mode  : only the directory (LDAP) and SYSVOL are read, no connection to individual servers is opened."));
        }

        Console.WriteLine();
    }
}
