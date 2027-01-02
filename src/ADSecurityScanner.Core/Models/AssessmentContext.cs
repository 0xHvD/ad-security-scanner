using ADSecurityScanner.Core.Rendering;

namespace ADSecurityScanner.Core.Models;

/// <summary>
/// Holds runtime configuration for an assessment run.
/// </summary>
public sealed class AssessmentContext
{
    private AssessmentContext(string? domain, string? outputPath, bool simulate, string? dataSeedPath, bool diagnostics, string? evidencePath,
        bool passive, IReadOnlyList<string>? languages, string? exceptionsPath, bool anonymize, string? trackingPath = null, IReadOnlyList<string>? historyPaths = null)
    {
        Domain = domain;
        OutputPath = outputPath;
        UseSimulation = simulate;
        DataSeedPath = dataSeedPath;
        Diagnostics = diagnostics;
        EvidencePath = evidencePath;
        Passive = passive;
        Languages = languages ?? Array.Empty<string>();
        ExceptionsPath = exceptionsPath;
        Anonymize = anonymize;
        TrackingPath = trackingPath;
        HistoryPaths = historyPaths ?? Array.Empty<string>();
        StartedAt = DateTimeOffset.UtcNow;
    }

    public string? Domain { get; }

    public string? OutputPath { get; }

    public bool UseSimulation { get; }

    public string? DataSeedPath { get; }

    /// <summary>
    /// Print how much data every collector returned instead of running the checks (<c>--diagnostics</c>).
    /// </summary>
    public bool Diagnostics { get; }

    /// <summary>
    /// JSON file with evidence about processes the directory cannot show, for example the forest recovery plan (<c>--evidence</c>).
    /// </summary>
    public string? EvidencePath { get; }

    /// <summary>
    /// Passive mode: only read the directory (LDAP) and SYSVOL. No connection to individual servers is opened: no remote registry, no
    /// TLS or HTTP probes, no unsigned LDAP bind, no replication RPC. Checks that need such a connection are skipped.
    /// </summary>
    public bool Passive { get; }

    /// <summary>
    /// Language of the console and of the first report: <c>en</c> (default) or <c>de</c>; <c>null</c> when not chosen yet. With
    /// several report languages (<see cref="Languages"/>) it is the first of them.
    /// </summary>
    public string? Language => Languages.Count > 0 ? Languages[0] : null;

    /// <summary>
    /// The languages a report is written in, in the order given (<c>--language en,de</c>); one report and one findings file per language.
    /// Empty when not chosen yet.
    /// </summary>
    public IReadOnlyList<string> Languages { get; }

    /// <summary>JSON file with accepted risks (see docs/EXCEPTIONS.md).</summary>
    public string? ExceptionsPath { get; }

    /// <summary>Replace account, computer and domain names in the report and the JSON by pseudonyms.</summary>
    public bool Anonymize { get; }

    /// <summary>JSON file with the status of open findings: planned fixes and risks that another control covers (see docs/TRACKING.md).</summary>
    public string? TrackingPath { get; }

    /// <summary>
    /// Earlier reports, index documents or folders with them for the index dashboard (<c>--history</c>, see docs/TIMELINE.md). Empty: the folder the
    /// results are written to is searched.
    /// </summary>
    public IReadOnlyList<string> HistoryPaths { get; }

    /// <summary>
    /// What <c>--customer</c> and <c>--author</c> put on the dashboard that is written after the scan; <c>null</c> with <c>--no-report</c>: only the
    /// findings file is written.
    /// </summary>
    public DocumentOptions? Documents { get; private init; } = new();

    /// <summary><c>--fail-on</c>: open findings of at least this severity end the run with exit code 4; <c>null</c>: findings do not change it.</summary>
    public CheckSeverity? FailOn { get; private init; }

    /// <summary>The finding status of this run (empty without <c>--tracking</c>); loaded once by the program or the engine.</summary>
    public ADSecurityScanner.Core.Tracking.FindingTracking Tracking { get; private set; } = ADSecurityScanner.Core.Tracking.FindingTracking.Empty;

    /// <summary>Attaches the loaded finding status to the context.</summary>
    public void UseTracking(ADSecurityScanner.Core.Tracking.FindingTracking tracking) => Tracking = tracking;

    /// <summary>The accepted risks of this run (empty without <c>--exceptions</c>); loaded once by the program or the engine.</summary>
    public ADSecurityScanner.Core.Exceptions.RiskExceptionList Exceptions { get; private set; } = ADSecurityScanner.Core.Exceptions.RiskExceptionList.Empty;

    /// <summary>Attaches the loaded exceptions to the context.</summary>
    public void UseExceptions(ADSecurityScanner.Core.Exceptions.RiskExceptionList exceptions) => Exceptions = exceptions;

    /// <summary>The languages the report is available in.</summary>
    public static IReadOnlyList<string> SupportedLanguages { get; } = new[] { "en", "de" };

    /// <summary>A copy of the context with the language that the user chose.</summary>
    public AssessmentContext WithLanguage(string language) => WithLanguages(new[] { language });

    /// <summary>A copy of the context with the languages that the user chose (the first one is the language of the console).</summary>
    public AssessmentContext WithLanguages(IEnumerable<string> languages)
    {
        var copy = new AssessmentContext(Domain, OutputPath, UseSimulation, DataSeedPath, Diagnostics, EvidencePath, Passive, languages.Distinct().ToList(), ExceptionsPath, Anonymize, TrackingPath, HistoryPaths) { Documents = Documents, FailOn = FailOn };
        copy.UseExceptions(Exceptions);
        copy.UseTracking(Tracking);
        return copy;
    }

    public DateTimeOffset StartedAt { get; }

    /// <summary>
    /// Parses the command line. An unknown option, a stray value or an option without its value is an error: a mistyped
    /// <c>--outptu</c> must not quietly produce a report in the default place (or, worse, from the wrong data).
    /// </summary>
    /// <exception cref="ArgumentException">The command line is not valid; the message says what to correct.</exception>
    public static AssessmentContext FromCommandLine(string[] args)
    {
        string? domain = null;
        string? output = null;
        bool simulate = false;
        string? seed = null;
        bool diagnostics = false;
        string? evidence = null;
        var passive = false;
        IReadOnlyList<string>? languages = null;
        string? exceptions = null;
        var anonymize = false;
        string? tracking = null;
        var history = new List<string>();
        string? customer = null;
        string? author = null;
        var noReport = false;
        CheckSeverity? failOn = null;

        for (var i = 0; i < args.Length; i++)
        {
            var token = args[i];
            switch (token)
            {
                case "--domain":
                    domain = ReadValue(ref i);
                    break;
                case "--output":
                    output = ReadValue(ref i);
                    break;
                case "--simulate":
                    simulate = true;
                    break;
                case "--diagnostics":
                    diagnostics = true;
                    break;
                case "--data-seed":
                    seed = ReadValue(ref i);
                    break;
                case "--evidence":
                    evidence = ReadValue(ref i);
                    break;
                case "--passive":
                    passive = true;
                    break;
                case "--anonymize":
                    anonymize = true;
                    break;
                case "--exceptions":
                    exceptions = ReadValue(ref i);
                    break;
                case "--tracking":
                    tracking = ReadValue(ref i);
                    break;
                case "--history":
                    history.Add(ReadValue(ref i));
                    while (i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal))
                    {
                        history.Add(args[++i]);
                    }

                    break;
                case "--customer":
                    customer = ReadValue(ref i);
                    break;
                case "--author":
                    author = ReadValue(ref i);
                    break;
                case "--no-report":
                    noReport = true;
                    break;
                case "--fail-on":
                    failOn = ParseFailOn(ReadValue(ref i));
                    break;
                case "--language":
                case "--lang":
                    languages = ParseLanguages(ReadValue(ref i));
                    break;
                default:
                    throw new ArgumentException(token.StartsWith("--", StringComparison.Ordinal)
                        ? $"Unknown option '{token}'."
                        : $"Unexpected argument '{token}'.");
            }
        }

        if (seed is not null && !simulate)
        {
            throw new ArgumentException("--data-seed needs --simulate: without it the run would read the live domain.");
        }

        if (noReport && (customer ?? author) is not null)
        {
            throw new ArgumentException("--customer and --author stand on the dashboard and cannot be combined with --no-report.");
        }

        if (anonymize && history.Count > 0)
        {
            throw new ArgumentException("--history cannot be combined with --anonymize: an anonymized run has no domain name to compare.");
        }

        return new AssessmentContext(domain, output, simulate, seed, diagnostics, evidence, passive, languages, exceptions, anonymize, tracking, history)
        {
            Documents = noReport ? null : new DocumentOptions(customer, author),
            FailOn = failOn
        };

        static CheckSeverity ParseFailOn(string value) => value.Trim().ToLowerInvariant() switch
        {
            "critical" => CheckSeverity.Critical,
            "high" => CheckSeverity.High,
            "medium" => CheckSeverity.Medium,
            "any" => CheckSeverity.Low,
            _ => throw new ArgumentException($"Unknown value '{value}' for --fail-on. Use critical, high, medium or any.")
        };

        static IReadOnlyList<string> ParseLanguages(string value)
        {
            var tokens = value.Split(new[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Select(t => t.ToLowerInvariant())
                .ToList();
            if (tokens.Contains("all"))
            {
                return SupportedLanguages;
            }

            foreach (var token in tokens.Where(t => !SupportedLanguages.Contains(t)))
            {
                throw new ArgumentException($"Unknown language '{token}'. Use {string.Join(" or ", SupportedLanguages)}, several separated by commas, or all.");
            }

            return tokens.Count > 0 ? tokens.Distinct().ToList() : throw new ArgumentException("Option '--language' needs a value.");
        }

        string ReadValue(ref int index)
        {
            var option = args[index];
            if (index + 1 >= args.Length || args[index + 1].StartsWith("--", StringComparison.Ordinal))
            {
                throw new ArgumentException($"Option '{option}' needs a value.");
            }

            return args[++index];
        }
    }
}
