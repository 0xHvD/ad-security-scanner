using System.Globalization;
using ADSecurityScanner.Core.History;
using ADSecurityScanner.Core.Localization;

namespace ADSecurityScanner.Core.Cli;

/// <summary>What the user chose in the start menu; <see cref="ToArguments"/> turns it into the command-line options of the same run.</summary>
public sealed record StartSelection(bool Simulate, string? Domain, string? HistoryPath, string Languages = "en")
{
    /// <summary>The options that the choice stands for, so the menu and the command line lead through the same code.</summary>
    public IReadOnlyList<string> ToArguments()
    {
        var args = new List<string>();
        if (Simulate)
        {
            args.Add("--simulate");
        }

        if (!string.IsNullOrWhiteSpace(Domain))
        {
            args.AddRange(new[] { "--domain", Domain });
        }

        if (!string.IsNullOrWhiteSpace(HistoryPath))
        {
            args.AddRange(new[] { "--history", HistoryPath });
        }

        args.AddRange(new[] { "--language", Languages });
        return args;
    }
}

/// <summary>
/// The menu that is shown when the program starts without options: start (with the choice of the domain), simulation mode, the
/// timeline over earlier runs and the languages. The options 2 to 4 are switches that can be combined; 1 starts the run. It uses the same
/// options as the command line, so nothing can be done in the menu that cannot be done with a flag.
/// </summary>
public sealed class StartMenu
{
    private readonly TextReader _input;
    private readonly TextWriter _output;
    private readonly Func<string?> _detectDomain;
    private readonly IReadOnlyList<string> _historyFolders;
    private readonly string _initialLanguage;

    private static readonly (string Code, string Name)[] LanguageNames = { ("en", "English"), ("de", "Deutsch") };

    /// <param name="input">Where the answers come from (the console input).</param>
    /// <param name="output">Where the menu is written.</param>
    /// <param name="detectDomain">Finds the default domain, see <see cref="DomainDetector.Detect"/>.</param>
    /// <param name="historyFolders">The folders searched for findings files of earlier runs, in this order (the folder the reports are written to first).</param>
    /// <param name="initialLanguage">The language that is checked at the start: the one chosen for the console.</param>
    public StartMenu(TextReader input, TextWriter output, Func<string?> detectDomain, IReadOnlyList<string> historyFolders, string initialLanguage = "en")
    {
        _initialLanguage = LanguageNames.Any(l => l.Code == initialLanguage) ? initialLanguage : "en";
        _input = input;
        _output = output;
        _detectDomain = detectDomain;
        _historyFolders = historyFolders;
    }

    /// <summary>The folders searched by default: <c>./reports</c> (where a run without <c>--output</c> writes) and the current folder.</summary>
    public static IReadOnlyList<string> DefaultHistoryFolders() => new[]
    {
        Path.Combine(Environment.CurrentDirectory, "reports"),
        Environment.CurrentDirectory
    };

    /// <summary>
    /// Shows the menu until the user starts or quits.
    /// </summary>
    /// <returns>The choice, or <c>null</c> when the user quit or the input ended.</returns>
    public StartSelection? Run()
    {
        var simulate = false;
        string? historyPath = null;
        var languages = new HashSet<string> { _initialLanguage };

        while (true)
        {
            _output.WriteLine(Loc.T("What do you want to do?"));
            _output.WriteLine($"  [1] {Loc.T("Start the assessment")}");
            _output.WriteLine($"  [2] {Loc.T("Simulation mode (demo data instead of the live directory)")}{State(simulate)}");
            _output.WriteLine($"  [3] {Loc.T("Merge earlier findings files into a timeline")}{(historyPath is null ? State(false) : $"  [{Loc.T("switched on")}: {historyPath}]")}");
            _output.WriteLine($"  [4] {Loc.T("Languages of the findings file")}  [{LanguageSummary(languages)}]");
            _output.WriteLine($"  [0] {Loc.T("Quit the program")}");
            _output.Write(Loc.T("Choice (Enter = 1): "));

            var line = _input.ReadLine();
            if (line is null)
            {
                return null;
            }

            switch (line.Trim())
            {
                case "" or "1":
                    string? domain = null;
                    if (!simulate)
                    {
                        domain = AskDomain();
                        if (domain is null)
                        {
                            return null;
                        }
                    }

                    _output.WriteLine();
                    return new StartSelection(simulate, domain is "" ? null : domain, historyPath, LanguageList(languages));
                case "2":
                    simulate = !simulate;
                    break;
                case "3":
                    historyPath = historyPath is null ? ChooseHistory() : null;
                    break;
                case "4":
                    if (!ChooseLanguages(languages))
                    {
                        return null;
                    }

                    break;
                case "0" or "q" or "quit":
                    return null;
                default:
                    _output.WriteLine(Loc.T("Please enter one of the numbers shown."));
                    break;
            }

            _output.WriteLine();
        }
    }

    /// <summary>The checked languages for <c>--language</c>; the language of the console comes first (it stays the language of the console).</summary>
    private string LanguageList(HashSet<string> languages) =>
        string.Join(',', LanguageNames.Where(l => languages.Contains(l.Code)).OrderBy(l => l.Code == _initialLanguage ? 0 : 1).Select(l => l.Code));

    private static string LanguageSummary(HashSet<string> languages) =>
        string.Join(", ", LanguageNames.Where(l => languages.Contains(l.Code)).Select(l => l.Name));

    /// <summary>
    /// The sub-menu of the languages: every entry is a check box, one findings file is written for each checked
    /// language. At least one stays checked. Returns <c>false</c> when the input ended.
    /// </summary>
    private bool ChooseLanguages(HashSet<string> languages)
    {
        while (true)
        {
            _output.WriteLine();
            _output.WriteLine(Loc.T("Languages of the findings file (one findings file per checked language):"));
            for (var i = 0; i < LanguageNames.Length; i++)
            {
                _output.WriteLine($"  [{i + 1}] [{(languages.Contains(LanguageNames[i].Code) ? "x" : " ")}] {LanguageNames[i].Name}");
            }

            _output.WriteLine($"  [0] {Loc.T("Back to the menu")}");
            _output.Write(Loc.T("Choice (Enter = back): "));
            var line = _input.ReadLine();
            if (line is null)
            {
                return false;
            }

            line = line.Trim();
            if (line is "" or "0")
            {
                _output.WriteLine();
                return true;
            }

            if (int.TryParse(line, NumberStyles.None, CultureInfo.InvariantCulture, out var number) && number >= 1 && number <= LanguageNames.Length)
            {
                var code = LanguageNames[number - 1].Code;
                if (!languages.Remove(code))
                {
                    languages.Add(code);
                }
                else if (languages.Count == 0)
                {
                    languages.Add(code);
                    _output.WriteLine(Loc.T("At least one language has to stay checked."));
                }
            }
            else
            {
                _output.WriteLine(Loc.T("Please enter one of the numbers shown."));
            }
        }
    }

    private string State(bool on) => $"  [{Loc.T(on ? "switched on" : "switched off")}]";

    /// <summary>
    /// Asks for the domain. Returns the typed name, the detected domain for Enter, an empty string when Enter is pressed and no domain
    /// could be detected (the live collector then uses the domain of the current user) or <c>null</c> when the input ended.
    /// </summary>
    private string? AskDomain()
    {
        var detected = _detectDomain();
        _output.WriteLine();
        _output.Write(string.IsNullOrWhiteSpace(detected)
            ? Loc.T("Domain to assess (Enter = the domain of the current user): ")
            : string.Format(CultureInfo.InvariantCulture, Loc.T("Domain to assess (Enter = {0}, detected): "), detected));
        var answer = _input.ReadLine();
        if (answer is null)
        {
            return null;
        }

        answer = answer.Trim();
        return answer.Length > 0 ? answer : detected ?? string.Empty;
    }

    /// <summary>
    /// Option 3: needs at least one findings file of the ad-security-scanner. They are looked for in the folders of the program; without one the user
    /// is asked for a file or a folder. Returns <c>null</c> when nothing is chosen (the option stays off).
    /// </summary>
    private string? ChooseHistory()
    {
        foreach (var folder in _historyFolders)
        {
            var count = CountFindingsFiles(folder);
            if (count > 0)
            {
                _output.WriteLine(string.Format(CultureInfo.InvariantCulture, Loc.T("Found {0} findings file(s) of earlier runs in {1}."), count, folder));
                return folder;
            }
        }

        _output.WriteLine(Loc.T("There is no findings file (*.json) of an earlier run in the folder of the findings files."));
        while (true)
        {
            _output.Write(Loc.T("Path of a findings file or of a folder with findings files (Enter = cancel): "));
            var answer = _input.ReadLine()?.Trim().Trim('"');
            if (string.IsNullOrEmpty(answer))
            {
                return null;
            }

            if (File.Exists(answer) ? IsFindingsFile(answer) : CountFindingsFiles(answer) > 0)
            {
                return answer;
            }

            _output.WriteLine(string.Format(CultureInfo.InvariantCulture, Loc.T("'{0}' is not an ad-security-scanner findings file and holds none."), answer));
        }
    }

    /// <summary>The number of the ad-security-scanner findings files in <paramref name="folder"/> (not its subfolders); 0 when the folder does not exist.</summary>
    public static int CountFindingsFiles(string folder)
    {
        try
        {
            return Directory.Exists(folder)
                ? Directory.EnumerateFiles(folder, "*" + RunHistory.FindingsSuffix, SearchOption.TopDirectoryOnly).Count(IsFindingsFile)
                : 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return 0;
        }
    }

    private static bool IsFindingsFile(string path)
    {
        try
        {
            RunSnapshot.FromFile(path);
            return true;
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }
}
