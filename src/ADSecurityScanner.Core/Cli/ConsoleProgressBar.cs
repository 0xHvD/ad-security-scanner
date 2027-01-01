using System.Globalization;
using ADSecurityScanner.Core.Compliance;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Localization;

namespace ADSecurityScanner.Core.Cli;

/// <summary>
/// A progress display of two lines that is redrawn in place on a terminal: the bar with the share of finished checks and, below it, the
/// check that runs now and the audit area (Prüfgebiet) it belongs to. Reports arrive on the thread of the engine, so nothing is
/// marshalled through the thread pool and the display never draws out of order. <see cref="IsSupported"/> tells whether the output is a
/// terminal; for any other writer (for example in tests) the lines are simply appended.
/// </summary>
public sealed class ConsoleProgressBar : IProgress<AssessmentProgress>
{
    private const int BarWidth = 30;

    private readonly TextWriter _output;
    private readonly string _label;
    private readonly bool _unicode;
    private bool _useCursor;
    private int _top;
    private bool _open;

    public ConsoleProgressBar(TextWriter output, string label, bool unicode)
    {
        _output = output;
        _label = label;
        _unicode = unicode;
        _useCursor = ReferenceEquals(output, Console.Out);
    }

    /// <summary>True when the console output is not redirected, so lines can be rewritten in place.</summary>
    public static bool IsSupported => !Console.IsOutputRedirected;

    /// <summary>True when the console writes UTF-8 (the block characters are shown correctly).</summary>
    public static bool ConsoleIsUtf8()
    {
        try
        {
            return Console.OutputEncoding.CodePage == 65001;
        }
        catch (Exception ex) when (ex is IOException or PlatformNotSupportedException)
        {
            return false;
        }
    }

    public void Report(AssessmentProgress value)
    {
        var bar = Render(value);
        var activity = RenderActivity(value);
        if (_useCursor)
        {
            try
            {
                DrawInPlace(bar, activity);
                return;
            }
            catch (Exception ex) when (ex is IOException or ArgumentOutOfRangeException or PlatformNotSupportedException)
            {
                // a console that cannot move the cursor: from here on the lines are appended
                _useCursor = false;
                _open = false;
            }
        }

        _output.WriteLine(bar);
        _output.WriteLine(activity);
        _output.Flush();
    }

    private void DrawInPlace(string bar, string activity)
    {
        var width = Math.Max(Console.WindowWidth - 1, 20);
        if (_open)
        {
            Console.SetCursorPosition(0, _top);
        }

        _output.Write(Fit(bar, width));
        _output.WriteLine();
        _output.Write(Fit(activity, width));
        _output.Flush();
        _top = Console.CursorTop - 1;
        _open = true;
    }

    /// <summary>Ends the display so that later output starts on a new line; safe to call more than once.</summary>
    public void Finish()
    {
        if (_open)
        {
            _output.WriteLine();
            _output.Flush();
            _open = false;
        }
    }

    /// <summary>The bar, for example <c>[*] Scanning  [██████░░░░]  60%  (52/86)</c>.</summary>
    public string Render(AssessmentProgress value)
    {
        var total = Math.Max(value.Total, 1);
        var completed = Math.Clamp(value.Completed, 0, total);
        var filled = completed * BarWidth / total;
        var bar = new string(_unicode ? '█' : '#', filled) + new string(_unicode ? '░' : '-', BarWidth - filled);
        var percent = completed * 100 / total;
        return string.Format(CultureInfo.InvariantCulture, "[*] {0}  [{1}] {2,3}%  ({3}/{4})", _label, bar, percent, completed, total);
    }

    /// <summary>The line below the bar: the audit area and the check that runs now, or that the run is finished.</summary>
    public static string RenderActivity(AssessmentProgress value)
    {
        if (string.IsNullOrEmpty(value.CurrentCheckId))
        {
            return "    " + Loc.T("Finished");
        }

        var area = value.Area is { } a ? $"{a.Id} {(Loc.IsGerman ? a.Title.De : a.Title.En)}" : Loc.T("no audit area");
        return $"    {Loc.T("Audit area")}: {area}  |  {Loc.T("Check")} {value.CurrentCheckId}";
    }

    /// <summary>Cuts or pads a line to exactly <paramref name="width"/> characters so that it also wipes the longer text of the last draw.</summary>
    private static string Fit(string line, int width) => line.Length > width ? line[..width] : line.PadRight(width);
}
