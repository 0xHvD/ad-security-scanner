using ADSecurityScanner.Core.Reporting;

namespace ADSecurityScanner.Core.Cli;

/// <summary>
/// The logo that opens the interactive start. It is drawn with Unicode box and block characters; <see cref="Write"/> switches the
/// console to UTF-8 for that. When that is not possible (redirected or very old console) a plain ASCII heading is written instead.
/// </summary>
public static class StartBanner
{
    private const int Width = 88;

    private static readonly string[] Art =
    {
        "   █████╗ ██████╗       ███████╗███████╗ ██████╗██╗   ██╗██████╗ ██╗████████╗██╗   ██╗  ",
        "  ██╔══██╗██╔══██╗      ██╔════╝██╔════╝██╔════╝██║   ██║██╔══██╗██║╚══██╔══╝╚██╗ ██╔╝  ",
        "  ███████║██║  ██║█████╗███████╗█████╗  ██║     ██║   ██║██████╔╝██║   ██║    ╚████╔╝   ",
        "  ██╔══██║██║  ██║╚════╝╚════██║██╔══╝  ██║     ██║   ██║██╔══██╗██║   ██║     ╚██╔╝    ",
        "  ██║  ██║██████╔╝      ███████║███████╗╚██████╗╚██████╔╝██║  ██║██║   ██║      ██║     ",
        "  ╚═╝  ╚═╝╚═════╝       ╚══════╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚═╝   ╚═╝      ╚═╝     ",
        "  ███████╗ ██████╗ █████╗ ███╗   ██╗███╗   ██╗███████╗██████╗                 ▄████▄    ",
        "  ██╔════╝██╔════╝██╔══██╗████╗  ██║████╗  ██║██╔════╝██╔══██╗                ██  ██    ",
        "  ███████╗██║     ███████║██╔██╗ ██║██╔██╗ ██║█████╗  ██████╔╝              ██████████  ",
        "  ╚════██║██║     ██╔══██║██║╚██╗██║██║╚██╗██║██╔══╝  ██╔══██╗              ███▀██▀███  ",
        "  ███████║╚██████╗██║  ██║██║ ╚████║██║ ╚████║███████╗██║  ██║              ████  ████  ",
        "  ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝              ▀████████▀  ",
    };

    /// <summary>
    /// Switches the console to UTF-8 so that the box and block characters arrive correctly. Call it <b>before</b> getting
    /// <see cref="Console.Out"/>: setting the encoding replaces the console writer, and a writer taken earlier keeps encoding with the old code page
    /// (the box then shows as question marks and wrong letters). Returns <c>false</c> when the banner has to be plain ASCII: the output is
    /// redirected, the encoding cannot be set, or the variable <c>ADSECSCAN_ASCII</c> is set (for a console font without the block characters).
    /// </summary>
    public static bool PrepareConsole()
    {
        if (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable("ADSECSCAN_ASCII")))
        {
            return false;
        }

        return TryUseUtf8();
    }

    /// <summary>Writes the logo, the name of the tool and the title of the check.</summary>
    /// <param name="output">Where the banner goes. For the console pass <see cref="Console.Out"/> <b>after</b> <see cref="PrepareConsole"/>.</param>
    /// <param name="title">The title of the check.</param>
    /// <param name="unicode"><c>false</c> writes the plain ASCII heading (the result of <see cref="PrepareConsole"/> for the console).</param>
    public static void Write(TextWriter output, string title, bool unicode = true)
    {
        output.WriteLine();
        if (unicode)
        {
            WriteBox(output, title);
        }
        else
        {
            WriteAscii(output, title);
        }

        output.WriteLine();
    }

    /// <summary>The banner without the logo and without any non-ASCII character (used when the console cannot show UTF-8).</summary>
    public static void WriteAscii(TextWriter output, string title)
    {
        var heading = "   " + ToolInfo.AdName + "  |  " + title + "  |  " + ToolInfo.Product + " " + ToolInfo.Version();
        output.WriteLine(heading);
        output.WriteLine("   " + new string('=', heading.Length - 3));
    }

    private static void WriteBox(TextWriter output, string title)
    {
        var bar = new string('═', Width);
        output.WriteLine("╔" + bar + "╗");
        output.WriteLine(Row(string.Empty));
        foreach (var line in Art)
        {
            output.WriteLine(Row(line));
        }

        output.WriteLine(Row(string.Empty));
        output.WriteLine(Row((ToolInfo.AdName + "  ·  " + ToolInfo.Product + " " + ToolInfo.Version() + "  ").PadLeft(Width)));
        output.WriteLine("╠" + bar + "╣");
        output.WriteLine(Row(Center("«  Hunting weak spots in Active Directory  »")));
        output.WriteLine(Row(Center("░▒▓█ Kerberoasting · ACLs · GPOs · Delegation · Trusts █▓▒░")));
        output.WriteLine("╠" + bar + "╣");
        output.WriteLine(Row(Center(title)));
        output.WriteLine("╚" + bar + "╝");
    }

    private static string Row(string text) => "║" + text.PadRight(Width) + "║";

    private static string Center(string text) => text.Length >= Width ? text : new string(' ', (Width - text.Length) / 2) + text;

    private static bool TryUseUtf8()
    {
        try
        {
            if (Console.IsOutputRedirected)
            {
                return false;
            }

            Console.OutputEncoding = System.Text.Encoding.UTF8;
            return true;
        }
        catch (Exception ex) when (ex is IOException or System.Security.SecurityException or PlatformNotSupportedException)
        {
            return false;
        }
    }
}
