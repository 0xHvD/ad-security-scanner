using System.Text.RegularExpressions;

namespace ADSecurityScanner.Core.Adapters.Helpers;

/// <summary>
/// Recognises text that carries a password: the description of an account ("Initial password: Welcome1"), a command line
/// (<c>-p Secret</c>, <c>/pass:Secret</c>, <c>net use X: \\srv\share Secret /user:u</c>) or a script (<c>$password = "..."</c>). The
/// detector is conservative: it needs an assignment or a switch followed by a value, so a sentence such as "password never expires" is
/// not a hit. It reports that and where a password sits, never the password itself.
/// </summary>
internal static class PasswordHintDetector
{
    private static readonly TimeSpan MatchTimeout = TimeSpan.FromMilliseconds(250);

    private const string Words = "pass(?:word|wd|wort|phrase)?|pwd|pw|kennwort|secret|credential";

    // "password: Welcome1", "pwd = abc123", "Passwort ist Sommer2024"
    private static readonly Regex Assignment = new(
        $@"\b(?:{Words})\b\s*(?:[:=]|\bis\b|\bist\b)\s*(?:""(?<value>[^""]{{4,}})""|'(?<value>[^']{{4,}})'|[""']?(?<value>[^\s""',;]{{4,}}))",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeout);

    // "-Password Secret", "/pass:Secret", "--password=Secret"
    private static readonly Regex Switch = new(
        @"(?<=^|\s)(?:--?|/)(?:pw|pwd|pass|passwd|password|passwort|kennwort|secret)(?:[:=]|\s+)(?<value>(?!-|/)[^\s""']{3,}|""[^""]{3,}""|'[^']{3,}')",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeout);

    // "-p Secret": the one-letter switch is often a port or a path, so the value must look like a word, not like a number or a path
    private static readonly Regex ShortSwitch = new(
        @"(?<=^|\s)(?:--?|/)p(?:[:=]|\s+)(?<value>(?=[^\s""']*[A-Za-z])(?![^\s""']*[\\/])(?!-)[^\s""']{3,})",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeout);

    // "net use Z: \\srv\share Secret /user:corp\svc"
    private static readonly Regex NetUse = new(
        @"\bnet(?:\.exe)?\s+use\s+(?:\S+\s+)?\\\\\S+\s+(?<value>(?!/)\S{3,})\s+/user:",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeout);

    /// <summary>The same with the password behind the user: <c>net use Z: \\server\share /user:name password</c>.</summary>
    private static readonly Regex NetUseAfterUser = new(
        @"\bnet(?:\.exe)?\s+use\s[^\r\n]*?/user:\S+\s+(?:\\\\\S+\s+)?(?<value>(?![/\\<>&|]|\d>|[A-Za-z]:(?:\s|$))\S{3,})",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeout);

    private const int MaxCommandLine = 32767;

    // PowerShell: ConvertTo-SecureString "Secret" -AsPlainText
    private static readonly Regex SecureString = new(
        @"ConvertTo-SecureString\b(?=.*\s-AsP)(?:\s+-(?:String|AsP\w*|Force))*\s+[""'](?<value>[^""']{3,})[""']",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeout);

    // variable assignments in scripts: $password = "x", set pwd=x, sPassword = "x", .Password = "x"
    private const string VariableName = @"\w*(?:password|passwd|passwort|kennwort|pwd|secret)\w*";

    private static readonly Regex Variable = new(
        $@"(?:\${VariableName}|\bset\s+{VariableName}|\b{VariableName}|\.(?:SetPassword|Password))\s*(?:=|\()\s*[""']?(?<value>[^\s""')]{{3,}})",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeout);

    // values that are placeholders or states, not passwords
    private static readonly HashSet<string> NotAPassword = new(StringComparer.OrdinalIgnoreCase)
    {
        "required", "expired", "reset", "changed", "never", "none", "n/a", "unknown", "set", "ok", "same", "see", "stored", "vault", "managed",
        "protected", "policy", "complexity", "length", "history", "age", "hash", "not", "must", "should", "will", "with", "from", "for",
        "required.", "expires", "expire", "locked", "rotation", "rotated", "empty", "blank", "null", "false", "true", "enabled", "disabled",
        "gmsa", "laps", "keepass", "lastpass", "bitwarden", "cyberark", "thycotic", "delinea", "passwordstate", "password", "passwd", "pwd",
        "$null", "$true", "$false", "param", "string", "securestring", "getpassword", "prompt", "read-host", "inputbox", "%1", "%2", "%3",
        "secure", "strong", "weak", "long", "complex", "random", "old", "new", "missing", "tbd", "todo", "generated", "unique"
    };

    private static bool IsPlaceholder(string value)
    {
        // a phrase such as "see vault" is judged by its first word
        if (value.Trim('"', '\'', ' ').Split(' ', 2) is [{ Length: > 0 } first, _] && NotAPassword.Contains(first))
        {
            return true;
        }

        var trimmed = value.Trim('"', '\'', '.', ',', ';', ')', '(');
        if (trimmed.Length < 3 || NotAPassword.Contains(trimmed))
        {
            return true;
        }

        // %variable%, $variable, <placeholder>, ***, xxxx, ....
        if ((trimmed.StartsWith('%') && trimmed.EndsWith('%')) || trimmed.StartsWith('$') || trimmed.StartsWith('<') || trimmed.StartsWith('['))
        {
            return true;
        }

        return trimmed.All(c => c is '*' or 'x' or 'X' or '.' or '_' or '-' or '#');
    }

    private static bool Hit(Regex regex, string text) =>
        SafeMatches(regex, text).Any(m => !IsPlaceholder(m.Groups["value"].Value));

    private static IEnumerable<Match> SafeMatches(Regex regex, string text)
    {
        try
        {
            return regex.Matches(text).Cast<Match>().ToList();
        }
        catch (RegexMatchTimeoutException)
        {
            return Array.Empty<Match>();
        }
    }

    /// <summary>The free text of an attribute (description, info) contains a password.</summary>
    public static bool InText(string? text) =>
        !string.IsNullOrWhiteSpace(text) && text.Length <= 4096 && Hit(Assignment, text);

    /// <summary>
    /// Replaces every value of a command line that looks like a password with "***". <paramref name="found"/> tells whether there was one.
    /// </summary>
    public static string MaskCommandLine(string? commandLine, out bool found)
    {
        found = false;
        if (string.IsNullOrWhiteSpace(commandLine))
        {
            return commandLine ?? string.Empty;
        }

        if (commandLine.Length > MaxCommandLine)
        {
            commandLine = commandLine[..MaxCommandLine];   // Windows runs no longer command line; the rest is not shown unchecked
        }

        var masked = commandLine;
        foreach (var regex in new[] { Switch, ShortSwitch, NetUse, NetUseAfterUser, SecureString, Assignment })
        {
            foreach (var match in SafeMatches(regex, masked).Reverse())
            {
                var group = match.Groups["value"];
                if (IsPlaceholder(group.Value))
                {
                    continue;
                }

                found = true;
                masked = masked.Remove(group.Index, group.Length).Insert(group.Index, "***");
            }
        }

        return masked;
    }

    /// <summary>
    /// The lines of a script that assign or pass a password, as "line 12: ..." texts without the password. At most <paramref name="max"/> hints.
    /// </summary>
    public static IReadOnlyList<string> InScript(string content, int max = 5)
    {
        var hints = new List<string>();
        var lineNumber = 0;
        foreach (var raw in content.Split('\n'))
        {
            lineNumber++;
            var line = raw.TrimEnd('\r');
            // comments are read as well: a password in a commented-out line is still readable by everyone
            if (line.Length is 0 or > 2000)
            {
                continue;
            }

            string? what = null;
            if (Hit(SecureString, line))
            {
                what = "a plain text password is converted to a secure string";
            }
            else if (Hit(NetUse, line) || Hit(NetUseAfterUser, line))
            {
                what = "a password is passed to net use";
            }
            else if (Hit(Switch, line) || Hit(ShortSwitch, line))
            {
                what = "a password is passed on a command line";
            }
            else if (Hit(Variable, line))
            {
                what = "a password is assigned in the script";
            }
            else if (Hit(Assignment, line))
            {
                what = "a line states a password";
            }

            if (what is not null)
            {
                hints.Add($"line {lineNumber}: {what}");
                if (hints.Count >= max)
                {
                    break;
                }
            }
        }

        return hints;
    }
}
