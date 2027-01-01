using ADSecurityScanner.Core.Adapters.Helpers;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

public class PasswordHintDetectorTests
{
    [Theory]
    [InlineData("Initial password: Welcome1")]
    [InlineData("Kennwort ist Sommer2024!")]
    [InlineData("svc account, pwd=abc123 (do not change)")]
    [InlineData("PASSWORD = \"Hunter22\"")]
    public void A_text_that_states_a_password_is_a_hit(string text)
    {
        Assert.True(PasswordHintDetector.InText(text));
    }

    [Theory]
    [InlineData("password never expires")]
    [InlineData("Service account (password in vault)")]
    [InlineData("Password: required")]
    [InlineData("Passwort: ***")]
    [InlineData("password is changed monthly")]
    [InlineData("The password is secure")]
    [InlineData("Dienstkonto für SQL Server")]
    [InlineData("")]
    [InlineData(null)]
    public void Prose_placeholders_and_empty_text_are_not_a_hit(string? text)
    {
        Assert.False(PasswordHintDetector.InText(text));
    }

    [Theory]
    [InlineData("-u svc -p Secret123", "-u svc -p ***")]
    [InlineData("/user:svc /pass:Secret", "/user:svc /pass:***")]
    [InlineData("--password=abc --verbose", "--password=*** --verbose")]
    [InlineData("-Password \"Pa ss\" -x", "-Password *** -x")]
    [InlineData("net use Z: \\\\srv\\share Secret99 /user:corp\\svc", "net use Z: \\\\srv\\share *** /user:corp\\svc")]
    public void A_password_in_a_command_line_is_masked_and_reported(string commandLine, string expected)
    {
        var masked = PasswordHintDetector.MaskCommandLine(commandLine, out var found);

        Assert.True(found);
        Assert.Equal(expected, masked);
        Assert.DoesNotContain("Secret", masked);
    }

    [Theory]
    [InlineData("-p 8080")]
    [InlineData("-p C:\\Tools\\data")]
    [InlineData("-p ***")]
    [InlineData("-Password %1")]
    [InlineData("-silent -norestart")]
    [InlineData("")]
    public void A_port_a_path_a_placeholder_or_a_plain_switch_is_not_a_password(string commandLine)
    {
        var masked = PasswordHintDetector.MaskCommandLine(commandLine, out var found);

        Assert.False(found);
        Assert.Equal(commandLine, masked);
    }

    [Fact]
    public void A_script_is_read_line_by_line_and_the_hint_names_the_line_but_never_the_password()
    {
        var script = string.Join('\n',
            "@echo off",
            "net use Z: \\\\srv\\share Secret99 /user:corp\\svc",
            "$password = \"Winter2024!\"",
            "$secure = ConvertTo-SecureString \"Hidden77\" -AsPlainText -Force",
            "$ask = Read-Host \"Password\"",
            "set pwd=Plain55",
            "REM password: Remark9");

        var hints = PasswordHintDetector.InScript(script, max: 10);

        Assert.Contains(hints, h => h.StartsWith("line 2:") && h.Contains("net use"));
        Assert.Contains(hints, h => h.StartsWith("line 3:"));
        Assert.Contains(hints, h => h.StartsWith("line 4:") && h.Contains("secure string"));
        Assert.DoesNotContain(hints, h => h.StartsWith("line 5:"));   // Read-Host asks for the password, it does not contain one
        Assert.Contains(hints, h => h.StartsWith("line 6:"));
        Assert.Contains(hints, h => h.StartsWith("line 7:"));        // a password in a comment is still readable
        Assert.All(hints, h => Assert.DoesNotContain("Secret99", h));
        Assert.All(hints, h => Assert.DoesNotContain("Winter2024", h));
    }

    [Fact]
    public void The_number_of_hints_per_script_is_limited()
    {
        var script = string.Join('\n', Enumerable.Range(1, 30).Select(i => $"set pwd=Value{i}"));

        Assert.Equal(5, PasswordHintDetector.InScript(script).Count);
    }
}
