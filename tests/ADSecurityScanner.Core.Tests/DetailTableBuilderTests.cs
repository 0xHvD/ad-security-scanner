using ADSecurityScanner.Core.Rendering;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>The table of affected objects that the dashboard makes of the detail lines of a finding.</summary>
public class DetailTableBuilderTests
{
    private static readonly HashSet<string> Accounts = new(StringComparer.Ordinal) { "bob", "Anna Berg", "legacyapp", "DC01" };

    [Theory]
    [InlineData("DC01: print spooler enabled", "DC01", "print spooler enabled")]
    [InlineData("legacyapp last logon: 2026-06-14 15:32:35Z", "legacyapp", "last logon: 2026-06-14 15:32:35Z")]
    [InlineData("Anna Berg (user): the primary group is Domain Admins", "Anna Berg", "user: the primary group is Domain Admins")]
    [InlineData("bob (user account)", "bob", "user account")]
    [InlineData("bobby (service account)", "bobby", "service account")]
    [InlineData("OU=Servers: LAB\\Domain Users WriteDacl", "OU=Servers", "LAB\\Domain Users WriteDacl")]
    [InlineData("Servers/Old (member servers, systems (1): SRV-01): no GPO applies", "Servers/Old (member servers, systems (1): SRV-01)", "no GPO applies")]
    [InlineData("GPO 'Web: old': not linked", "GPO 'Web: old'", "not linked")]
    [InlineData("GPO „Web: alt“: nicht verknüpft", "GPO „Web: alt“", "nicht verknüpft")]
    [InlineData("Default Policy (GPC) → Server Operators has EditSettings", "Default Policy (GPC)", "Server Operators has EditSettings")]
    [InlineData("CN=Administrator,CN=Users,DC=lab,DC=local", "CN=Administrator,CN=Users,DC=lab,DC=local", "")]
    [InlineData("PRINT-GW01$ is a member of Print Operators", "PRINT-GW01$", "is a member of Print Operators")]
    [InlineData("The threshold is 0: accounts are never locked out", "", "The threshold is 0: accounts are never locked out")]
    [InlineData("The minimum length is 8.", "", "The minimum length is 8.")]
    public void A_line_is_split_into_object_and_finding(string line, string name, string text) =>
        Assert.Equal((name, text), DetailTableBuilder.Split(line, Accounts));

    [Theory]
    [InlineData(true, "CIS-9.1.1 (L1) Ensure 'Firewall: Domain' is set to 'On' Nicht per Gruppenrichtlinie konfiguriert (erwartet: 1)", "Nicht per Gruppenrichtlinie konfiguriert")]
    [InlineData(true, "CIS-9.1.1 (L1) Ensure 'Firewall: Domain' is set to 'On' Erwartet: 1, gefunden: 0 über GPO „Alt“", "0 über GPO „Alt“")]
    [InlineData(false, "CIS-9.1.1 (L1) Ensure 'Firewall: Domain' is set to 'On' Expected 1, found 0 via GPO 'Old'", "0 via GPO 'Old'")]
    public void A_baseline_line_has_id_setting_expected_and_found(bool german, string line, string found)
    {
        var (columns, rows) = DetailTableBuilder.TableOf(new[] { line, "... 8 more" }, Accounts, german);

        Assert.Equal(4, columns.Count);
        Assert.Equal(new[] { "CIS-9.1.1", "(L1) Ensure 'Firewall: Domain' is set to 'On'", "1", found }, rows[0]);
        Assert.Equal(new[] { "", "... 8 more", "", "" }, rows[1]);
    }

    [Fact]
    public void A_column_that_would_be_empty_is_left_out()
    {
        Assert.Equal(new[] { "Object" }, DetailTableBuilder.TableOf(new[] { "bob", "DC01" }, Accounts, false).Columns);
        Assert.Equal(new[] { "Feststellung" }, DetailTableBuilder.TableOf(new[] { "Der Schutz fehlt." }, Accounts, true).Columns);
    }
}
