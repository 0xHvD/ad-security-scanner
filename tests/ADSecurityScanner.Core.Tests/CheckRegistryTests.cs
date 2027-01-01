using ADSecurityScanner.Core.Adapters;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

public class CheckRegistryTests
{
    private static readonly string[] KnownCategories =
    {
        "Account Security", "PKI", "Domain Configuration", "Domain Controller Health", "Group Policy",
        "Infrastructure Security", "Logging", "Operations", "Privileged Access", "Trusts", "Vulnerability Assessment"
    };

    /// <summary>
    /// Outcome of every check against the built-in simulation data and the number of its findings (affected objects, or the detail
    /// lines when the check does not count). The count shows that a check fails for the intended reason: a check that starts to
    /// report three objects instead of one has changed, although its outcome is the same. A change here is intentional when a check
    /// or the simulation data was changed; an unexpected change points to a regression.
    /// </summary>
    private static readonly Dictionary<string, (CheckOutcome Outcome, int Findings)> SimulationSnapshot = new()
    {
        ["AD-0603"] = (CheckOutcome.Warning, 1),
        ["AD-0401"] = (CheckOutcome.Warning, 4),
        ["AD-0206"] = (CheckOutcome.Fail, 13),
        ["AD-0207"] = (CheckOutcome.Warning, 1),
        ["AD-0501"] = (CheckOutcome.Fail, 4),
        ["AD-0208"] = (CheckOutcome.Warning, 1),
        ["AD-0201"] = (CheckOutcome.Fail, 5),
        ["AD-0202"] = (CheckOutcome.Fail, 1),
        ["AD-0701"] = (CheckOutcome.Fail, 1),
        ["AD-0702"] = (CheckOutcome.Fail, 1),
        ["AD-0810"] = (CheckOutcome.Warning, 1),
        ["AD-0901"] = (CheckOutcome.Fail, 1),
        ["AD-0902"] = (CheckOutcome.Fail, 3),   // Domain Users may use Remote Desktop on the Tier 1 file servers (the group policy that grants it is in the GPO list)
        ["AD-0619"] = (CheckOutcome.Fail, 5),
        ["AD-1104"] = (CheckOutcome.Fail, 9),
        ["AD-0903"] = (CheckOutcome.Fail, 4),
        ["AD-0904"] = (CheckOutcome.Fail, 3),
        ["AD-0623"] = (CheckOutcome.Fail, 114),
        ["AD-0624"] = (CheckOutcome.Fail, 7),
        ["AD-0625"] = (CheckOutcome.Fail, 21),
        ["AD-0626"] = (CheckOutcome.Warning, 28),
        ["AD-0921"] = (CheckOutcome.Fail, 86),
        ["AD-0922"] = (CheckOutcome.Warning, 23),
        ["AD-0923"] = (CheckOutcome.Fail, 37),
        ["AD-0924"] = (CheckOutcome.Warning, 59),
        ["AD-0925"] = (CheckOutcome.Warning, 131),
        ["AD-0926"] = (CheckOutcome.Fail, 11),
        ["AD-0927"] = (CheckOutcome.Fail, 38),
        ["AD-0928"] = (CheckOutcome.Warning, 33),
        ["AD-0929"] = (CheckOutcome.Fail, 98),
        ["AD-0930"] = (CheckOutcome.Warning, 23),
        ["AD-0931"] = (CheckOutcome.Fail, 38),
        ["AD-0932"] = (CheckOutcome.Warning, 59),
        ["AD-0933"] = (CheckOutcome.Warning, 289),
        ["AD-0934"] = (CheckOutcome.Fail, 12),
        ["AD-0935"] = (CheckOutcome.Fail, 38),
        ["AD-0936"] = (CheckOutcome.Warning, 27),
        ["AD-0614"] = (CheckOutcome.Fail, 3),
        ["AD-0615"] = (CheckOutcome.Fail, 1),
        ["AD-0607"] = (CheckOutcome.Fail, 3),
        ["AD-0629"] = (CheckOutcome.Fail, 2),
        ["AD-1201"] = (CheckOutcome.Fail, 2),
        ["AD-1208"] = (CheckOutcome.Fail, 1),
        ["AD-1202"] = (CheckOutcome.NotApplicable, 0),
        ["AD-0916"] = (CheckOutcome.Warning, 3),   // outbound internet access and application control cannot be judged from Group Policy: only the missing protected event logging is a finding
        ["AD-0608"] = (CheckOutcome.Fail, 3),
        ["AD-0604"] = (CheckOutcome.Fail, 8),
        ["AD-0301"] = (CheckOutcome.Fail, 7),
        ["AD-0318"] = (CheckOutcome.Warning, 8),
        ["AD-1103"] = (CheckOutcome.Warning, 5),
        ["AD-0610"] = (CheckOutcome.Fail, 2),
        ["AD-0109"] = (CheckOutcome.Fail, 1),
        ["AD-0405"] = (CheckOutcome.Fail, 1),
        ["AD-0108"] = (CheckOutcome.Fail, 1),
        ["AD-1203"] = (CheckOutcome.Warning, 1),
        ["AD-0107"] = (CheckOutcome.Fail, 2),
        ["AD-0106"] = (CheckOutcome.Fail, 1),
        ["AD-1106"] = (CheckOutcome.Fail, 1),
        ["AD-0601"] = (CheckOutcome.Fail, 1),
        ["AD-0630"] = (CheckOutcome.Warning, 2),
        ["AD-0406"] = (CheckOutcome.Fail, 4),
        ["AD-0308"] = (CheckOutcome.Fail, 1),
        ["AD-0315"] = (CheckOutcome.Fail, 10),
        ["AD-0704"] = (CheckOutcome.Fail, 10),
        ["AD-0105"] = (CheckOutcome.Warning, 1),
        ["AD-0504"] = (CheckOutcome.Fail, 4),
        ["AD-0101"] = (CheckOutcome.Fail, 5),
        ["AD-0102"] = (CheckOutcome.Fail, 3),
        ["AD-0104"] = (CheckOutcome.Fail, 1),
        ["AD-0103"] = (CheckOutcome.Fail, 1),
        ["AD-0302"] = (CheckOutcome.Fail, 3),
        ["AD-0303"] = (CheckOutcome.Fail, 2),
        ["AD-0304"] = (CheckOutcome.Fail, 5),
        ["AD-0305"] = (CheckOutcome.Fail, 2),
        ["AD-0306"] = (CheckOutcome.Fail, 7),
        ["AD-0502"] = (CheckOutcome.Fail, 4),
        ["AD-0205"] = (CheckOutcome.Fail, 2),
        ["AD-0203"] = (CheckOutcome.Fail, 2),
        ["AD-0801"] = (CheckOutcome.Fail, 3),
        ["AD-0803"] = (CheckOutcome.Fail, 1),
        ["AD-0802"] = (CheckOutcome.Fail, 3),
        ["AD-1105"] = (CheckOutcome.Fail, 2),
        ["AD-0804"] = (CheckOutcome.Fail, 3),
        ["AD-0906"] = (CheckOutcome.Fail, 2),
        ["AD-0605"] = (CheckOutcome.Fail, 2),
        ["AD-0606"] = (CheckOutcome.Warning, 4),
        ["AD-0613"] = (CheckOutcome.Fail, 3),
        ["AD-0618"] = (CheckOutcome.Fail, 3),
        ["AD-0909"] = (CheckOutcome.Fail, 2),
        ["AD-0907"] = (CheckOutcome.Fail, 2),
        ["AD-0111"] = (CheckOutcome.Warning, 3),
        ["AD-0617"] = (CheckOutcome.Fail, 3),
        ["AD-0905"] = (CheckOutcome.Fail, 2),
        ["AD-0210"] = (CheckOutcome.Fail, 3),
        ["AD-0503"] = (CheckOutcome.Fail, 1),
        ["AD-0505"] = (CheckOutcome.Warning, 1),
        ["AD-0602"] = (CheckOutcome.Fail, 1),
        ["AD-0620"] = (CheckOutcome.Fail, 6),
        ["AD-0915"] = (CheckOutcome.Fail, 2),
        ["AD-0910"] = (CheckOutcome.Fail, 3),
        ["AD-0908"] = (CheckOutcome.Warning, 3),
        ["AD-0911"] = (CheckOutcome.Fail, 1),
        ["AD-0912"] = (CheckOutcome.Fail, 3),
        ["AD-0913"] = (CheckOutcome.Fail, 2),
        ["AD-0914"] = (CheckOutcome.Fail, 1),
        ["AD-1101"] = (CheckOutcome.Warning, 4),
        ["AD-0402"] = (CheckOutcome.Warning, 3),
        ["AD-0403"] = (CheckOutcome.Fail, 2),
        ["AD-0313"] = (CheckOutcome.Warning, 4),
        ["AD-0317"] = (CheckOutcome.Fail, 1),
        ["AD-0312"] = (CheckOutcome.Warning, 2),
        ["AD-0319"] = (CheckOutcome.Fail, 1),
        ["AD-0113"] = (CheckOutcome.Warning, 1),
        ["AD-0703"] = (CheckOutcome.Fail, 2),
        ["AD-0311"] = (CheckOutcome.Fail, 4),
        ["AD-0805"] = (CheckOutcome.Fail, 2),
        ["AD-1205"] = (CheckOutcome.Warning, 2),
        ["AD-0212"] = (CheckOutcome.Fail, 1),
        ["AD-1004"] = (CheckOutcome.Warning, 1),
        ["AD-0404"] = (CheckOutcome.Warning, 1),
        ["PKI-ESC1"] = (CheckOutcome.Fail, 1),
        ["PKI-ESC2"] = (CheckOutcome.Warning, 1),
        ["PKI-ESC3"] = (CheckOutcome.Warning, 1),
        ["PKI-ESC4"] = (CheckOutcome.Warning, 1),
        ["PKI-ESC5"] = (CheckOutcome.Pass, 0),
        ["AD-1005"] = (CheckOutcome.Warning, 1),
        ["PKI-ESC9"] = (CheckOutcome.Warning, 1),
        ["PKI-ESC6"] = (CheckOutcome.Fail, 1),
        ["PKI-ESC11"] = (CheckOutcome.Fail, 1),
        ["AD-1001"] = (CheckOutcome.Fail, 1),
        ["AD-1002"] = (CheckOutcome.Fail, 4),
        ["AD-1003"] = (CheckOutcome.Fail, 13),
        ["PKI-ESC7"] = (CheckOutcome.Fail, 1),
        ["PKI-ESC8"] = (CheckOutcome.Fail, 2),
        ["AD-1006"] = (CheckOutcome.Warning, 1),
        ["AD-0110"] = (CheckOutcome.Warning, 2),
        ["AD-1204"] = (CheckOutcome.Warning, 1),
        ["AD-1206"] = (CheckOutcome.Warning, 1),
        ["AD-1209"] = (CheckOutcome.Warning, 1),
        ["AD-1102"] = (CheckOutcome.Warning, 17),
        ["AD-0310"] = (CheckOutcome.Warning, 1),
        ["AD-0609"] = (CheckOutcome.Warning, 1),
        ["AD-0627"] = (CheckOutcome.Fail, 1),
        ["AD-0628"] = (CheckOutcome.Fail, 1),
        ["AD-0314"] = (CheckOutcome.Fail, 11),
        ["AD-0309"] = (CheckOutcome.Warning, 1),
        ["AD-0112"] = (CheckOutcome.Warning, 5),
        ["AD-1207"] = (CheckOutcome.Warning, 7),
        ["AD-0616"] = (CheckOutcome.Warning, 2),
        ["PKI-ESC10"] = (CheckOutcome.Warning, 2),
        ["PKI-ESC12"] = (CheckOutcome.Pass, 0),
        ["PKI-ESC13"] = (CheckOutcome.Fail, 1),
        ["PKI-ESC14"] = (CheckOutcome.Fail, 1),
        ["PKI-ESC15"] = (CheckOutcome.Fail, 1),
        ["PKI-ESC16"] = (CheckOutcome.Fail, 1),
        ["AD-0611"] = (CheckOutcome.Fail, 5),
        ["AD-0612"] = (CheckOutcome.Fail, 2),
        ["AD-0621"] = (CheckOutcome.Fail, 4),
        ["AD-0622"] = (CheckOutcome.Fail, 2),
        ["AD-0316"] = (CheckOutcome.Fail, 2),
        ["AD-0320"] = (CheckOutcome.Fail, 4),
        ["AD-0807"] = (CheckOutcome.Fail, 3),
        ["AD-0811"] = (CheckOutcome.Fail, 2),
        ["AD-1107"] = (CheckOutcome.Fail, 2),
        ["AD-0808"] = (CheckOutcome.Fail, 3),
        ["AD-0809"] = (CheckOutcome.NotApplicable, 0),   // the simulated schema is Windows Server 2019: no delegated managed service account class
        ["AD-0806"] = (CheckOutcome.Fail, 1),
        ["AD-0211"] = (CheckOutcome.Fail, 1),
        ["AD-0209"] = (CheckOutcome.Fail, 1),
        ["AD-0307"] = (CheckOutcome.Warning, 1),
        ["AD-0917"] = (CheckOutcome.Fail, 2),
        ["AD-0918"] = (CheckOutcome.Warning, 6),
        ["AD-0919"] = (CheckOutcome.Fail, 5),
        ["AD-0920"] = (CheckOutcome.Fail, 17),
        ["AD-0204"] = (CheckOutcome.Fail, 3),   // a weaker policy that reaches svc_sql (Domain Admins), a policy without targets, a shared precedence
        ["AD-0321"] = (CheckOutcome.Fail, 2),    // shadowadmin has a mailbox; the privileged accounts share CN=Users with the staff
        ["AD-1301"] = (CheckOutcome.Fail, 13)  // see AttackPathTests for the single paths
    };

    private static async Task<AssessmentReport> RunSimulationAsync()
    {
        var engine = new AssessmentEngine(CheckRegistry.CreateDefaultChecks(), new ActiveDirectoryAdapterFactory());
        return await engine.RunAsync(AssessmentContext.FromCommandLine(new[] { "--simulate" }));
    }

    // ID scheme and uniqueness, error-free runs, result hygiene and determinism are covered for every seed in InvariantTests

    [Fact]
    public void Every_check_has_a_title_a_description_and_a_known_category()
    {
        foreach (var check in CheckRegistry.CreateDefaultChecks())
        {
            var definition = check.Definition;
            Assert.False(string.IsNullOrWhiteSpace(definition.Title), $"{definition.Id} has no title");
            Assert.False(string.IsNullOrWhiteSpace(definition.Description), $"{definition.Id} has no description");
            Assert.Contains(definition.Category, KnownCategories);
        }
    }

    [Fact]
    public void The_registry_creates_new_check_instances_on_every_call()
    {
        var first = CheckRegistry.CreateDefaultChecks().First();
        var second = CheckRegistry.CreateDefaultChecks().First();

        Assert.NotSame(first, second);
    }

    [Fact]
    public async Task Simulation_outcomes_and_finding_counts_match_the_snapshot()
    {
        var report = await RunSimulationAsync();

        var actual = report.Results.ToDictionary(r => r.Definition.Id, r => (r.Outcome, Findings: r.AffectedCount ?? r.FindingDetails.Count));
        var differences = new List<string>();
        foreach (var (id, expected) in SimulationSnapshot)
        {
            if (!actual.TryGetValue(id, out var seen))
            {
                differences.Add($"{id}: check is missing (expected {expected.Outcome})");
                continue;
            }

            if (seen.Outcome != expected.Outcome)
            {
                differences.Add($"{id}: expected {expected.Outcome} but was {seen.Outcome}");
            }

            if (seen.Findings != expected.Findings)
            {
                differences.Add($"{id}: expected {expected.Findings} finding(s) but was {seen.Findings}");
            }
        }

        differences.AddRange(actual.Keys.Except(SimulationSnapshot.Keys).Select(id => $"{id}: not part of the snapshot"));
        Assert.True(differences.Count == 0, string.Join(Environment.NewLine, differences));
    }
}
