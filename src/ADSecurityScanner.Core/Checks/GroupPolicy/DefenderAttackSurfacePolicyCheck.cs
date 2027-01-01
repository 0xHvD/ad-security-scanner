using System.Globalization;
using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0908 – Microsoft Defender attack surface reduction rules that Group Policy puts in block mode; the rule against
/// credential theft from LSASS is the one that matters most for Active Directory.
/// </summary>
public sealed class DefenderAttackSurfacePolicyCheck : IHealthCheck
{
    private const string LsassRule = "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2";
    private const string PsExecWmiRule = "d1e49aac-8f56-4280-b9ba-993a6d77406c";
    private const string VulnerableDriverRule = "56a863a9-875e-4185-98a7-b882c64b5ce5";

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0908",
        Title: "Attack Surface Reduction Rules Not Enforced",
        Category: "Group Policy",
        Description: "Checks that Group Policy sets the Defender attack surface reduction rules for credential theft from LSASS, PsExec/WMI process creation and vulnerable drivers to block.",
        Severity: CheckSeverity.Medium)
    {
        CvssScore = 5.3m,
        CvssVector = "AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L",
        ExtendedDescription = "Attack surface reduction rules stop whole classes of attacker behavior without signatures. The rule that blocks credential stealing from the LSASS process denies the most common way to turn a local administrator into a domain compromise, and the rules for remote process creation and vulnerable drivers close two popular lateral-movement and defense-evasion routes.",
        MitigationGuidance = "1. Roll out the rules in audit mode and review the events for a few weeks.\n2. Switch *Block credential stealing from the Windows local security authority subsystem*, *Block process creations originating from PSExec and WMI commands* and *Block abuse of exploited vulnerable signed drivers* to block, with documented exclusions.\n3. Deploy through Group Policy, Intune or Defender for Endpoint and monitor the rule events centrally."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var policy = await adapter.GetPolicySettingsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Configure the attack surface reduction rules through Group Policy (or the endpoint management tool that owns Defender) and set at least the LSASS credential theft rule to block.",
            TechnicalBackground = "The rules are only visible here when Group Policy sets them. A domain that manages Defender with Intune or Defender for Endpoint appears as not configured; verify there before acting on this finding.",
            BestPracticeReference = "https://learn.microsoft.com/defender-endpoint/attack-surface-reduction-rules-reference"
        };

        if (!policy.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The Group Policy settings could not be read.";
            return result;
        }

        var failures = new List<string>();
        var warnings = new List<string>();

        foreach (var (guid, label, important) in new[]
                 {
                     (LsassRule, "Block credential stealing from LSASS", true),
                     (PsExecWmiRule, "Block process creations from PsExec and WMI commands", false),
                     (VulnerableDriverRule, "Block abuse of exploited vulnerable signed drivers", false)
                 })
        {
            var value = policy.ForDomain(PolicyHive.Machine, PolicyKeys.DefenderAsrRules, guid);
            var mode = value is null ? (int?)null : ParseMode(value.Value);
            if (mode == 1)
            {
                continue;
            }

            var state = mode switch
            {
                null => "not configured by Group Policy",
                0 => $"disabled by {PolicyValues.Source(value!)}",
                2 => $"only in audit mode via {PolicyValues.Source(value!)}",
                6 => $"only in warn mode via {PolicyValues.Source(value!)}",
                _ => $"in an unknown mode ({mode}) via {PolicyValues.Source(value!)}"
            };
            (important && mode == 0 ? failures : warnings).Add($"{label}: {state}");
        }

        var rulesSwitch = policy.ForDomain(PolicyHive.Machine, PolicyKeys.DefenderAsr, "ExploitGuard_ASR_Rules");
        if (rulesSwitch?.Value.Number == 0)
        {
            failures.Add($"Attack surface reduction rules are switched off by {PolicyValues.Source(rulesSwitch)}");
        }

        return result.Conclude(failures, warnings,
            "The attack surface reduction rules for LSASS credential theft, PsExec/WMI process creation and vulnerable drivers are set to block.",
            (f, w) => f + w == 1
                ? "1 attack surface reduction rule is not enforced in block mode."
                : $"{f + w} attack surface reduction rules are not enforced in block mode.", warningRisk: 40);
    }

    private static int? ParseMode(PolicyValue value) =>
        value.Number is { } number
            ? (int)number
            : int.TryParse(value.Text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed) ? parsed : null;
}
