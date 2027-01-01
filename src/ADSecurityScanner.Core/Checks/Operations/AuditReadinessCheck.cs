using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.GroupPolicy;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.Operations;

/// <summary>
/// AD-0620 – audit policy of the domain controllers: the events that make AD reconnaissance, privilege changes and
/// authentication abuse visible must be generated, and the Security log must be large enough to keep them.
/// </summary>
public sealed class AuditReadinessCheck : IHealthCheck
{
    private const int Success = AuditPolicy.Success;
    private const int Failure = AuditPolicy.Failure;
    private const string SecurityEventLog = @"software\policies\microsoft\windows\eventlog\security";
    /// <summary>192 MB: the size that the Microsoft baseline sets and the CIS benchmark names as the minimum for the Security log.</summary>
    private const long MinimumSecurityLogKilobytes = 196608;

    /// <summary>
    /// An Advanced Audit Policy subcategory with the settings a domain controller needs, the legacy category that
    /// provides it when no advanced policy exists, and whether its absence is a core gap.
    /// </summary>
    private sealed record Subcategory(string Name, string Guid, string LegacyCategory, int Required, bool Core);

    private static readonly Subcategory[] Subcategories =
    {
        new("Directory Service Changes", "0cce923c-69ae-11d9-bed3-505054503030", string.Empty, Success, true),
        new("Security Group Management", "0cce9237-69ae-11d9-bed3-505054503030", "auditaccountmanage", Success, true),
        new("User Account Management", "0cce9235-69ae-11d9-bed3-505054503030", "auditaccountmanage", Success, false),
        new("Computer Account Management", "0cce9236-69ae-11d9-bed3-505054503030", "auditaccountmanage", Success, false),
        new("Kerberos Authentication Service", "0cce9242-69ae-11d9-bed3-505054503030", "auditaccountlogon", Success | Failure, false),
        new("Kerberos Service Ticket Operations", "0cce9240-69ae-11d9-bed3-505054503030", "auditaccountlogon", Success | Failure, false),
        new("Credential Validation", "0cce923f-69ae-11d9-bed3-505054503030", "auditaccountlogon", Success | Failure, false),
        new("Logon", "0cce9215-69ae-11d9-bed3-505054503030", "auditlogonevents", Success | Failure, false),
        new("Audit Policy Change", "0cce922f-69ae-11d9-bed3-505054503030", "auditpolicychange", Success, false)
    };

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0620",
        Title: "Audit & Monitoring Readiness Gaps (AD Reconnaissance & Change Visibility)",
        Category: "Logging",
        Description: "Verifies that the domain controller audit policy covers directory changes, group and account management, Kerberos and logon events and that the Security log is sized for them.",
        Severity: CheckSeverity.Medium);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var policy = await adapter.GetPolicySettingsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Link a GPO to the Domain Controllers OU that enables the Advanced Audit Policy subcategories listed above (Directory Service Changes and Security Group Management first), set \"Audit: Force audit policy subcategory settings\" so that they override the legacy categories, raise the maximum Security log size to at least 1 GB and forward the events to a central log collection (for example a SIEM).",
            TechnicalBackground = "Without Directory Service Changes (event 5136) there is no record of ACL, attribute or group policy changes on Tier 0 objects, and without account management, Kerberos and logon events defenders cannot reconstruct privilege escalation or credential theft. A small Security log overwrites these events within hours on a busy domain controller.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations"
        };

        if (!policy.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The Group Policy settings could not be read.";
            return result;
        }

                var coreGaps = new List<string>();
        var gaps = new List<string>();

        foreach (var subcategory in Subcategories)
        {
            var configured = EffectiveSetting(policy, subcategory);
            var missing = subcategory.Required & ~(configured ?? 0);
            if (missing == 0)
            {
                continue;
            }

            var line = configured is null or 0
                ? $"{subcategory.Name}: not audited ({Describe(subcategory.Required)} required)"
                : $"{subcategory.Name}: audits {Describe(configured.Value)}, {Describe(subcategory.Required)} required";
            (subcategory.Core ? coreGaps : gaps).Add(line);
        }

        var logSize = PolicyValues.Number(policy.ForDomainControllers(PolicyHive.Machine, SecurityEventLog, "MaxSize"));
        if (logSize is null)
        {
            gaps.Add("Security log size is not set by Group Policy (the default of 20 MB is overwritten within hours on a busy domain controller; the baselines ask for at least 192 MB, a busy domain controller needs more)");
        }
        else if (logSize < MinimumSecurityLogKilobytes)
        {
            gaps.Add($"Security log maximum size is {logSize / 1024} MB (the baselines ask for at least 192 MB)");
        }

        var findings = coreGaps.Concat(gaps).ToList();
        if (findings.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "The domain controller audit policy covers directory changes, account management, Kerberos and logon events and the Security log is large enough.";
            return result;
        }

        result.AddDetails(findings);
        result.Outcome = coreGaps.Count > 0 ? CheckOutcome.Fail : CheckOutcome.Warning;
        result.RiskScore = coreGaps.Count > 0 ? CheckHelpers.CvssRisk(Definition, 48) : 30;
        result.Summary = (coreGaps.Count > 0, findings.Count) switch
        {
            (true, 1) => "Directory change or group management auditing is missing on the domain controllers; 1 audit gap in total.",
            (true, _) => $"Directory change or group management auditing is missing on the domain controllers; {findings.Count} audit gaps in total.",
            (false, 1) => "1 audit gap on the domain controllers.",
            _ => $"{findings.Count} audit gaps on the domain controllers."
        };
        return result;
    }

    private static int? EffectiveSetting(PolicySettingsSnapshot policy, Subcategory subcategory) =>
        AuditPolicy.EffectiveForDomainControllers(policy, subcategory.Name, subcategory.Guid, subcategory.LegacyCategory);

    private static string Describe(int setting) => setting switch
    {
        Success => "success",
        Failure => "failure",
        Success | Failure => "success and failure",
        _ => "no auditing"
    };
}
