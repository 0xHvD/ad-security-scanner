using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.DomainConfiguration;

/// <summary>
/// AD-0106 – risky dSHeuristics flags. The positions are defined in [MS-ADTS] 7.1.1.2.4.1.2.
/// </summary>
public sealed class DsHeuristicsCheck : IHealthCheck
{
    /// <summary>fLDAPBlockAnonOps: the 7th character; the value 2 permits anonymous operations on the directory.</summary>
    private const int AnonymousOperationsIndex = 6;

    /// <summary>fAllowAnonNSPI: the 8th character; any value other than 0 permits anonymous address-book (NSPI) binds.</summary>
    private const int AnonymousNspiIndex = 7;

    /// <summary>fDoNotVerifyUniqueness: the 21st character; any value other than 0 disables UPN/SPN uniqueness checks.</summary>
    private const int SkipUniquenessIndex = 20;

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0106",
        Title: "Risky dSHeuristics Settings (Anonymous Access)",
        Category: "Domain Configuration",
        Description: "Detects dSHeuristics flags that allow anonymous directory access or switch off UPN/SPN uniqueness verification.",
        Severity: CheckSeverity.Medium)
    {
        // Scanner estimate: the risk packs contain no entry for this check yet.
        CvssScore = 5.3m,
        CvssVector = "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        ExtendedDescription = "dSHeuristics is a forest-wide configuration string stored on the Directory Service object. Individual characters change directory behaviour; three of them are security relevant: anonymous directory operations (7th character = 2), anonymous NSPI binds (8th character not 0) and disabled uniqueness verification of UPN/SPN values (21st character not 0).",
        MitigationGuidance = "1. Read the attribute: `(Get-ADObject \"CN=Directory Service,CN=Windows NT,CN=Services,$((Get-ADRootDSE).configurationNamingContext)\" -Properties dSHeuristics).dSHeuristics`.\n2. Reset the offending positions to 0 (or clear the attribute when no other flag is needed).\n3. Document every non-default flag that must stay."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var domain = await adapter.GetDomainInfoAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Reset the listed dSHeuristics positions to 0.",
            TechnicalBackground = "Anonymous access lets an attacker enumerate users and groups without credentials, which feeds password spraying; disabled uniqueness verification allows duplicate UPN/SPN values that can be abused to impersonate services.",
            BestPracticeReference = "https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/e5899be4-862e-496f-9a38-33950617d2c5"
        };

        if (!domain.IsReadable(DomainInfoParts.DsHeuristics))
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = domain.HasData ? "DSHeuristics could not be read." : "Domain information could not be collected.";
            return result;
        }

        var value = domain.DsHeuristics ?? string.Empty;
        var findings = new List<string>();
        if (IsAt(value, AnonymousOperationsIndex, c => c == '2'))
        {
            findings.Add("7th character is 2: anonymous operations on the directory are allowed (fLDAPBlockAnonOps).");
        }

        if (IsAt(value, AnonymousNspiIndex, c => c != '0'))
        {
            findings.Add("8th character is not 0: anonymous NSPI binds are allowed (fAllowAnonNSPI).");
        }

        if (IsAt(value, SkipUniquenessIndex, c => c != '0'))
        {
            findings.Add("21st character is not 0: UPN/SPN uniqueness is not verified (fDoNotVerifyUniqueness).");
        }

        if (findings.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = value.Length == 0 ? "dSHeuristics is not set." : "dSHeuristics contains no risky flags.";
            return result;
        }

        result.AddDetails(findings);
        result.Outcome = CheckOutcome.Fail;
        result.RiskScore = CheckHelpers.CvssRisk(Definition, 53);
        result.Summary = findings.Count == 1
            ? $"1 risky dSHeuristics flag is set (value \"{value}\")."
            : $"{findings.Count} risky dSHeuristics flags are set (value \"{value}\").";
        return result;
    }

    private static bool IsAt(string value, int index, Func<char, bool> predicate) =>
        value.Length > index && predicate(value[index]);
}
