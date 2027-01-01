using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Exceptions;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;
using ADSecurityScanner.Core.Reporting;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// Base of the GPO baseline checks (AD-0623 to AD-0626): one check per kind of setting. The settings come from the baseline catalog (Microsoft
/// Security Baseline) and are compared with the Group Policy that applies to the domain controllers. The full
/// list with every setting is on the "Baseline" page of the report.
/// </summary>
public abstract class GpoBaselineCheck : IHealthCheck
{
    private const int ListedNotConfigured = 15;

    public abstract CheckDefinition Definition { get; }

    /// <summary>The groups of the catalog this check evaluates.</summary>
    protected abstract IReadOnlyCollection<BaselineGroup> Groups { get; }

    /// <summary>The benchmark the check compares with.</summary>
    protected virtual BaselineBenchmark Benchmark => BaselineCatalog.Microsoft;

    /// <summary>Narrows the settings of <see cref="Groups"/> further (for example by area); all of them by default.</summary>
    protected virtual bool InScope(BaselineSetting setting) => true;

    protected abstract string Subject { get; }

    /// <summary>What the policy is compared for: "domain controllers" or "Windows 11 computers".</summary>
    protected virtual string Target => "domain controllers";

    /// <summary>Where the corrected policy belongs.</summary>
    protected virtual string Placement => "the Default Domain Policy and the Default Domain Controllers Policy (or a dedicated hardening GPO linked to the Domain Controllers OU)";

    /// <summary>The evaluations this check reports on: one for the domain controllers, one per Windows build for clients.</summary>
    protected virtual Task<IReadOnlyList<BaselineReport>> EvaluateAsync(IActiveDirectoryAdapter adapter, PolicySettingsSnapshot policy, DomainInfo domain, RiskExceptionList exceptions, CancellationToken cancellationToken) =>
        Task.FromResult<IReadOnlyList<BaselineReport>>(new[] { BaselineEvaluator.Evaluate(Benchmark, policy, domain, exceptions: exceptions) });

    /// <summary>Why a check is not applicable when <see cref="EvaluateAsync"/> returns nothing.</summary>
    protected virtual string NothingToAssess => "The baseline catalog has no settings of this kind.";

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var result = new CheckResult(Definition)
        {
            // the reviewed texts of report-texts.json name the kind of settings ({{subject:t}})
            TextValues = { ["subject"] = Subject },
            Remediation = $"Review the listed {Subject} in {Placement} and align them with the {Benchmark.Name}. Test the change on a pilot system first: several settings change the behaviour of legacy clients and applications.",
            TechnicalBackground = $"The expected values come from the {Benchmark.Name}{(Benchmark.Id != BaselineCatalog.MicrosoftId ? "; recommendations of profile Level 2 (L2) trade some functionality for defense in depth and are rated as warnings, Level 1 (L1) deviations of high impact as failures" : string.Empty)}. The assessment reads the configured Group Policy from SYSVOL and works out the value that wins for the {Target}; it cannot see local policy, WMI filters, security filtering or the live registry. \"Not configured\" means that no GPO sets the value, which leaves the Windows default in place. The complete list with expected and actual values is on the Baseline page of the report.",
            BestPracticeReference = Benchmark.Id == BaselineCatalog.MicrosoftId
                ? "https://learn.microsoft.com/windows/security/operating-system-security/device-management/windows-security-configuration-framework/windows-security-baselines"
                : Benchmark.Id == BaselineCatalog.CisDefenderId
                    ? "https://www.cisecurity.org/cis-benchmarks"
                    : Benchmark.Scope == BaselineCatalog.WorkstationScope
                        ? "https://www.cisecurity.org/benchmark/microsoft_windows_desktop"
                        : "https://www.cisecurity.org/benchmark/microsoft_windows_server"
        };

        var policy = await adapter.GetPolicySettingsAsync(cancellationToken);
        if (!policy.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "Group Policy settings could not be collected.";
            return result;
        }

        var domain = await adapter.GetDomainInfoAsync(cancellationToken);
        var reports = await EvaluateAsync(adapter, policy, domain, context.Exceptions, cancellationToken);
        if (reports.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = NothingToAssess;
            return result;
        }

        // one row per setting: the worst status over all evaluations (builds), and the evaluations that have it
        var rows = reports
            .SelectMany(report => report.Assessed.Where(r => Groups.Contains(r.Setting.Group) && InScope(r.Setting)).Select(r => (Report: report, Result: r)))
            .GroupBy(x => x.Result.Setting.Id)
            .Select(g =>
            {
                var worst = g.Min(x => StatusRank(x.Result.Status));
                var affected = g.Where(x => StatusRank(x.Result.Status) == worst).ToList();
                return (Result: affected[0].Result, Labels: affected.Select(x => x.Report.Label).Where(l => l.Length > 0).ToList());
            })
            .ToList();
        if (rows.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "The baseline catalog has no settings of this kind.";
            return result;
        }

        string Prefix(IReadOnlyList<string> labels) => reports.Count > 1 && labels.Count > 0 ? $"[{string.Join(", ", labels)}] " : string.Empty;
        var deviations = rows.Where(r => r.Result.Status == BaselineStatus.Deviates)
            .OrderBy(r => SeverityRank(r.Result.Setting.Severity)).ThenBy(r => r.Result.Setting.Id, StringComparer.Ordinal).ToList();
        var notConfigured = rows.Where(r => r.Result.Status == BaselineStatus.NotConfigured)
            .OrderBy(r => SeverityRank(r.Result.Setting.Severity)).ThenBy(r => r.Result.Setting.Id, StringComparer.Ordinal).ToList();
        var compliant = rows.Count(r => r.Result.Status is BaselineStatus.Compliant or BaselineStatus.DefaultCompliant);
        var accepted = rows.Count(r => r.Result.Status == BaselineStatus.Accepted);
        var notAssessable = rows.Count(r => r.Result.Status == BaselineStatus.NotAssessable);
        // counts as labels ("4 deviating"), so that no number needs a singular or plural form of the sentence
        var notCounted = accepted + notAssessable == 0 ? string.Empty : $" Not counted: {notAssessable} not assessable, {accepted} accepted as a risk.";
        var summary = $"Baseline comparison of the {Subject}: {deviations.Count + notConfigured.Count + compliant} assessed, {deviations.Count} deviating, {notConfigured.Count} not configured, {compliant} compliant.{notCounted}";

        if (deviations.Count == 0 && notConfigured.Count == 0)
        {
            result.Outcome = CheckOutcome.Pass;
            result.Summary = summary;
            return result;
        }

        if (deviations.Count == 0)
        {
            // nothing deviates, settings are only missing: the title says "not configured by Group Policy" instead of "deviate"
            result.TextValues[ReportTexts.VariantKey] = "notConfigured";
        }

        result.AddDetails(deviations.Select(r => $"{Prefix(r.Labels)}{r.Result.Setting.Id} {TitleOf(r.Result.Setting)} Expected {r.Result.Expected}, found {r.Result.Actual}{(r.Result.Source is null ? string.Empty : " via " + r.Result.Source)}{OtherBaselineNote(r.Result.Setting)}").ToList());
        result.AddDetails(notConfigured.Take(ListedNotConfigured).Select(r => $"{Prefix(r.Labels)}{r.Result.Setting.Id} {TitleOf(r.Result.Setting)} Not configured by Group Policy (expected {r.Result.Expected})").ToList());
        if (notConfigured.Count > ListedNotConfigured)
        {
            var more = notConfigured.Count - ListedNotConfigured;
            result.AddFindingDetail(more == 1
                ? "... and 1 more setting is not configured; see the Baseline page"
                : $"... and {more} more settings are not configured; see the Baseline page");
        }

        result.AffectedCount = deviations.Count + notConfigured.Count;
        // CIS Level 2 recommendations are defense in depth with a functional cost: they never fail a check on their own
        var severeDeviation = deviations.Any(r => r.Result.Setting.Severity == "High" && r.Result.Setting.Profile != "L2");
        result.Outcome = severeDeviation ? CheckOutcome.Fail : CheckOutcome.Warning;
        var share = (deviations.Count + 0.3 * notConfigured.Count) / rows.Count;
        result.RiskScore = Math.Clamp((int)Math.Round(share * 100), severeDeviation ? 55 : 15, 85);
        result.Summary = summary;
        return result;
    }

    /// <summary>The title with the CIS profile in front, for example "(L1) Ensure ..."; the Microsoft baseline has no profiles.</summary>
    private static string TitleOf(BaselineSetting setting) => setting.Profile.Length == 0 ? setting.Title : $"({setting.Profile}) {setting.Title}";

    /// <summary>
    /// The Microsoft baseline and the CIS server baseline ask for different values in several places, so a domain controller cannot meet
    /// both. Where the other baseline expects something else for the same setting, the finding says so: the deviation may be the
    /// consequence of following the other baseline.
    /// </summary>
    protected virtual string OtherBaselineNote(BaselineSetting setting)
    {
        foreach (var other in BaselineCatalog.DomainControllerBenchmarks.Where(b => b.Id != Benchmark.Id))
        {
            var counterpart = other.Settings.FirstOrDefault(o => o.Applicable && o.Group == setting.Group
                && string.Equals(o.Hive, setting.Hive, StringComparison.OrdinalIgnoreCase)
                && string.Equals(PolicyValue.NormalizeKey(o.Key), PolicyValue.NormalizeKey(setting.Key), StringComparison.Ordinal)
                && string.Equals(o.Name, setting.Name, StringComparison.OrdinalIgnoreCase));
            if (counterpart is not null && BaselineEvaluator.DescribeExpected(counterpart) != BaselineEvaluator.DescribeExpected(setting))
            {
                // one sentence per baseline: the German translation needs the article of each name (die Baseline, der Benchmark)
                var expected = BaselineEvaluator.DescribeExpected(counterpart);
                return other.Id == BaselineCatalog.MicrosoftId
                    ? $" (the Microsoft baseline expects {expected} here; the two baselines cannot both be met)"
                    : $" (the CIS benchmark expects {expected} here; the two baselines cannot both be met)";
            }
        }

        return string.Empty;
    }

    private static int StatusRank(BaselineStatus status) => status switch
    {
        BaselineStatus.Deviates => 0,
        BaselineStatus.NotConfigured => 1,
        BaselineStatus.NotAssessable => 2,
        BaselineStatus.Accepted => 3,
        _ => 4
    };

    private static int SeverityRank(string severity) => severity switch { "High" => 0, "Medium" => 1, _ => 2 };
}
