using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Compliance;
using ADSecurityScanner.Core.Exceptions;
using ADSecurityScanner.Core.Models;
using ADSecurityScanner.Core.Narratives;

namespace ADSecurityScanner.Core.Execution;

/// <summary>
/// Coordinates the execution of all registered health checks against a directory service.
/// </summary>
public sealed class AssessmentEngine
{
    private readonly IReadOnlyCollection<IHealthCheck> _checks;
    private readonly IActiveDirectoryAdapterFactory _adapterFactory;

    public AssessmentEngine(IEnumerable<IHealthCheck> checks, IActiveDirectoryAdapterFactory adapterFactory)
    {
        _checks = checks.ToList();
        _adapterFactory = adapterFactory;
    }

    /// <param name="context">The options of the run.</param>
    /// <param name="cancellationToken">Stops the run between two checks.</param>
    /// <param name="progress">Told before every check which one runs and in which audit area, and once more when all are done (optional, for a progress bar).</param>
    public async Task<AssessmentReport> RunAsync(AssessmentContext context, CancellationToken cancellationToken = default, IProgress<AssessmentProgress>? progress = null)
    {
        var report = new AssessmentReport(context);
        if (!string.IsNullOrWhiteSpace(context.ExceptionsPath) && context.Exceptions.IsEmpty)
        {
            context.UseExceptions(RiskExceptionList.Load(context.ExceptionsPath));
        }

        if (!string.IsNullOrWhiteSpace(context.TrackingPath) && context.Tracking.IsEmpty)
        {
            context.UseTracking(ADSecurityScanner.Core.Tracking.FindingTracking.Load(context.TrackingPath));
        }

        var today = DateOnly.FromDateTime(DateTime.Now);
        var adapter = _adapterFactory.Create(context);
        await ResolveDomainAsync(report, adapter, cancellationToken);

        var completed = 0;
        foreach (var check in _checks)
        {
            cancellationToken.ThrowIfCancellationRequested();
            progress?.Report(new AssessmentProgress(completed, _checks.Count, check.Definition.Id, AuditAreaCatalog.AreaOf(check.Definition.Id)));
            var result = await ExecuteCheckAsync(check, context, adapter, cancellationToken);
            result.Definition = NarrativeCatalog.Enrich(result.Definition);
            ApplyException(result, context.Exceptions, today);
            report.AddResult(result);
            completed++;
        }

        progress?.Report(new AssessmentProgress(completed, _checks.Count, string.Empty));

        report.Accounts = await ADSecurityScanner.Core.Reporting.AccountInventory.BuildAsync(adapter, cancellationToken);
        report.CertificateTemplates = await ADSecurityScanner.Core.Reporting.CertificateTemplateList.BuildAsync(adapter, cancellationToken);
        report.DomainInformation = await ADSecurityScanner.Core.Reporting.DomainInformation.BuildAsync(adapter, cancellationToken);

        var notes = context.Exceptions.Review(today, _checks.Select(c => c.Definition.Id),
            BaselineCatalog.Benchmarks.SelectMany(b => b.Settings).Select(s => s.Id));
        if (context.Anonymize)
        {
            report.Anonymizer = await ADSecurityScanner.Core.Reporting.Anonymizer.BuildAsync(adapter, cancellationToken);
            notes = notes.Concat(report.Anonymizer.Unread.Select(what => $"Not read for the anonymization: {what}. Names from there can still be in the files. Check the files before you pass them on.")).ToList();
        }

        report.SetCollectionWarnings(adapter.CollectionWarnings.Concat(notes));

        report.MarkCompleted();
        return report;
    }

    /// <summary>An active exception turns a failed or warned check into an accepted risk: it stays visible, but leaves the posture index.</summary>
    internal static void ApplyException(CheckResult result, RiskExceptionList exceptions, DateOnly today)
    {
        if (result.Outcome is not (CheckOutcome.Fail or CheckOutcome.Warning) || exceptions.ForCheck(result.Definition.Id) is not { } exception || exception.IsExpired(today))
        {
            return;
        }

        result.Acceptance = new RiskAcceptance(exception.Reason, exception.Owner, exception.ApprovedBy, exception.Expires, result.Outcome);
        result.Outcome = CheckOutcome.Accepted;
    }

    /// <summary>A check that read a list which broke off: its findings are real, but it cannot prove that there are none.</summary>
    private static CheckResult LimitToIncompleteData(CheckResult result)
    {
        if (result.Outcome == CheckOutcome.Pass)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Assessment = CheckAssessment.NotReadable;
            result.Summary = "The collection of the accounts or groups broke off. Nothing was found in the part that was read, but the rest is unknown.";
        }
        else if (result.Outcome is CheckOutcome.Fail or CheckOutcome.Warning)
        {
            result.Assessment = CheckAssessment.Partial;
        }

        return result;
    }

    /// <summary>
    /// Reads the domain and forest name once so that every report names the assessed domain, also when it was not given
    /// on the command line. A failure here never stops the assessment.
    /// </summary>
    private static async Task ResolveDomainAsync(AssessmentReport report, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken)
    {
        try
        {
            var info = await adapter.GetDomainInfoAsync(cancellationToken);
            report.SetDomain(info.DomainName, info.ForestName);
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            // the checks report missing domain data themselves
        }
    }

    private static async Task<CheckResult> ExecuteCheckAsync(
        IHealthCheck check,
        AssessmentContext context,
        IActiveDirectoryAdapter adapter,
        CancellationToken cancellationToken)
    {
        if (context.Passive && check is IRequiresActiveProbe probe)
        {
            return new CheckResult(check.Definition)
            {
                Outcome = CheckOutcome.NotApplicable,
                Summary = $"Skipped in passive mode: the check {probe.ProbeDescription}.",
                TechnicalBackground = "Passive mode (--passive) reads only the directory and SYSVOL and opens no connection to individual servers. Run without --passive to assess this check."
            };
        }

        try
        {
            var incompleteBefore = adapter.IncompleteReads;
            var result = await check.ExecuteAsync(context, adapter, cancellationToken);
            return adapter.IncompleteReads == incompleteBefore ? result : LimitToIncompleteData(result);
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            // The stack trace goes to the console, not into the report: it carries build machine paths and is of no use to the reader.
            Console.Error.WriteLine($"[AssessmentEngine] {check.Definition.Id} failed: {ex}");
            return new CheckResult(check.Definition)
            {
                Outcome = CheckOutcome.Error,
                RiskScore = 0,
                Summary = $"Execution failure: {ex.GetType().Name}: {ex.Message}",
                TechnicalBackground = $"The check could not run and is not part of the posture index. {ex.GetType().Name}: {ex.Message}"
            };
        }
    }
}
