using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Abstractions;

/// <summary>
/// Defines a single Active Directory health or security assessment.
/// </summary>
public interface IHealthCheck
{
    CheckDefinition Definition { get; }

    Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default);
}
