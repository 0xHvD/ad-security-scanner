using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Exceptions;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// Base of the Windows 11 baseline checks (AD-0929 to AD-0936): the CIS Windows 11 Enterprise Benchmark compared with the policy that applies to
/// the Windows 11 computers of the domain. Every build (22H2, 23H2, 24H2, 25H2, 26H2) that has computers is evaluated for the OUs the
/// computers are in; a setting is reported with the builds that are affected.
/// </summary>
public abstract class GpoWindows11BaselineCheck : GpoBaselineCheck
{
    protected override BaselineBenchmark Benchmark => BaselineCatalog.CisWindows11;

    protected override string Target => "Windows 11 computers";

    protected override string Placement => "a hardening GPO linked to the OUs of the Windows 11 computers (or to the domain)";

    /// <summary>Only the domain controllers are compared with two baselines.</summary>
    protected override string OtherBaselineNote(BaselineSetting setting) => string.Empty;

    protected override string NothingToAssess => "No enabled Windows 11 computer of the builds 22H2, 23H2, 24H2, 25H2 or 26H2 was found in the directory.";

    protected override async Task<IReadOnlyList<BaselineReport>> EvaluateAsync(IActiveDirectoryAdapter adapter, PolicySettingsSnapshot policy, DomainInfo domain, RiskExceptionList exceptions, CancellationToken cancellationToken)
    {
        var computers = await adapter.GetComputerAccountsAsync(cancellationToken);
        return ClientBaselineBuilder.Build(Benchmark, policy, domain, computers, exceptions);
    }
}
