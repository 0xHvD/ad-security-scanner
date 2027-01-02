using System.Reflection;
using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Adapters;
using ADSecurityScanner.Core.Checks.DomainController;
using ADSecurityScanner.Core.Checks.GroupPolicy;
using ADSecurityScanner.Core.Checks.Operations;
using ADSecurityScanner.Core.Checks.PrivilegedAccess;
using ADSecurityScanner.Core.Execution;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>Data that could not be read never looks like a clean result, and never costs the findings of the whole run.</summary>
public class UnreadableDataTests
{
    private static readonly AssessmentContext Context = AssessmentContext.FromCommandLine(new[] { "--simulate" });

    /// <summary>The simulation, with the named collectors answered by <see cref="Answer"/> (an empty list when it returns <c>null</c>).</summary>
    public class Proxy : DispatchProxy
    {
        private readonly SimulationActiveDirectoryAdapter _inner = new(null);

        public HashSet<string> Collectors { get; } = new();
        public Func<MethodInfo, object?> Answer { get; set; } = _ => null;
        public string[] Warnings { get; set; } = Array.Empty<string>();
        public bool BrokenOff { get; set; }
        public int Reads { get; private set; }

        protected override object? Invoke(MethodInfo? method, object?[]? args)
        {
            switch (method!.Name)
            {
                case "get_CollectionWarnings": return Warnings;
                case "get_IncompleteReads": return Reads;
            }

            if (!Collectors.Contains(method.Name))
            {
                return method.Invoke(_inner, args);
            }

            if (BrokenOff)
            {
                Reads++;
                return method.Invoke(_inner, args);
            }

            return Answer(method) ?? EmptyList(method);
        }

        private static object EmptyList(MethodInfo method)
        {
            var list = method.ReturnType.GetGenericArguments()[0];
            var empty = Array.CreateInstance(list.GetGenericArguments()[0], 0);
            return typeof(Task).GetMethod(nameof(Task.FromResult))!.MakeGenericMethod(list).Invoke(null, new object[] { empty })!;
        }
    }

    private static (IActiveDirectoryAdapter Adapter, Proxy Proxy) Create(params string[] collectors)
    {
        var adapter = DispatchProxy.Create<IActiveDirectoryAdapter, Proxy>();
        var proxy = (Proxy)(object)adapter;
        proxy.Collectors.UnionWith(collectors);
        return (adapter, proxy);
    }

    private static Task<AssessmentReport> RunAsync(IActiveDirectoryAdapter adapter, params string[] options) =>
        new AssessmentEngine(CheckRegistry.CreateDefaultChecks(), new Factory(adapter)).RunAsync(AssessmentContext.FromCommandLine(options.Prepend("--simulate").ToArray()));

    private sealed class Factory(IActiveDirectoryAdapter adapter) : IActiveDirectoryAdapterFactory
    {
        public IActiveDirectoryAdapter Create(AssessmentContext context) => adapter;
    }

    public static TheoryData<string> ListCollectors()
    {
        var data = new TheoryData<string>();
        foreach (var method in typeof(IActiveDirectoryAdapter).GetMethods().Where(m => m.GetParameters().Length == 1 && m.ReturnType.IsGenericType
                     && m.ReturnType.GetGenericArguments()[0] is { IsGenericType: true } list && list.GetGenericTypeDefinition() == typeof(IReadOnlyCollection<>)))
        {
            // an empty list of trusts is a real answer: the live adapter throws when it cannot read them
            if (method.Name != nameof(IActiveDirectoryAdapter.GetDomainTrustsAsync))
            {
                data.Add(method.Name);
            }
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(ListCollectors))]
    public async Task No_finding_turns_into_a_full_pass_when_a_collector_returns_nothing(string collector)
    {
        var before = (await RunAsync(Create().Adapter)).Results.ToDictionary(r => r.Definition.Id, r => r.Outcome);
        var after = await RunAsync(Create(collector).Adapter);

        Assert.Empty(after.Results
            .Where(r => r.Outcome == CheckOutcome.Pass && r.EffectiveAssessment == CheckAssessment.Complete && before[r.Definition.Id] is CheckOutcome.Fail or CheckOutcome.Warning)
            .Select(r => r.Definition.Id));
    }

    [Fact]
    public async Task A_check_that_read_a_list_which_broke_off_keeps_its_findings_but_cannot_pass()
    {
        var (adapter, proxy) = Create(nameof(IActiveDirectoryAdapter.GetUserAccountsAsync), nameof(IActiveDirectoryAdapter.GetComputerAccountsAsync));
        var before = (await RunAsync(Create().Adapter)).Results.ToDictionary(r => r.Definition.Id);
        proxy.BrokenOff = true;
        var after = (await RunAsync(adapter)).Results.ToDictionary(r => r.Definition.Id);

        var changed = after.Values.Where(r => r.Outcome != before[r.Definition.Id].Outcome).ToList();
        Assert.All(changed, r => Assert.Equal((CheckOutcome.Pass, CheckOutcome.NotApplicable), (before[r.Definition.Id].Outcome, r.Outcome)));
        Assert.Equal((CheckOutcome.Fail, CheckAssessment.Partial), (after["AD-0317"].Outcome, after["AD-0317"].EffectiveAssessment));
        Assert.Equal(before["AD-0603"].EffectiveAssessment, after["AD-0603"].EffectiveAssessment);   // does not read accounts
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Gpos_without_readable_permissions_are_not_reported_as_safe(bool all)
    {
        var gpos = await new SimulationActiveDirectoryAdapter(null).GetGroupPolicyObjectsAsync();
        var safe = gpos.First(g => g.DirectoryPermissions.Count > 0);
        var hidden = new GroupPolicyObject(Guid.NewGuid(), "Hidden", AdministrativeTier.Tier0, Array.Empty<string>(), Array.Empty<GpoPermissionEntry>(), Array.Empty<GpoPermissionEntry>(), Array.Empty<LocalGroupPolicyAction>());
        var readable = new GroupPolicyObject(safe.Id, safe.Name, safe.Tier, safe.LinkedTargets, safe.DirectoryPermissions.Where(p => !p.HasWriteAccess).ToList(), Array.Empty<GpoPermissionEntry>(), safe.LocalGroupActions);
        IReadOnlyCollection<GroupPolicyObject> list = all ? new[] { hidden } : new[] { hidden, readable };
        var (adapter, proxy) = Create(nameof(IActiveDirectoryAdapter.GetGroupPolicyObjectsAsync));
        proxy.Answer = _ => Task.FromResult(list);

        var tampering = await new GpoTamperingSurfaceCheck().ExecuteAsync(Context, adapter);
        var permissions = await new GpoPermissionsCheck().ExecuteAsync(Context, adapter);

        Assert.Equal(all ? CheckOutcome.NotApplicable : CheckOutcome.Pass, tampering.Outcome);
        Assert.Equal(all ? CheckAssessment.NotReadable : CheckAssessment.Partial, tampering.EffectiveAssessment);
        Assert.NotEqual(CheckAssessment.Complete, permissions.EffectiveAssessment);
    }

    [Theory]
    [InlineData(2, 0, CheckOutcome.NotApplicable, CheckAssessment.NotReadable)]
    [InlineData(1, 0, CheckOutcome.Pass, CheckAssessment.Partial)]
    [InlineData(1, 1, CheckOutcome.Fail, CheckAssessment.Partial)]
    public async Task A_controller_whose_replication_cannot_be_read_is_no_replication_failure(int unknown, int failing, CheckOutcome outcome, CheckAssessment assessment)
    {
        IReadOnlyCollection<DomainControllerReplicationStatus> states = Enumerable.Range(1, 2)
            .Select(i => new DomainControllerReplicationStatus($"DC{i}", i > unknown && failing > 0, i <= unknown ? "Access is denied." : null) { IsKnown = i > unknown })
            .ToList();
        var (adapter, proxy) = Create(nameof(IActiveDirectoryAdapter.GetDomainControllerReplicationStatusAsync));
        proxy.Answer = _ => Task.FromResult(states);

        var result = await new DcReplicationStatusCheck().ExecuteAsync(Context, adapter);

        Assert.Equal((outcome, assessment), (result.Outcome, result.EffectiveAssessment));
    }

    [Fact]
    public async Task Unreadable_read_only_controllers_are_not_reported_as_missing()
    {
        var (adapter, proxy) = Create(nameof(IActiveDirectoryAdapter.GetRodcPoliciesAsync));
        proxy.Warnings = new[] { CollectionMessages.RodcsUnreadable + ": Access is denied." };

        foreach (IHealthCheck check in new IHealthCheck[] { new RodcPasswordReplicationCheck(), new OrphanedRodcKrbtgtCheck() })
        {
            var result = await check.ExecuteAsync(Context, adapter);
            Assert.Equal(CheckOutcome.NotApplicable, result.Outcome);
            Assert.StartsWith("The collection returned no data", result.Summary);
        }
    }

    [Fact]
    public async Task An_anonymized_run_survives_unreadable_trusts_and_says_so()
    {
        var (adapter, proxy) = Create(nameof(IActiveDirectoryAdapter.GetDomainTrustsAsync));
        proxy.Answer = _ => Task.FromException<IReadOnlyCollection<DomainTrustInfo>>(new InvalidOperationException("The trusts could not be read."));

        var report = await RunAsync(adapter, "--anonymize");

        Assert.NotNull(report.Anonymizer);
        Assert.Contains(report.CollectionWarnings, w => w.StartsWith("Not read for the anonymization: trusts", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_run_in_which_every_collector_fails_still_ends_with_a_result_for_every_check()
    {
        var all = typeof(IActiveDirectoryAdapter).GetMethods().Where(m => typeof(Task).IsAssignableFrom(m.ReturnType)).ToList();
        var (adapter, proxy) = Create(all.Select(m => m.Name).ToArray());
        proxy.Answer = method => typeof(Task).GetMethods().Single(m => m.Name == nameof(Task.FromException) && m.IsGenericMethod)
            .MakeGenericMethod(method.ReturnType.GetGenericArguments()[0]).Invoke(null, new object[] { new InvalidOperationException("not available") });

        var report = await RunAsync(adapter, "--anonymize");

        Assert.Equal(CheckRegistry.CreateDefaultChecks().Count(), report.Results.Count);
        Assert.DoesNotContain(report.Results, r => r.Outcome is CheckOutcome.Pass or CheckOutcome.Fail or CheckOutcome.Warning);
    }
}
