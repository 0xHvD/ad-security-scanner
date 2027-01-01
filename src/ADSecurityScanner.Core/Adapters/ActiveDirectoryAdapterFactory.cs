using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Adapters;

/// <summary>
/// Creates adapter instances depending on command-line configuration.
/// </summary>
public sealed class ActiveDirectoryAdapterFactory : IActiveDirectoryAdapterFactory
{
    public IActiveDirectoryAdapter Create(AssessmentContext context)
    {
        if (context.UseSimulation)
        {
            IActiveDirectoryAdapter simulated = new SimulationActiveDirectoryAdapter(context.DataSeedPath);
            return context.Passive ? new PassiveActiveDirectoryAdapter(simulated) : simulated;
        }

        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("Live collection needs Windows (System.DirectoryServices); use --simulate on other platforms.");
        }

        IActiveDirectoryAdapter live = new SystemDirectoryServicesAdapter(context.Domain, context.Passive);
        return context.Passive ? new PassiveActiveDirectoryAdapter(live) : live;
    }
}
