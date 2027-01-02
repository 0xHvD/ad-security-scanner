using ADSecurityScanner.Core.Adapters.Helpers;
using ADSecurityScanner.Core.Models;
using Microsoft.Win32;

namespace ADSecurityScanner.Core.Adapters;

// Status objects of the first-generation checks: derived from the effective Group Policy by PolicyStatusBuilder, and the service
// state of the domain controllers from their registry.
public sealed partial class SystemDirectoryServicesAdapter
{
    public async Task<AuditPolicyStatus> GetAuditPolicyStatusAsync(CancellationToken cancellationToken = default) =>
        PolicyStatusBuilder.Audit(await GetPolicySettingsAsync(cancellationToken), await GetDirectoryAclsAsync(cancellationToken));

    public async Task<RdpSecurityStatus> GetRdpSecurityStatusAsync(CancellationToken cancellationToken = default) =>
        PolicyStatusBuilder.Rdp(await GetPolicySettingsAsync(cancellationToken), await GetGroupPolicyObjectsAsync(cancellationToken));

    public async Task<UncHardeningStatus> GetUncHardeningStatusAsync(CancellationToken cancellationToken = default) =>
        PolicyStatusBuilder.Unc(await GetPolicySettingsAsync(cancellationToken));

    public async Task<ScriptEnginePolicyStatus> GetScriptEnginePolicyStatusAsync(CancellationToken cancellationToken = default) =>
        PolicyStatusBuilder.ScriptEngines(await GetPolicySettingsAsync(cancellationToken));

    public async Task<NameResolutionPolicyStatus> GetNameResolutionPolicyStatusAsync(CancellationToken cancellationToken = default) =>
        PolicyStatusBuilder.NameResolution(await GetPolicySettingsAsync(cancellationToken));

    public async Task<InfrastructureProtocolSettings> GetInfrastructureProtocolsAsync(CancellationToken cancellationToken = default) =>
        PolicyStatusBuilder.Protocols(await GetPolicySettingsAsync(cancellationToken));

    public async Task<IReadOnlyCollection<DomainControllerServiceStatus>> GetDomainControllerServiceStatusAsync(CancellationToken cancellationToken = default)
    {
        var controllers = (await GetDomainControllerNamesAsync(cancellationToken)).Where(name => name.Contains('.')).ToList();
        var statuses = await LimitedParallel.SelectAsync(controllers, controller => Task.Run(() =>
        {
            try
            {
                using var hklm = RemoteRegistry.Open(controller);

                // a service runs unless its Start value is 4 (disabled); a missing service key means it is not installed
                bool Enabled(string service)
                {
                    using var key = hklm.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{service}");
                    return key is not null && key.GetValue("Start") is not 4;
                }

                return new DomainControllerServiceStatus(controller, Enabled("Spooler"), Enabled("WebClient"));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                Console.Error.WriteLine($"[SystemDirectoryServicesAdapter] Service state of {controller} not readable: {ex.Message}");
                return null;
            }
        }, cancellationToken), 6, cancellationToken);

        var unreadable = statuses.Count(s => s is null);
        if (unreadable > 0)
        {
            Warn($"Service state not readable on {unreadable} of {controllers.Count} domain controllers (Remote Registry service and rights are required).");
        }

        return statuses.OfType<DomainControllerServiceStatus>().ToList();
    }
}
