using System.Management;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Adapters;

public sealed partial class SystemDirectoryServicesAdapter
{
    // the DCOM connection has no time limit of its own, so a domain controller behind a firewall would block the scan
    private static readonly TimeSpan MaintenanceTimeout = TimeSpan.FromSeconds(30);

    public Task<IReadOnlyCollection<DomainControllerMaintenance>> GetDomainControllerMaintenanceAsync(CancellationToken cancellationToken = default) =>
        Cached("GetDomainControllerMaintenanceAsync", CollectMaintenanceAsync, cancellationToken);

    private async Task<IReadOnlyCollection<DomainControllerMaintenance>> CollectMaintenanceAsync(CancellationToken cancellationToken)
    {
        var controllers = await GetDomainControllersAsync(cancellationToken);
        var results = new System.Collections.Concurrent.ConcurrentBag<DomainControllerMaintenance>();
        await Parallel.ForEachAsync(controllers, new ParallelOptions { MaxDegreeOfParallelism = 8, CancellationToken = cancellationToken }, async (controller, token) =>
        {
            try
            {
                var host = string.IsNullOrWhiteSpace(controller.DnsHostName) ? controller.Name : controller.DnsHostName;
                results.Add(await Task.Run(() => ReadMaintenance(controller.Name, host), token).WaitAsync(MaintenanceTimeout, token));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                Console.Error.WriteLine($"[SystemDirectoryServicesAdapter] Restart and updates of {controller.Name} not read: {Describe(ex)}");
                results.Add(new DomainControllerMaintenance { Name = controller.Name, IsKnown = false });
            }
        });
        return results.ToList();
    }

    private static DomainControllerMaintenance ReadMaintenance(string name, string host)
    {
        var scope = new ManagementScope($@"\\{host}\root\cimv2", new ConnectionOptions { Timeout = MaintenanceTimeout });
        scope.Connect();
        List<TRow> Query<TRow>(string query, Func<ManagementBaseObject, TRow> read)
        {
            using var searcher = new ManagementObjectSearcher(scope, new ObjectQuery(query), new System.Management.EnumerationOptions { Timeout = MaintenanceTimeout });
            using var rows = searcher.Get();
            return rows.Cast<ManagementBaseObject>().Select(row =>
            {
                using (row)
                {
                    return read(row);
                }
            }).ToList();
        }

        var restart = Query("SELECT LastBootUpTime FROM Win32_OperatingSystem", r => r["LastBootUpTime"] as string).FirstOrDefault();
        var (day, ids) = DomainControllerMaintenance.LatestUpdates(Query("SELECT HotFixID, InstalledOn FROM Win32_QuickFixEngineering", r => (r["HotFixID"] as string, r["InstalledOn"] as string)));
        return new DomainControllerMaintenance
        {
            Name = name,
            LastRestart = restart is null ? null : new DateTimeOffset(ManagementDateTimeConverter.ToDateTime(restart)),
            LastUpdate = day,
            Updates = ids
        };
    }
}
