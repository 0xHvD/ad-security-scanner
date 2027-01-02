using Microsoft.Win32;

namespace ADSecurityScanner.Core.Adapters.Helpers;

/// <summary>
/// Opens the registry of another computer with a time limit. <see cref="RegistryKey.OpenRemoteBaseKey(RegistryHive, string)"/> has no
/// timeout of its own: a controller that drops the connection would otherwise hold the assessment for the TCP timeout (about 20 s per
/// attempt), and the checks ask for several values per controller.
/// </summary>
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
internal static class RemoteRegistry
{
    /// <summary>How long a remote registry connection may take to open.</summary>
    public static TimeSpan OpenTimeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <exception cref="TimeoutException">The host did not answer within <see cref="OpenTimeout"/>.</exception>
    public static RegistryKey Open(string host) => Open(host, () => RegistryKey.OpenRemoteBaseKey(RegistryHive.LocalMachine, host), OpenTimeout);

    internal static RegistryKey Open(string host, Func<RegistryKey> open, TimeSpan timeout)
    {
        var task = Task.Run(open);
        // WaitAny does not throw: GetResult then gives the error of the connection itself, not an AggregateException around it
        if (Task.WaitAny(new Task[] { task }, timeout) == 0)
        {
            return task.GetAwaiter().GetResult();
        }

        // the connection attempt is abandoned; a key that still arrives later is closed so that no handle leaks
        task.ContinueWith(t =>
        {
            if (t.Status == TaskStatus.RanToCompletion)
            {
                t.Result?.Dispose();
            }
            else
            {
                _ = t.Exception;   // observed: an abandoned failure must not surface as an unobserved exception
            }
        }, TaskScheduler.Default);
        throw new TimeoutException($"{host} did not answer the remote registry request within {timeout.TotalSeconds:0} seconds.");
    }
}

/// <summary>Runs work for many hosts, a few at a time.</summary>
internal static class LimitedParallel
{
    public static async Task<List<TResult>> SelectAsync<TIn, TResult>(IEnumerable<TIn> items, Func<TIn, Task<TResult>> work, int maxParallel, CancellationToken cancellationToken)
    {
        using var gate = new SemaphoreSlim(Math.Max(1, maxParallel));
        var tasks = items.Select(async item =>
        {
            await gate.WaitAsync(cancellationToken);
            try
            {
                return await work(item);
            }
            finally
            {
                gate.Release();
            }
        }).ToList();
        return (await Task.WhenAll(tasks)).ToList();   // the order of the input is kept
    }
}
