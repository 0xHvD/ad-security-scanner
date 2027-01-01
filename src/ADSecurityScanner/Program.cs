using ADSecurityScanner.Core.Cli;

namespace ADSecurityScanner;

/// <summary>AD security check over all audit areas (PG01 to PG13 of CHECKS.md).</summary>
internal static class Program
{
    /// <summary>Exit codes: 0 done, 1 error, 2 invalid command line, 3 done but too little could be assessed for a grade, 4 done, open findings (--fail-on).</summary>
    private static Task<int> Main(string[] args) => new ScanRunner().RunAsync(args);
}
