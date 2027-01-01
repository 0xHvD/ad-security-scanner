using System.Text.Json;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Execution;

/// <summary>One benchmark of the baseline catalog: its name, where it comes from and its settings.</summary>
public sealed record BaselineBenchmark(string Id, string Name, string Source, IReadOnlyList<BaselineSetting> Settings, string Scope = BaselineCatalog.DomainControllerScope);

/// <summary>
/// The GPO baseline catalogs embedded in the assembly: the Microsoft Security Baseline (<c>Resources/gpo-baseline.json</c>) and the
/// CIS Benchmarks for Windows Server 2022, Windows 11 and Microsoft Defender Antivirus (<c>Resources/gpo-baseline-cis*.json</c>).
/// </summary>
public static class BaselineCatalog
{
    public const string MicrosoftId = "microsoft";

    public const string CisId = "cis";

    public const string CisWindows11Id = "cis-win11";

    public const string CisDefenderId = "cis-defender";

    /// <summary>The catalog is compared with the policy of the domain controllers.</summary>
    public const string DomainControllerScope = "domaincontroller";

    /// <summary>The catalog is compared with the policy of the domain-joined workstations (per OU of the computers).</summary>
    public const string WorkstationScope = "workstation";

    private static readonly Lazy<BaselineBenchmark> MicrosoftLoaded = new(() => Load(MicrosoftId, "gpo-baseline.json"));

    private static readonly Lazy<BaselineBenchmark> CisLoaded = new(() => Load(CisId, "gpo-baseline-cis2022.json"));

    private static readonly Lazy<BaselineBenchmark> CisWindows11Loaded = new(() => Load(CisWindows11Id, "gpo-baseline-cis-win11.json"));

    private static readonly Lazy<BaselineBenchmark> CisDefenderLoaded = new(() => Load(CisDefenderId, "gpo-baseline-cis-defender.json"));

    /// <summary>The Microsoft Security Baseline for Windows Server 2022.</summary>
    public static BaselineBenchmark Microsoft => MicrosoftLoaded.Value;

    /// <summary>The CIS Microsoft Windows Server 2022 Benchmark.</summary>
    public static BaselineBenchmark Cis => CisLoaded.Value;

    /// <summary>The CIS Microsoft Windows 11 Enterprise Benchmark, evaluated per Windows 11 build (22H2 to 26H2).</summary>
    public static BaselineBenchmark CisWindows11 => CisWindows11Loaded.Value;

    /// <summary>
    /// The CIS Microsoft Defender Antivirus Benchmark, for the domain controllers and the Windows 11 computers: the Windows benchmarks have had
    /// no Defender settings since v5.
    /// </summary>
    public static BaselineBenchmark CisDefender => CisDefenderLoaded.Value;

    /// <summary>The benchmarks that are compared with the policy of the domain controllers.</summary>
    public static IReadOnlyList<BaselineBenchmark> DomainControllerBenchmarks => new[] { Microsoft, Cis, CisDefender };

    public static IReadOnlyList<BaselineBenchmark> Benchmarks => new[] { Microsoft, Cis, CisWindows11, CisDefender };

    public static BaselineBenchmark ById(string id) => Benchmarks.First(b => b.Id == id);

    private static BaselineBenchmark Load(string id, string resourceName)
    {
        using var stream = typeof(BaselineCatalog).Assembly.GetManifestResourceStream(resourceName);
        if (stream is null)
        {
            Console.Error.WriteLine($"[BaselineCatalog] Embedded resource '{resourceName}' not found.");
            return new BaselineBenchmark(id, string.Empty, string.Empty, Array.Empty<BaselineSetting>());
        }

        return Load(id, stream);
    }

    /// <summary>
    /// Reads a baseline catalog (the layout of <c>Resources/gpo-baseline*.json</c>) from a stream. Unknown fields are ignored, so a catalog
    /// may carry extra data for other tools.
    /// </summary>
    public static BaselineBenchmark Load(string id, Stream stream)
    {
        using var document = JsonDocument.Parse(stream);
        var root = document.RootElement;
        var options = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
        var settings = root.GetProperty("settings").Deserialize<List<BaselineSetting>>(options) ?? new List<BaselineSetting>();
        var scope = root.TryGetProperty("scope", out var scopeElement) ? scopeElement.GetString() ?? DomainControllerScope : DomainControllerScope;
        return new BaselineBenchmark(id, root.GetProperty("benchmark").GetString() ?? string.Empty, root.GetProperty("source").GetString() ?? string.Empty, settings, scope);
    }
}
