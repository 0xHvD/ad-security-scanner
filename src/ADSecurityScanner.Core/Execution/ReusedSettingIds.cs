namespace ADSecurityScanner.Core.Execution;

/// <summary>
/// Ids of baseline settings whose recommendation number CIS gave to another setting in Windows Server 2022 v5.1.0 (before: v3.0.0) and
/// Windows 11 v5.1.1 (before: v4.0.0). An exception written for the earlier version now accepts the wrong setting.
/// </summary>
public static class ReusedSettingIds
{
    // shortcut: an exception that was checked keeps its note, remove the class when no file from before the change is left
    private static readonly HashSet<string> Ids = new(StringComparer.OrdinalIgnoreCase)
    {
        "CIS-2.2.13", "CIS-2.2.14", "CIS-2.2.15", "CIS-2.2.16", "CIS-2.2.17", "CIS-2.2.19", "CIS-2.2.20", "CIS-2.2.22", "CIS-2.2.23", "CIS-2.2.24",
        "CIS-2.2.25", "CIS-2.2.27", "CIS-2.2.29", "CIS-2.2.30", "CIS-2.2.34", "CIS-2.2.35", "CIS-2.2.36", "CIS-2.2.37", "CIS-2.2.39", "CIS-2.2.40",
        "CIS-2.2.41", "CIS-2.2.42", "CIS-2.2.43", "CIS-2.2.44", "CIS-2.2.45", "CIS-2.2.46", "CIS-2.2.47", "CIS-2.2.48", "CIS-2.3.1.1", "CIS-2.3.1.2",
        "CIS-2.3.1.3", "CIS-2.3.8.2", "CIS-2.3.9.3", "CIS-2.3.9.4", "CIS-18.4.2", "CIS-18.4.3", "CIS-18.4.4", "CIS-18.4.5", "CIS-18.4.6",
        "CIS-18.5.9", "CIS-18.5.10", "CIS-18.5.11", "CIS-18.6.4.1", "CIS-18.6.4.3", "CIS-18.7.8", "CIS-18.7.9", "CIS-18.7.10", "CIS-18.7.11",
        "CIS-18.9.19.2", "CIS-18.9.19.3", "CIS-18.9.19.4", "CIS-18.9.19.5", "CIS-18.9.26.1", "CIS-18.9.26.2", "CIS-18.9.27.1", "CIS-18.9.28.1",
        "CIS-18.10.13.1", "CIS-18.10.14.1", "CIS-18.10.15.1", "CIS-18.10.15.2", "CIS-18.10.58.2", "CIS-18.10.81.1", "CIS-18.10.81.2",
        "CISW11-2.2.9", "CISW11-2.2.10", "CISW11-2.2.11", "CISW11-2.2.12", "CISW11-2.2.13", "CISW11-2.2.15", "CISW11-2.2.16", "CISW11-2.2.17",
        "CISW11-2.2.18", "CISW11-2.2.19", "CISW11-2.2.20", "CISW11-2.2.21", "CISW11-2.2.22", "CISW11-2.2.23", "CISW11-2.2.24", "CISW11-2.2.25",
        "CISW11-2.2.26", "CISW11-2.2.27", "CISW11-2.2.28", "CISW11-2.2.30", "CISW11-2.2.31", "CISW11-2.2.32", "CISW11-2.2.33", "CISW11-2.2.34",
        "CISW11-2.2.35", "CISW11-2.2.36", "CISW11-2.2.37", "CISW11-2.2.38", "CISW11-2.3.7.3", "CISW11-2.3.7.4", "CISW11-2.3.7.5", "CISW11-2.3.7.6",
        "CISW11-2.3.7.7", "CISW11-2.3.7.8", "CISW11-2.3.8.2", "CISW11-2.3.9.3", "CISW11-2.3.9.4", "CISW11-2.3.11.5", "CISW11-2.3.11.6",
        "CISW11-2.3.11.7", "CISW11-2.3.11.8", "CISW11-2.3.11.9", "CISW11-2.3.11.10", "CISW11-2.3.11.11", "CISW11-2.3.11.12", "CISW11-5.10",
        "CISW11-5.11", "CISW11-5.12", "CISW11-5.13", "CISW11-5.14", "CISW11-5.15", "CISW11-5.16", "CISW11-5.17", "CISW11-5.18", "CISW11-5.19",
        "CISW11-5.20", "CISW11-5.21", "CISW11-5.22", "CISW11-5.23", "CISW11-5.24", "CISW11-5.25", "CISW11-5.26", "CISW11-5.27", "CISW11-5.28",
        "CISW11-5.29", "CISW11-5.30", "CISW11-5.31", "CISW11-5.32", "CISW11-5.33", "CISW11-5.34", "CISW11-5.35", "CISW11-5.36", "CISW11-5.37",
        "CISW11-5.38", "CISW11-5.39", "CISW11-5.40", "CISW11-5.41", "CISW11-5.42", "CISW11-18.5.10", "CISW11-18.5.11", "CISW11-18.5.12",
        "CISW11-18.9.19.2", "CISW11-18.9.19.3", "CISW11-18.9.19.4", "CISW11-18.9.19.5", "CISW11-18.9.26.1", "CISW11-18.9.26.2", "CISW11-18.9.27.1",
        "CISW11-18.9.28.1", "CISW11-18.10.16.3", "CISW11-18.10.16.4", "CISW11-18.10.16.5", "CISW11-18.10.16.6", "CISW11-18.10.29.2",
        "CISW11-18.10.29.3", "CISW11-18.10.29.4", "CISW11-18.10.41.1", "CISW11-18.10.50.1", "CISW11-18.10.79.1", "CISW11-18.10.80.1",
        "CISW11-18.10.81.1", "CISW11-18.10.81.2", "CISW11-18.10.82.1", "CISW11-18.10.82.2", "CISW11-18.10.91.1", "CISW11-18.10.93.2.1"
    };

    public static bool Contains(string settingId) => Ids.Contains(settingId);
}
