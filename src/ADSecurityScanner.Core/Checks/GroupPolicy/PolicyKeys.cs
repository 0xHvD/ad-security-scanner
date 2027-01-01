using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// Registry locations of the policy settings the hardening checks evaluate (all lower case, without hive).
/// </summary>
internal static class PolicyKeys
{
    public const string NtdsParameters = @"system\currentcontrolset\services\ntds\parameters";
    public const string Lsa = @"system\currentcontrolset\control\lsa";
    public const string Msv1 = @"system\currentcontrolset\control\lsa\msv1_0";
    public const string Netlogon = @"system\currentcontrolset\services\netlogon\parameters";
    public const string LanmanServer = @"system\currentcontrolset\services\lanmanserver\parameters";
    public const string LanmanWorkstation = @"system\currentcontrolset\services\lanmanworkstation\parameters";
    public const string WDigest = @"system\currentcontrolset\control\securityproviders\wdigest";
    public const string LsaPolicy = @"software\policies\microsoft\windows\system";
    public const string DeviceGuard = @"software\policies\microsoft\windows\deviceguard";
    public const string WinRmService = @"software\policies\microsoft\windows\winrm\service";
    public const string WinRmClient = @"software\policies\microsoft\windows\winrm\client";
    public const string Installer = @"software\policies\microsoft\windows\installer";
    public const string KdcParameters = @"software\microsoft\windows\currentversion\policies\system\kdc\parameters";
    public const string W32TimeParameters = @"software\policies\microsoft\w32time\parameters";
    public const string W32TimeConfig = @"software\policies\microsoft\w32time\config";
    public const string KerberosParameters = @"software\microsoft\windows\currentversion\policies\system\kerberos\parameters";
    public const string ScriptBlockLogging = @"software\policies\microsoft\windows\powershell\scriptblocklogging";
    public const string ModuleLogging = @"software\policies\microsoft\windows\powershell\modulelogging";
    public const string Transcription = @"software\policies\microsoft\windows\powershell\transcription";
    public const string ProcessCreationAudit = @"software\microsoft\windows\currentversion\policies\system\audit";
    public const string TerminalServices = @"software\policies\microsoft\windows nt\terminal services";
    public const string DefenderAsr = @"software\policies\microsoft\windows defender\windows defender exploit guard\asr";
    public const string DefenderAsrRules = @"software\policies\microsoft\windows defender\windows defender exploit guard\asr\rules";
    public const string NetlogonParameters = @"system\currentcontrolset\services\netlogon\parameters";
    public const string RecoveryConsole = @"software\microsoft\windows nt\currentversion\setup\recoveryconsole";
}

/// <summary>
/// Helpers to read and describe effective policy values.
/// </summary>
internal static class PolicyValues
{
    public static long? Number(EffectivePolicyValue? value) => value?.Value.Number;

    public static string Source(EffectivePolicyValue value) => $"GPO '{value.GpoName}' ({ShortContainer(value.Container)})";

    private static string ShortContainer(string container)
    {
        var parts = container.Split("; ", StringSplitOptions.RemoveEmptyEntries);
        var first = parts.Length == 0 ? container : parts[0].Split(',')[0];
        return parts.Length > 1 ? $"{first} and {parts.Length - 1} more" : first;
    }

    /// <summary>
    /// Describes a value for finding details: "<paramref name="label"/> = 4 via GPO 'X' (DC=…)" or "not configured".
    /// </summary>
    public static string Describe(string label, EffectivePolicyValue? value) =>
        value is null
            ? $"{label}: not configured by Group Policy"
            : $"{label} = {value.Value.Number?.ToString() ?? value.Value.Text} via {Source(value)}";
}
