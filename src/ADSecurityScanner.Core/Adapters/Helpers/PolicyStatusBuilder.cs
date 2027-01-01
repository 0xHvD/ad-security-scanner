using ADSecurityScanner.Core.Checks.GroupPolicy;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Adapters.Helpers;

/// <summary>
/// Derives the status objects of the first-generation checks from the effective Group Policy (the same resolver the newer checks use)
/// instead of from the Default Domain Controllers Policy alone. A value that no GPO configures is reported as such and is only turned
/// into a finding when the operating-system default is known to be weak; what Group Policy cannot show stays unknown (<c>null</c>).
/// </summary>
internal static class PolicyStatusBuilder
{
    private const string CredentialsDelegation = @"software\policies\microsoft\windows\credentialsdelegation";
    private const string HardenedPaths = @"software\policies\microsoft\windows\networkprovider\hardenedpaths";
    private const string DnsClient = @"software\policies\microsoft\windows nt\dnsclient";
    private const string ProtectedEventLogging = @"software\policies\microsoft\windows\eventlog\protectedeventlogging";
    private const string SchannelProtocols = @"system\currentcontrolset\control\securityproviders\schannel\protocols";
    private const string ProcessCreationGuid = "0cce922b-69ae-11d9-bed3-505054503030";
    private const string SecurityGroupManagementGuid = "0cce9237-69ae-11d9-bed3-505054503030";

    private static long? Number(PolicySettingsSnapshot policy, bool domainControllers, string key, string name) =>
        (domainControllers ? policy.ForDomainControllers(PolicyHive.Machine, key, name) : policy.ForDomain(PolicyHive.Machine, key, name))?.Value.Number;

    public static AuditPolicyStatus Audit(PolicySettingsSnapshot policy, IReadOnlyCollection<DirectoryObjectAcl> directoryAcls)
    {
        if (!policy.HasData)
        {
            return new AuditPolicyStatus(false, false, false, false, false, false, false, false, false, false, $"Group Policy settings could not be read: {policy.Detail}");
        }

        var watched = directoryAcls
            .Where(a => a.Kind is DirectoryAclKind.DomainRoot or DirectoryAclKind.AdminSdHolder or DirectoryAclKind.PrivilegedGroup or DirectoryAclKind.DomainControllersOu)
            .ToList();
        var saclReadable = watched.Count > 0 && watched.All(a => a.AuditCollected);
        var saclCoverage = saclReadable && watched.All(AuditPolicy.LogsChanges);

        bool Audited(string name, string guid, string legacy) =>
            ((AuditPolicy.EffectiveForDomainControllers(policy, name, guid, legacy) ?? 0) & AuditPolicy.Success) != 0;

        return new AuditPolicyStatus(
            HasData: true,
            ForceAdvancedAuditPolicy: AuditPolicy.LegacyOverridden(policy),
            DirectoryServiceChangesEnabled: AuditPolicy.DirectoryChangesAudited(policy),
            SecurityGroupManagementEnabled: Audited("Security Group Management", SecurityGroupManagementGuid, "auditaccountmanage"),
            ProcessCreationEnabled: Audited("Process Creation", ProcessCreationGuid, "auditprocesstracking"),
            CommandLineLoggingEnabled: Number(policy, true, PolicyKeys.ProcessCreationAudit, "ProcessCreationIncludeCmdLine_Enabled") == 1,
            ScriptBlockLoggingEnabled: Number(policy, true, PolicyKeys.ScriptBlockLogging, "EnableScriptBlockLogging") == 1,
            ModuleLoggingEnabled: Number(policy, true, PolicyKeys.ModuleLogging, "EnableModuleLogging") == 1,
            TranscriptionEnabled: Number(policy, true, PolicyKeys.Transcription, "EnableTranscripting") == 1,
            TierZeroSaclCoverage: saclCoverage,
            Detail: saclReadable ? null : "The SACLs of the Tier 0 objects could not be read (the security privilege is required).")
        {
            SaclReadable = saclReadable
        };
    }

    public static RdpSecurityStatus Rdp(PolicySettingsSnapshot policy, IReadOnlyCollection<GroupPolicyObject> gpos)
    {
        if (!policy.HasData)
        {
            return new RdpSecurityStatus(false, false, false, false, false, false, false, false, Array.Empty<string>(), $"Group Policy settings could not be read: {policy.Detail}");
        }

        var details = new List<string>();

        // Remote Desktop is off on a domain controller unless a policy turns it on (fDenyTSConnections = 0)
        var rdpEnabled = Number(policy, true, PolicyKeys.TerminalServices, "fDenyTSConnections") == 0;
        // Windows Server 2012 and later require NLA by default: only an explicit 0 turns it off
        var nlaOnDc = Number(policy, true, PolicyKeys.TerminalServices, "UserAuthentication") != 0;
        var nlaDomain = Number(policy, false, PolicyKeys.TerminalServices, "UserAuthentication") != 0;

        if (rdpEnabled)
        {
            details.Add("Group Policy enables Remote Desktop on the domain controllers (fDenyTSConnections = 0).");
        }

        var broad = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var action in gpos.SelectMany(g => g.LocalGroupActions)
                     .Where(a => a.GroupName.Contains("Remote Desktop", StringComparison.OrdinalIgnoreCase) && a.ActionType != LocalGroupActionType.Remove))
        {
            foreach (var member in action.Members.Where(PolicyAccounts.IsBroad))
            {
                broad.Add(member);
            }
        }

        var tierOneBroad = broad.Count > 0;

        return new RdpSecurityStatus(
            HasData: true,
            TierZeroRdpEnabled: rdpEnabled,
            TierOneBroadRdp: tierOneBroad,
            NlaRequiredOnTierZero: !rdpEnabled || nlaOnDc,
            NlaRequiredEverywhere: nlaDomain,
            EncryptedRpcRequired: Number(policy, false, PolicyKeys.TerminalServices, "fEncryptRPCTraffic") == 1,
            PromptForPassword: Number(policy, false, PolicyKeys.TerminalServices, "fPromptForPassword") == 1,
            RemoteCredentialGuardRequired: Number(policy, false, CredentialsDelegation, "RestrictedRemoteAdministration") == 1,
            BroadRdpPrincipals: broad.ToArray(),
            Detail: details.Count > 0 ? string.Join("; ", details) : null);
    }

    public static UncHardeningStatus Unc(PolicySettingsSnapshot policy)
    {
        if (!policy.HasData)
        {
            return new UncHardeningStatus(false, false, false, false, false, $"Group Policy settings could not be read: {policy.Detail}");
        }

        var details = new List<string>();

        bool Hardened(string path)
        {
            var value = policy.ForDomain(PolicyHive.Machine, HardenedPaths, path.ToLowerInvariant())?.Value.Text;
            if (string.IsNullOrWhiteSpace(value))
            {
                details.Add($"Hardened UNC path {path} is not configured by Group Policy");
                return false;
            }

            var complete = value.Contains("RequireMutualAuthentication=1", StringComparison.OrdinalIgnoreCase)
                           && value.Contains("RequireIntegrity=1", StringComparison.OrdinalIgnoreCase);
            if (!complete)
            {
                details.Add($"Hardened UNC path {path} is incomplete: {value}");
            }

            return complete;
        }

        var sysvol = Hardened(@"\\*\SYSVOL");
        var netlogon = Hardened(@"\\*\NETLOGON");

        // domain controllers require SMB signing by default; clients (before Windows 11 24H2) do not
        var server = Number(policy, true, PolicyKeys.LanmanServer, "RequireSecuritySignature");
        var client = Number(policy, false, PolicyKeys.LanmanWorkstation, "RequireSecuritySignature");
        var serverRequired = server is null || server == 1;
        if (!serverRequired)
        {
            details.Add("SMB server signing is switched off by Group Policy on the domain controllers");
        }

        if (client != 1)
        {
            details.Add("SMB client signing is not required by Group Policy");
        }

        return new UncHardeningStatus(true, sysvol, netlogon, client == 1, serverRequired, details.Count > 0 ? string.Join("; ", details) : null);
    }

    public static ScriptEnginePolicyStatus ScriptEngines(PolicySettingsSnapshot policy)
    {
        if (!policy.HasData)
        {
            return new ScriptEnginePolicyStatus(false, null, null, null, false, false, Array.Empty<string>(), $"Group Policy settings could not be read: {policy.Detail}");
        }

        // AppLocker rules are stored under SrpV2, a Windows Defender Application Control policy is referenced by ConfigCIPolicyFilePath
        var linked = policy.Containers.SelectMany(c => c.Links.Where(l => l.Enabled).Select(l => l.GpoId)).ToHashSet();
        // AppLocker only counts in enforcement mode (EnforcementMode 1; 0 audits), from the computer configuration of an enabled GPO
        var appControlConfigured = policy.Gpos.Where(g => linked.Contains(g.Id) && g.ComputerConfigurationEnabled).Any(g => g.Values.Any(v =>
            v.Hive == PolicyHive.Machine
            && ((v.Key.StartsWith(@"software\policies\microsoft\windows\srpv2", StringComparison.Ordinal) && v.Name == "enforcementmode" && v.Number == 1)
                || (v.Key == PolicyKeys.DeviceGuard && v.Name == "configcipolicyfilepath"))));

        return new ScriptEnginePolicyStatus(
            HasData: true,
            TierZeroInternetBlocked: null,
            TierOneInternetBlocked: null,
            AppControlEnforced: appControlConfigured ? true : null,
            PowerShellLoggingEnabled: Number(policy, true, PolicyKeys.ScriptBlockLogging, "EnableScriptBlockLogging") == 1,
            ProtectedEventLoggingEnabled: Number(policy, true, ProtectedEventLogging, "EnableProtectedEventLogging") == 1,
            Exceptions: Array.Empty<string>(),
            Detail: appControlConfigured ? null : "No AppLocker or WDAC policy was found in the linked GPOs (it may be deployed another way).");
    }

    public static NameResolutionPolicyStatus NameResolution(PolicySettingsSnapshot policy)
    {
        if (!policy.HasData)
        {
            return new NameResolutionPolicyStatus(false, false, null, null, Array.Empty<string>(), $"Group Policy settings could not be read: {policy.Detail}");
        }

        // LLMNR is on unless "Turn off multicast name resolution" (EnableMulticast = 0) applies to the domain
        var llmnrOff = Number(policy, false, DnsClient, "EnableMulticast") == 0;
        return new NameResolutionPolicyStatus(true, llmnrOff, null, null, Array.Empty<string>(),
            llmnrOff ? null : "No GPO linked to the domain sets EnableMulticast = 0.");
    }

    public static InfrastructureProtocolSettings Protocols(PolicySettingsSnapshot policy)
    {
        if (!policy.HasData)
        {
            return new InfrastructureProtocolSettings(false, false, false, false, false, Array.Empty<string>()) { HasData = false };
        }

        var findings = new List<string>();
        var noLmHash = Number(policy, true, PolicyKeys.Lsa, "NoLMHash");
        var level = Number(policy, true, PolicyKeys.Lsa, "LmCompatibilityLevel");

        var lmHash = noLmHash == 0;   // LM responses (LmCompatibilityLevel) are an authentication issue, not LM hash storage
        if (noLmHash == 0)
        {
            findings.Add("NoLMHash = 0: LM hashes of passwords are stored.");
        }

        if (level is < 3)
        {
            findings.Add($"LmCompatibilityLevel is {level}: LM responses are sent and accepted.");
        }

        // the operating-system default of 3 still accepts NTLMv1
        var ntlmV1 = level is null or < 5;
        if (level is null)
        {
            findings.Add("LmCompatibilityLevel is not configured by Group Policy; the default of 3 still accepts NTLMv1.");
        }
        else if (level < 5)
        {
            findings.Add($"LmCompatibilityLevel is {level}: NTLMv1 is accepted.");
        }

        var smb1 = Number(policy, true, PolicyKeys.LanmanServer, "SMB1") == 1;
        if (smb1)
        {
            findings.Add("Group Policy enables the SMB1 server protocol.");
        }

        bool ServerEnabled(string protocol)
        {
            // any non-zero DWORD enables the protocol; 0xFFFFFFFF is the value that IIS Crypto and the Microsoft documentation write
            var enabled = Number(policy, true, $@"{SchannelProtocols}\{protocol}\server", "Enabled") is { } schannel && schannel != 0;
            if (enabled)
            {
                findings.Add($"Group Policy enables {protocol.ToUpperInvariant()} for server connections.");
            }

            return enabled;
        }

        return new InfrastructureProtocolSettings(lmHash, ntlmV1, smb1, ServerEnabled("tls 1.0"), ServerEnabled("tls 1.1"), findings) { FindingsExplainToggles = true };
    }
}
