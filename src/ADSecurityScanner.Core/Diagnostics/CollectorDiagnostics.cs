using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Diagnostics;

/// <summary>
/// Runs every collector once and reports how much data it returned. Use it for the first run against a real domain: a
/// collector that returns zero items (or "no data") is the first place to look when a check reports "not applicable".
/// </summary>
public static class CollectorDiagnostics
{
    public static async Task<IReadOnlyList<string>> RunAsync(IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var lines = new List<string>();

        async Task Probe(string name, Func<Task<string>> collect)
        {
            var started = DateTime.UtcNow;
            try
            {
                var summary = await collect();
                lines.Add($"{name,-34} {summary} ({(DateTime.UtcNow - started).TotalSeconds:0.0}s)");
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                lines.Add($"{name,-34} FAILED: {ex.GetType().Name}: {ex.Message}");
            }
        }

        await Probe("Domain information", async () =>
        {
            var d = await adapter.GetDomainInfoAsync(cancellationToken);
            return d.HasData
                ? $"{d.DomainName} (forest {d.ForestName}), DFL {d.DomainFunctionalLevel}, FFL {d.ForestFunctionalLevel}, krbtgt set {d.KrbtgtPasswordLastSet:yyyy-MM-dd}, schema {d.SchemaVersion}"
                : "no data";
        });
        await Probe("User accounts", async () =>
        {
            var u = await adapter.GetUserAccountsAsync(cancellationToken);
            return $"{u.Count} accounts, {u.Count(x => x.IsAdminCount)} with adminCount, {u.Count(x => x.ServicePrincipalNames.Count > 0)} with SPN, {u.Count(x => x.SidHistory.Count > 0)} with sIDHistory";
        });
        await Probe("Computer accounts", async () =>
        {
            var c = await adapter.GetComputerAccountsAsync(cancellationToken);
            return $"{c.Count} accounts, {c.Count(x => x.IsDomainController)} domain controllers, {c.Count(x => x.HasLapsPassword)} with LAPS";
        });
        await Probe("Domain controllers", async () =>
        {
            var dcs = await adapter.GetDomainControllersAsync(cancellationToken);
            return $"{dcs.Count} controllers ({dcs.Count(x => x.IsReadOnly)} read-only), {dcs.Count(x => x.FsmoRoles.Count > 0)} hold FSMO roles, {dcs.Count(x => x.Owner is not null)} with readable owner";
        });
        await Probe("Well-known accounts", async () =>
        {
            var accounts = await adapter.GetWellKnownAccountsAsync(cancellationToken);
            return $"{accounts.Count} accounts: " + string.Join(", ", accounts.Select(x => $"{x.SamAccountName} (RID {x.Rid})"));
        });
        await Probe("Trusts", async () =>$"{(await adapter.GetDomainTrustsAsync(cancellationToken)).Count} trusts");
        await Probe("Privileged groups", async () =>
        {
            var g = await adapter.GetPrivilegedGroupsAsync(cancellationToken);
            return $"{g.Count} groups: " + string.Join(", ", g.Select(x => $"{x.Name} ({x.EffectiveUsers.Count})"));
        });
        await Probe("Fine-grained password policies", async () => $"{(await adapter.GetFineGrainedPasswordPoliciesAsync(cancellationToken)).Count} policies");
        await Probe("Directory ACLs", async () =>
        {
            var a = await adapter.GetDirectoryAclsAsync(cancellationToken);
            return $"{a.Count} objects, {a.Sum(x => x.Entries.Count)} entries; kinds: " +
                   string.Join(", ", a.GroupBy(x => x.Kind).Select(k => $"{k.Key} {k.Count()}"));
        });
        await Probe("SYSVOL ACLs", async () =>
        {
            var a = await adapter.GetSysvolAclsAsync(cancellationToken);
            return $"{a.Count} folders, {a.Sum(x => x.Entries.Count)} entries";
        });
        await Probe("Group Policy settings", async () =>
        {
            var p = await adapter.GetPolicySettingsAsync(cancellationToken);
            return p.HasData
                ? $"{p.Gpos.Count} GPOs, {p.Gpos.Sum(x => x.Values.Count)} registry values, {p.Containers.Count} linked containers. {p.Detail}"
                : $"no data. {p.Detail}";
        });
        await Probe("GPP passwords (SYSVOL scan)", async () =>
        {
            var g = await adapter.GetGppCredentialsAsync(cancellationToken);
            return g.HasData ? $"{g.FilesScanned} files scanned, {g.Findings.Count} stored passwords. {g.Detail}" : $"no data. {g.Detail}";
        });
        await Probe("AD CS (templates, CAs)", async () =>
        {
            var c = await adapter.GetCertificateServicesAsync(cancellationToken);
            return c.HasData
                ? $"{c.Authorities.Count} enterprise CA(s), {c.Templates.Count} templates ({c.Templates.Count(t => t.PublishedOn.Count > 0)} published), {c.ContainerAcls.Count} container ACLs. {c.Detail}"
                : $"no data. {c.Detail}";
        });
        await Probe("CA certificates", async () =>
        {
            var c = await adapter.GetCaCertificatesAsync(cancellationToken);
            return $"{c.Count} certificate(s): " + string.Join(", ", c.GroupBy(x => x.Store).Select(g => $"{g.Key} {g.Count()}"));
        });
        await Probe("RODC password replication", async () =>
        {
            var r = await adapter.GetRodcPoliciesAsync(cancellationToken);
            return $"{r.Count} read-only domain controller(s)" + (r.Count > 0 ? ": " + string.Join(", ", r.Select(x => $"{x.Name} (allowed {x.Allowed.Count}, denied {x.Denied.Count}, cached {x.RevealedAccounts.Count})")) : string.Empty);
        });
        await Probe("Auditing entries (SACL), DNS zones, AD FS, Configuration Manager", async () =>
        {
            var all = await adapter.GetDirectoryAclsAsync(cancellationToken);
            var audited = all.Where(a => a.Kind is DirectoryAclKind.DomainRoot or DirectoryAclKind.AdminSdHolder or DirectoryAclKind.PrivilegedGroup or DirectoryAclKind.DomainControllersOu or DirectoryAclKind.DnsZone).ToList();
            var readable = audited.Count(a => a.AuditCollected);
            return $"{readable} of {audited.Count} audited objects have a readable SACL" + (readable < audited.Count ? " (the security privilege is required)" : string.Empty)
                   + $"; {all.Count(a => a.Kind == DirectoryAclKind.DnsZone)} DNS zone(s), {all.Count(a => a.Kind == DirectoryAclKind.FederationKey)} AD FS object(s), {all.Count(a => a.Kind == DirectoryAclKind.ConfigurationManager)} Configuration Manager object(s)";
        });
        await Probe("TLS endpoints (LDAPS, CA web enrollment)", async () =>
        {
            var endpoints = await adapter.GetTlsEndpointsAsync(cancellationToken);
            var ok = endpoints.Count(e => e.Certificate is not null);
            return $"{endpoints.Count} endpoint(s), {ok} completed a handshake: " + string.Join(", ", endpoints.Select(e => $"{e.Host}:{e.Port} " + (e.Reachable ? (e.Certificate is null ? "no handshake" : string.Join("/", e.Protocols.Where(p => p.Result == TlsProtocolResult.Accepted).Select(p => p.Protocol.Replace("TLS ", string.Empty)))) : "unreachable")));
        });
        await Probe("CA hosts (registry, web enrollment)", async () =>
        {
            var hosts = await adapter.GetCaHostsAsync(cancellationToken);
            return $"{hosts.Count} CA host(s): " + string.Join("; ", hosts.Select(h => $"{h.Name} registry {(h.HasRegistryData ? "read" : "not readable")}, {h.Permissions.Count} permission entries, web enrollment {(h.WebEnrollment is null ? "not probed" : h.WebEnrollment.IsInstalled ? "installed" : "absent")}" + (h.Detail is null ? string.Empty : " (" + h.Detail + ")")));
        });
        await Probe("Extended inventory (OUs, groups, schema, DNS, printers, BitLocker)", async () =>
        {
            var e = await adapter.GetExtendedDirectoryInfoAsync(cancellationToken);
            return e.HasData
                ? $"{e.OrganizationalUnits.Count} OUs, {e.Groups.Count} groups, {e.SchemaObjects.Count} schema objects, {e.DnsRecords.Count} DNS records, {e.Printers.Count} printers, {e.BitLockerKeys.Count} computers with BitLocker keys, {e.SiteLinks.Count} site links, {e.AuthenticationSilos.Count} authentication silos" + (e.Unreadable.Count > 0 ? $"; unreadable: {string.Join(", ", e.Unreadable)}" : string.Empty)
                : "no data";
        });
        await Probe("Netlogon enforcement (Zerologon)", async () =>
        {
            var n = await adapter.GetNetlogonEnforcementAsync(cancellationToken);
            return $"{n.Count} domain controller(s), {n.Count(x => x.HasData)} readable, {n.Count(x => x.FullSecureChannelProtection == 0)} with FullSecureChannelProtection=0";
        });
        await Probe("Certificate mapping (KDC/Schannel)", async () =>
        {
            var m = await adapter.GetCertificateMappingStatusAsync(cancellationToken);
            return $"{m.Count} domain controller(s), {m.Count(x => x.HasData)} readable";
        });
        await Probe("Group Policy objects (permissions)", async () => $"{(await adapter.GetGroupPolicyObjectsAsync(cancellationToken)).Count} GPOs");
        await Probe("GPO content (scripts, tasks, packages, SYSVOL state)", async () =>
        {
            var c = await adapter.GetGpoContentAsync(cancellationToken);
            return c.HasData
                ? $"{c.Gpos.Count} GPO folders ({c.Gpos.Count(g => !g.FolderExists)} missing, {c.Gpos.Count(g => g.Unreadable)} unreadable), {c.Items.Count} scripts/tasks/copies/packages ({c.Items.Count(i => i.Acl is not null)} with a readable ACL), {c.OrphanedFolders.Count} orphaned folders, {c.MorphedItems.Count} replication leftovers, {c.FilesScanned} files read. {c.Detail}"
                : $"no data. {c.Detail}";
        });
        await Probe("Managed service accounts (gMSA, dMSA)", async () =>
        {
            var m = await adapter.GetManagedServiceAccountsAsync(cancellationToken);
            return m.HasData
                ? $"{m.Accounts.Count(a => a.Kind == ManagedServiceAccountKind.Group)} group, {m.Accounts.Count(a => a.Kind == ManagedServiceAccountKind.Delegated)} delegated; {m.Accounts.Count(a => a.PrivilegedGroups.Count > 0)} in privileged groups, {m.Accounts.Count(a => a.PasswordReadersCollected)} with readable password readers. {m.Detail}"
                : $"no data. {m.Detail}";
        });
        await Probe("SMB signing", async () =>
        {
            var s = await adapter.GetSmbSigningStatusAsync(cancellationToken);
            return s.HasData ? $"server required: {s.ServerSigningRequired}, client required: {s.ClientSigningRequired}. {s.Detail}" : $"no data. {s.Detail}";
        });

        // the collectors behind the legacy status objects: every one of them can fail or return "no data" on its own
        static string State(bool hasData, string? detail) => hasData ? "data" + Tail(detail) : "no data" + Tail(detail);
        static string Tail(string? detail) => string.IsNullOrWhiteSpace(detail) ? string.Empty : ". " + detail;

        await Probe("Domain controller replication", async () =>
        {
            var r = await adapter.GetDomainControllerReplicationStatusAsync(cancellationToken);
            return $"{r.Count} domain controller(s), {r.Count(x => x.HasReplicationErrors)} with replication errors";
        });
        await Probe("Password policy", async () =>
        {
            var p = await adapter.GetPasswordPolicyAsync(cancellationToken);
            return $"length {p.MinimumPasswordLength}, history {p.PasswordHistory}, max age {(p.MaximumPasswordAge == TimeSpan.Zero ? "never expires" : p.MaximumPasswordAge.TotalDays.ToString("0", System.Globalization.CultureInfo.InvariantCulture) + " days")}";
        });
        await Probe("LDAP signing / channel binding", async () =>
        {
            var l = await adapter.GetLdapSecuritySettingsAsync(cancellationToken);
            return l.HasData ? $"signing required: {l.LdapSigningRequired}, channel binding: {l.LdapChannelBindingEnabled}. {l.Detail}" : $"no data. {l.Detail}";
        });
        await Probe("Protocol settings (LM, NTLMv1, SMB1, TLS)", async () =>
        {
            var p = await adapter.GetInfrastructureProtocolsAsync(cancellationToken);
            return p.HasData ? $"{p.AdditionalFindings.Count} finding(s) from policy" : "no data";
        });
        await Probe("Audit policy", async () => { var a = await adapter.GetAuditPolicyStatusAsync(cancellationToken); return State(a.HasData, a.Detail); });
        await Probe("RDP policy", async () => { var r = await adapter.GetRdpSecurityStatusAsync(cancellationToken); return State(r.HasData, r.Detail); });
        await Probe("UNC hardening", async () => { var u = await adapter.GetUncHardeningStatusAsync(cancellationToken); return State(u.HasData, u.Detail); });
        await Probe("Script engine policy", async () => { var s = await adapter.GetScriptEnginePolicyStatusAsync(cancellationToken); return State(s.HasData, s.Detail); });
        await Probe("Name resolution policy", async () => { var n = await adapter.GetNameResolutionPolicyStatusAsync(cancellationToken); return State(n.HasData, n.Detail); });
        await Probe("DNS zones", async () => { var d = await adapter.GetDnsZoneSecurityStatusAsync(cancellationToken); return d.HasData ? $"{d.Zones.Count} zone(s)" + Tail(d.Detail) : "no data" + Tail(d.Detail); });
        await Probe("SYSVOL replication", async () => { var s = await adapter.GetSysvolReplicationStatusAsync(cancellationToken); return State(s.HasData, s.Detail); });
        await Probe("LDAP client discovery", async () => { var l = await adapter.GetLdapClientDiscoveryStatusAsync(cancellationToken); return State(l.HasData, l.Detail); });
        await Probe("Domain controller backups", async () => $"{(await adapter.GetDomainControllerBackupsAsync(cancellationToken)).Count} domain controller(s)");
        await Probe("AD sites", async () => $"{(await adapter.GetActiveDirectorySitesAsync(cancellationToken)).Count} site(s)");
        await Probe("Domain controller services", async () => $"{(await adapter.GetDomainControllerServiceStatusAsync(cancellationToken)).Count} domain controller(s) reachable");

        if (adapter.CollectionWarnings.Count > 0)
        {
            lines.Add(string.Empty);
            lines.Add($"{adapter.CollectionWarnings.Count} collection warning(s):");
            lines.AddRange(adapter.CollectionWarnings.Select(w => "  - " + w));
        }

        return lines;
    }
}
