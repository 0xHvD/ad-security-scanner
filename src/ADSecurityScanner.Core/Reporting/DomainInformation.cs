using System.Globalization;
using System.Text.RegularExpressions;
using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Localization;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Reporting;

/// <summary>Facts about the domain, the forest and their services (<c>scannerData.domainInformation</c>). They are no findings and have no rating.</summary>
public sealed class DomainInformation
{
    private const string WindowsUpdateKey = @"software\policies\microsoft\windows\windowsupdate";
    private const string EventForwardingKey = @"software\policies\microsoft\windows\eventlog\eventforwarding\subscriptionmanager";

    private DomainInfo? _domain;
    private DomainServicesInfo? _services;
    private IReadOnlyCollection<DomainControllerInfo>? _controllers;
    private IReadOnlyCollection<DomainControllerBackupStatus>? _backups;
    private IReadOnlyCollection<DomainControllerMaintenance>? _maintenance;
    private IReadOnlyCollection<DomainTrustInfo>? _trusts;
    private IReadOnlyCollection<ActiveDirectorySiteInfo>? _sites;
    private IReadOnlyCollection<CaCertificateInfo>? _caCertificates;
    private DnsZoneSecurityStatus? _dns;
    private CertificateServicesInfo? _pki;
    private PolicySettingsSnapshot? _policies;

    private bool _anonymize;
    private readonly Dictionary<string, string> _aliases = new(StringComparer.OrdinalIgnoreCase);

    private DomainInformation()
    {
    }

    public static async Task<DomainInformation> BuildAsync(IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        async Task<TValue?> Read<TValue>(Func<CancellationToken, Task<TValue>> read) where TValue : class
        {
            try
            {
                return await read(cancellationToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                return null;
            }
        }

        return new DomainInformation
        {
            _domain = await Read(adapter.GetDomainInfoAsync),
            _services = await Read(adapter.GetDomainServicesAsync),
            _controllers = await Read(adapter.GetDomainControllersAsync),
            _backups = await Read(adapter.GetDomainControllerBackupsAsync),
            _maintenance = await Read(adapter.GetDomainControllerMaintenanceAsync),
            _trusts = await Read(adapter.GetDomainTrustsAsync),
            _sites = await Read(adapter.GetActiveDirectorySitesAsync),
            _caCertificates = await Read(adapter.GetCaCertificatesAsync),
            _dns = await Read(adapter.GetDnsZoneSecurityStatusAsync),
            _pki = await Read(adapter.GetCertificateServicesAsync),
            _policies = await Read(adapter.GetPolicySettingsAsync)
        };
    }

    internal sealed record Fact(string Label, string Value);

    internal sealed record Table(string Title, string[] Columns, IReadOnlyList<string[]> Rows);

    internal sealed record Tab(string Id, string Title, bool Available, string? Note, IReadOnlyList<Fact> Facts, IReadOnlyList<Table> Tables);

    /// <summary>The tabs in the current language: the directory itself first, then its infrastructure, then the services that use it.</summary>
    internal object ToFindings(bool anonymize)
    {
        _anonymize = anonymize;
        _aliases.Clear();
        return new
        {
            lead = T("Fakten zur Domäne, zur Gesamtstruktur und zu ihren Diensten. Sie fließen nicht in die Bewertung ein. Zu grauen Reitern wurde nichts gefunden, oder die Daten waren nicht lesbar.",
                "Facts about the domain, the forest and their services. They are not part of the rating. For a grey tab nothing was found, or the data was not readable."),
            tabs = new[] { Domain(), Forest(), Trusts(), Controllers(), Backup(), Dns(), Dhcp(), Certificates(), Entra(), Federation(), Exchange(), ConfigurationManager(), Wsus(), EventForwarding() }
        };
    }

    // ---------------------------------------------------------------- the directory

    private Tab Domain()
    {
        if (_domain is not { HasData: true } d)
        {
            return Missing("domain", T("Domäne", "Domain"), false);
        }

        return Make("domain", T("Domäne", "Domain"), true, new Fact[]
        {
            new(T("Domänenname", "Domain name"), Name(d.DomainName)),
            new(T("NetBIOS-Name", "NetBIOS name"), Name(d.NetBiosName)),
            new(T("Domänen-SID", "Domain SID"), Name(d.DomainSid)),
            new(T("Erstellt am", "Created on"), DateAge(d.CreatedAt)),
            new(T("Domänenfunktionsebene", "Domain functional level"), DomainInfo.FunctionalLevels.Describe(d.DomainFunctionalLevel)),
            new(T("Schema-Version", "Schema version"), Schema(d.SchemaVersion)),
            new(T("KRBTGT-Kennwort geändert", "KRBTGT password changed"), d.IsReadable(DomainInfoParts.Krbtgt) ? DateAge(d.KrbtgtPasswordLastSet) : NotReadable),
            new(T("Konto RID 500", "Account RID 500"), Name(d.AdministratorName)),
            new(T("Computerkonten je Benutzer (ms-DS-MachineAccountQuota)", "Computer accounts per user (ms-DS-MachineAccountQuota)"), Number(d.MachineAccountQuota))
        });
    }

    private Tab Forest()
    {
        if (_domain is not { HasData: true } d)
        {
            return Missing("forest", T("Gesamtstruktur", "Forest"), false);
        }

        var roles = (_controllers ?? Array.Empty<DomainControllerInfo>()).SelectMany(c => c.FsmoRoles.Select(r => new[] { r, Name(c.Name) })).OrderBy(r => r[0], StringComparer.Ordinal).ToList();
        return Make("forest", T("Gesamtstruktur", "Forest"), true, new Fact[]
        {
            new(T("Name der Gesamtstruktur", "Forest name"), Name(d.ForestName)),
            new(T("Gesamtstrukturfunktionsebene", "Forest functional level"), DomainInfo.FunctionalLevels.Describe(d.ForestFunctionalLevel)),
            new(T("Domänen", "Domains"), Names(d.ForestDomains)),
            new(T("Zusätzliche UPN-Suffixe", "Additional UPN suffixes"), Unread(DomainServicesInfo.ForestPart) ? NotReadable : Names(_services!.UpnSuffixes)),
            new(T("AD-Papierkorb", "AD Recycle Bin"), d.IsReadable(DomainInfoParts.RecycleBin) ? T(d.RecycleBinEnabled ? "Aktiviert" : "Nicht aktiviert", d.RecycleBinEnabled ? "Enabled" : "Not enabled") : NotReadable),
            new(T("Tombstone-Lebensdauer", "Tombstone lifetime"), d.TombstoneLifetimeDays > 0 ? Days(d.TombstoneLifetimeDays) : "–")
        },
            new Table(T("FSMO-Rollen", "FSMO roles"), new[] { T("Rolle", "Role"), T("Domänencontroller", "Domain controller") }, roles),
            new Table(T("Standorte", "Sites"), new[] { T("Standort", "Site"), T("Subnetze", "Subnets"), "RWDC", "RODC" },
                (_sites ?? Array.Empty<ActiveDirectorySiteInfo>()).OrderBy(s => s.Name, StringComparer.OrdinalIgnoreCase)
                .Select(s => new[] { Name(s.Name), Number(s.SubnetCount), Number(s.WritableDomainControllerCount), Number(s.ReadOnlyDomainControllerCount) }).ToList()));
    }

    private Tab Trusts() => _trusts is not { Count: > 0 } trusts
        ? Missing("trusts", T("Vertrauensstellungen", "Trusts"), _trusts is not null)
        : Make("trusts", T("Vertrauensstellungen", "Trusts"), true, Array.Empty<Fact>(),
            new Table(T("Vertrauensstellungen", "Trusts"), new[] { T("Ziel", "Target"), T("Richtung", "Direction"), T("Typ", "Type"), T("Transitiv über Gesamtstruktur", "Forest transitive"), T("SID-Filterung (Quarantäne)", "SID filtering (quarantine)"), T("Selektive Authentifizierung", "Selective authentication"), T("Erstellt", "Created"), T("Geändert", "Changed") },
                trusts.OrderBy(t => t.TargetName, StringComparer.OrdinalIgnoreCase).Select(t => new[]
                {
                    Name(t.TargetName),
                    t.Direction switch { TrustDirection.Inbound => T("Eingehend", "Inbound"), TrustDirection.Outbound => T("Ausgehend", "Outbound"), TrustDirection.Bidirectional => T("Bidirektional", "Bidirectional"), _ => "–" },
                    t.Attributes.HasFlag(TrustAttributes.WithinForest) ? T("Innerhalb der Gesamtstruktur", "Within the forest") : t.Type switch { TrustType.Uplevel => "Active Directory", TrustType.Downlevel => "Windows NT", TrustType.Mit => "Kerberos (MIT)", TrustType.AzureAd => "Microsoft Entra ID", _ => t.Type.ToString() },
                    YesNo(t.Attributes.HasFlag(TrustAttributes.ForestTransitive)), YesNo(t.Attributes.HasFlag(TrustAttributes.QuarantinedDomain)), YesNo(t.Attributes.HasFlag(TrustAttributes.CrossOrganization)),
                    Date(t.WhenCreated), Date(t.WhenChanged)
                }).ToList()));

    private Tab Controllers()
    {
        var title = T("Domänencontroller", "Domain controllers");
        if (_controllers is not { Count: > 0 } all)
        {
            return Missing("controllers", title, false);
        }

        Table List(string name, bool readOnly) => new(name, new[] { "Name", T("Betriebssystem", "Operating system"), T("Standort", "Site"), T("Globaler Katalog", "Global catalog"), T("FSMO-Rollen", "FSMO roles"), T("Erstellt", "Created"), T("Letzte Anmeldung", "Last logon") },
            all.Where(c => c.IsReadOnly == readOnly).OrderBy(c => c.Name, StringComparer.OrdinalIgnoreCase).Select(c => new[]
            {
                Name(c.Name), $"{Or(c.OperatingSystem)} {c.OperatingSystemVersion}".Trim(), Name(c.SiteName), YesNo(c.IsGlobalCatalog), c.FsmoRoles.Count > 0 ? string.Join(", ", c.FsmoRoles) : "–", Date(c.WhenCreated), Date(c.LastLogon)
            }).ToList());

        return Make("controllers", title, true, new Fact[]
        {
            new(T("Beschreibbar (RWDC)", "Writable (RWDC)"), Number(all.Count(c => !c.IsReadOnly))),
            new(T("Schreibgeschützt (RODC)", "Read-only (RODC)"), Number(all.Count(c => c.IsReadOnly)))
        }, List(T("Beschreibbare Domänencontroller (RWDC)", "Writable domain controllers (RWDC)"), false), List(T("Schreibgeschützte Domänencontroller (RODC)", "Read-only domain controllers (RODC)"), true), Maintenance(all));
    }

    private Table Maintenance(IEnumerable<DomainControllerInfo> controllers) => new(T("Neustart und Updates", "Restart and updates"),
        new[] { "Name", T("Letzter Neustart", "Last restart"), T("Letzte Update-Installation", "Last update installation"), T("KB-Nummer", "KB number") },
        controllers.OrderBy(c => c.Name, StringComparer.OrdinalIgnoreCase).Select(c =>
        {
            var m = _maintenance?.FirstOrDefault(x => x.Name.Equals(c.Name, StringComparison.OrdinalIgnoreCase));
            // no entry: the passive mode does not ask the domain controllers
            return m is not { IsKnown: true }
                ? new[] { Name(c.Name), m is null && _maintenance is not null ? T("nicht abgefragt", "not queried") : NotReadable, "–", "–" }
                : new[] { Name(c.Name), DateAge(m.LastRestart), DateAge(m.LastUpdate is { } day ? new DateTimeOffset(day.ToDateTime(TimeOnly.MinValue)) : null), m.Updates.Count > 0 ? string.Join(", ", m.Updates) : "–" };
        }).ToList());

    private Tab Backup()
    {
        var title = T("Sicherung", "Backup");
        var known = (_backups ?? Array.Empty<DomainControllerBackupStatus>()).Where(b => b.IsKnown).ToList();
        if (known.All(b => b.LastBackupTime is null))
        {
            return Missing("backup", title, known.Count > 0);
        }

        return Make("backup", title, true, new Fact[] { new(T("Letzte Sicherung eines Domänencontrollers", "Last backup of a domain controller"), DateAge(known.Max(b => b.LastBackupTime))) },
            new Table(T("Sicherung je Domänencontroller", "Backup per domain controller"), new[] { T("Domänencontroller", "Domain controller"), T("Typ", "Type"), T("Letzte Sicherung", "Last backup") },
                _backups!.OrderBy(b => b.Name, StringComparer.OrdinalIgnoreCase).Select(b => new[] { Name(b.Name), b.IsWritable ? "RWDC" : "RODC", !b.IsKnown ? NotReadable : b.IsDomainWide ? T("nicht nach dem ", "not after ") + DateAge(b.LastBackupTime) : DateAge(b.LastBackupTime) }).ToList()));
    }

    // ---------------------------------------------------------------- network

    private Tab Dns() => _dns is not { HasData: true, Zones.Count: > 0 } dns
        ? Missing("dns", "DNS", _dns is { HasData: true })
        : Make("dns", "DNS", true, new Fact[] { new(T("Zonen im Verzeichnis", "Zones in the directory"), Number(dns.Zones.Count)) },
            new Table(T("DNS-Zonen", "DNS zones"), new[] { "Zone", T("Nur sichere Updates", "Secure updates only"), T("Zonenübertragung eingeschränkt", "Zone transfer restricted") },
                dns.Zones.OrderBy(z => z.ZoneName, StringComparer.OrdinalIgnoreCase).Select(z => new[] { Name(z.ZoneName), (z.SecureUpdatesOnly is { } secureUpdatesOnly ? YesNo(secureUpdatesOnly) : "–"), (z.TransfersRestricted is { } transfersRestricted ? YesNo(transfersRestricted) : "–") }).ToList()));

    private Tab Dhcp() => Unread(DomainServicesInfo.DhcpPart) || _services!.DhcpServers.Count == 0
        ? Missing("dhcp", "DHCP", !Unread(DomainServicesInfo.DhcpPart))
        : Make("dhcp", "DHCP", true, Array.Empty<Fact>(), Servers(T("Autorisierte DHCP-Server", "Authorized DHCP servers"), T("Autorisiert am", "Authorized on"), _services.DhcpServers));

    // ---------------------------------------------------------------- identity services

    private Tab Certificates()
    {
        if (_pki is not { HasData: true, Authorities.Count: > 0 } pki)
        {
            return Missing("adcs", "AD CS", _pki is { HasData: true });
        }

        return Make("adcs", "AD CS", true, new Fact[] { new(T("Veröffentlichte Zertifikatvorlagen", "Published certificate templates"), Number(pki.Templates.Count(AdcsAnalysis.IsPublished))) },
            new Table(T("Zertifizierungsstellen", "Certification authorities"), new[] { "Name", "Server", T("Vorlagen", "Templates") },
                pki.Authorities.OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase).Select(a => new[] { Name(a.Name), Name(a.DnsHostName), Number(a.Templates.Count) }).ToList()),
            new Table(T("CA-Zertifikate im Verzeichnis", "CA certificates in the directory"), new[] { T("Antragsteller", "Subject"), T("Schlüssel", "Key"), T("Gültig ab", "Valid from"), T("Gültig bis", "Valid until") },
                (_caCertificates ?? Array.Empty<CaCertificateInfo>()).GroupBy(c => c.Thumbprint, StringComparer.OrdinalIgnoreCase).Select(g => g.First()).OrderBy(c => c.Subject, StringComparer.OrdinalIgnoreCase)
                .Select(c => new[] { Name(c.Subject), $"{c.KeyAlgorithm} {c.KeySize}", Date(c.NotBefore), Date(c.NotAfter) }).ToList()));
    }

    private Tab Entra()
    {
        const string title = "Entra Connect";
        if (Unread(DomainServicesInfo.EntraPart) || (_services!.EntraObjects.Count == 0 && _services.EntraTenantId is null && _services.EntraTenantName is null))
        {
            return Missing("entra", title, !Unread(DomainServicesInfo.EntraPart));
        }

        // the setup writes the server and the tenant into the description of the MSOL_ account
        string? FromDescription(string word) => _services.EntraObjects.Select(o => Regex.Match(o.Description ?? string.Empty, word + @"\s+['""„“]([^'""“”]+)", RegexOptions.IgnoreCase))
            .Where(m => m.Success).Select(m => m.Groups[1].Value).FirstOrDefault();
        string Purpose(string name) => EntraObjects.IsEntraConnectAccount(name) ? T("Synchronisierung", "Synchronization")
            : EntraObjects.IsEntraKerberos(name) ? "Entra Kerberos" : T("Nahtloses einmaliges Anmelden (SSO)", "Seamless single sign-on");

        return Make("entra", title, true, new Fact[]
        {
            new(T("Mandant", "Tenant"), Name(_services.EntraTenantName ?? FromDescription("tenant"))),
            new(T("Mandanten-ID", "Tenant ID"), Name(_services.EntraTenantId)),
            new(T("Server laut Kontobeschreibung", "Server from the account description"), Name(FromDescription("computer")))
        }, new Table(T("Konten", "Accounts"), new[] { "Name", T("Zweck", "Purpose"), T("Erstellt", "Created"), T("Kennwort geändert", "Password changed") },
            _services.EntraObjects.OrderBy(o => o.Name, StringComparer.OrdinalIgnoreCase).Select(o => new[] { Name(o.Name), Purpose(o.Name), Date(o.WhenCreated), DateAge(o.PasswordLastSet) }).ToList()));
    }

    private Tab Federation() => Unread(DomainServicesInfo.FederationPart) || _services!.FederationFarms.Count == 0
        ? Missing("adfs", "AD FS", !Unread(DomainServicesInfo.FederationPart))
        : Make("adfs", "AD FS", true, Array.Empty<Fact>(), Servers(T("Farmen (Schlüsselcontainer im Verzeichnis)", "Farms (key containers in the directory)"), T("Erstellt", "Created"), _services.FederationFarms));

    // ---------------------------------------------------------------- applications and management

    private Tab Exchange()
    {
        if (Unread(DomainServicesInfo.ExchangePart) || (_services!.ExchangeOrganization is null && _services.ExchangeServers.Count == 0))
        {
            return Missing("exchange", "Exchange", !Unread(DomainServicesInfo.ExchangePart));
        }

        return Make("exchange", "Exchange", true, new Fact[]
        {
            new(T("Organisation", "Organization"), Name(_services.ExchangeOrganization)),
            new(T("Erstellt am", "Created on"), DateAge(_services.ExchangeOrganizationCreated)),
            new(T("Version der Organisation (objectVersion)", "Version of the organization (objectVersion)"), Positive(_services.ExchangeOrganizationVersion)),
            new(T("Exchange-Schema (rangeUpper)", "Exchange schema (rangeUpper)"), Positive(_services.ExchangeSchemaVersion))
        }, new Table("Server", new[] { "Name", T("Produkt", "Product"), T("Build", "Build"), T("Erstellt", "Created") },
            _services.ExchangeServers.OrderBy(s => s.Name, StringComparer.OrdinalIgnoreCase).Select(s => new[] { Name(s.Name), ExchangeProduct(s.Version).Product, ExchangeProduct(s.Version).Build, Date(s.WhenCreated) }).ToList()));
    }

    private Tab ConfigurationManager()
    {
        if (Unread(DomainServicesInfo.ConfigurationManagerPart) || (_services!.ConfigurationManagerSites.Count == 0 && _services.ManagementPoints.Count == 0))
        {
            return Missing("sccm", "SCCM/MECM", !Unread(DomainServicesInfo.ConfigurationManagerPart));
        }

        return Make("sccm", "SCCM/MECM", true, Array.Empty<Fact>(),
            new Table(T("Standorte (Sites)", "Sites"), new[] { "Name", T("Standortcode", "Site code"), T("Veröffentlicht am", "Published on") },
                _services.ConfigurationManagerSites.Select(s => new[] { Name(s.Name), Name(s.SiteCode), Date(s.WhenCreated) }).ToList()),
            new Table(T("Verwaltungspunkte", "Management points"), new[] { "Server", T("Standortcode", "Site code"), "Version", T("Veröffentlicht am", "Published on") },
                _services.ManagementPoints.Select(s => new[] { Name(s.Name), Name(s.SiteCode), Or(s.Version), Date(s.WhenCreated) }).ToList()));
    }

    private Tab Wsus()
    {
        string Value(GpoPolicySettings g, string name) => g.Values.LastOrDefault(v => !v.Deleted && Key(v) == WindowsUpdateKey && v.Name.Equals(name, StringComparison.OrdinalIgnoreCase))?.Text ?? string.Empty;
        return FromPolicies("wsus", "WSUS", T("WSUS-Server aus Gruppenrichtlinien", "WSUS servers from Group Policies"), new[] { "Server", T("Statistikserver", "Statistics server"), T("Zielgruppe", "Target group") },
            g => Value(g, "WUServer") is { Length: > 0 } server ? new[] { new[] { Name(server), Name(Value(g, "WUStatusServer")), Name(Value(g, "TargetGroup")) } } : Array.Empty<string[]>());
    }

    private Tab EventForwarding() => FromPolicies("wef", "Event Forwarding", T("Abonnement-Manager aus Gruppenrichtlinien (Windows Event Forwarding)", "Subscription managers from Group Policies (Windows Event Forwarding)"),
        new[] { T("Abonnement-Manager", "Subscription manager") },
        g => g.Values.Where(v => !v.Deleted && Key(v) == EventForwardingKey && !string.IsNullOrWhiteSpace(v.Text)).Select(v => new[] { Name(v.Text) }).ToArray());

    private Tab FromPolicies(string id, string title, string heading, string[] columns, Func<GpoPolicySettings, string[][]> read)
    {
        if (_policies is not { HasData: true } policies)
        {
            return Missing(id, title, false);
        }

        var linked = policies.Containers.SelectMany(c => c.Links).Where(l => l.Enabled).Select(l => l.GpoId).ToHashSet();
        var rows = policies.Gpos.OrderBy(g => g.Name, StringComparer.OrdinalIgnoreCase)
            .SelectMany(g => read(g).Select(r => r.Append(Name(g.Name)).Append(YesNo(linked.Contains(g.Id) && g.ComputerConfigurationEnabled)).ToArray())).ToList();
        return rows.Count == 0
            ? Missing(id, title, policies is { UnreadableGpoCount: 0, Truncated: false })
            : Make(id, title, true, Array.Empty<Fact>(), new Table(heading, columns.Append(T("Gruppenrichtlinie", "Group Policy")).Append(T("Verknüpft und aktiv", "Linked and active")).ToArray(), rows));
    }

    // ---------------------------------------------------------------- helpers

    private static string NotReadable => T("nicht lesbar", "not readable");

    private bool Unread(string part) => _services is null || _services.Unreadable.Contains(part);

    private static Tab Make(string id, string title, bool available, IReadOnlyList<Fact> facts, params Table[] tables) => new(id, title, available, null, facts, tables.Where(t => t.Rows.Count > 0).ToList());

    /// <summary>A grey tab. <paramref name="read"/> says whether the scanner looked and found nothing, or could not look.</summary>
    private static Tab Missing(string id, string title, bool read) => new(id, title, false, read ? T("nicht gefunden", "not found") : NotReadable, Array.Empty<Fact>(), Array.Empty<Table>());

    private Table Servers(string title, string date, IReadOnlyList<RegisteredServer> servers) => new(title, new[] { "Name", date },
        servers.OrderBy(s => s.Name, StringComparer.OrdinalIgnoreCase).Select(s => new[] { Name(s.Name), DateAge(s.WhenCreated) }).ToList());

    private static string Key(PolicyValue value) => PolicyValue.NormalizeKey(value.Key);

    /// <summary>A name of the customer; with --anonymize a number takes its place, the same one on every tab.</summary>
    private string Name(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return "–";
        }

        if (!_anonymize)
        {
            return value;
        }

        return _aliases.TryGetValue(value, out var alias) ? alias : _aliases[value] = T("Objekt ", "Object ") + (_aliases.Count + 1);
    }

    private string Names(IReadOnlyCollection<string> values) => values.Count == 0 ? "–" : string.Join(", ", values.Select(Name));

    internal static string Schema(int version)
    {
        var name = version switch
        {
            13 => "Windows 2000", 30 => "Windows Server 2003", 31 => "Windows Server 2003 R2", 44 => "Windows Server 2008", 47 => "Windows Server 2008 R2", 56 => "Windows Server 2012",
            69 => "Windows Server 2012 R2", 87 => "Windows Server 2016", 88 => "Windows Server 2019/2022", 91 => "Windows Server 2025", _ => null
        };
        return version <= 0 ? "–" : name is null ? Number(version) : $"{version} ({name})";
    }

    /// <summary>"Version 15.2 (Build 31748.10)": the directory adds 30000 to the build of Exchange 2013 and later.</summary>
    internal static (string Product, string Build) ExchangeProduct(string? serialNumber)
    {
        var match = Regex.Match(serialNumber ?? string.Empty, @"(\d+)\.(\d+)\D+(\d+)\.(\d+)");
        if (!match.Success)
        {
            return ("–", Or(serialNumber));
        }

        int Part(int i) => int.TryParse(match.Groups[i].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : 0;
        var build = Part(3) >= 30000 ? Part(3) - 30000 : Part(3);
        var product = (Part(1), Part(2)) switch
        {
            (15, 2) => build >= 2562 ? "Exchange Server SE" : "Exchange Server 2019", (15, 1) => "Exchange Server 2016", (15, 0) => "Exchange Server 2013", (14, _) => "Exchange Server 2010", (8, _) => "Exchange Server 2007", _ => "Exchange Server"
        };
        return (product, $"{Part(1)}.{Part(2)}.{build}.{Part(4)}");
    }

    private static string Date(DateTimeOffset? value) => value is { } v ? v.ToLocalTime().ToString(Loc.IsGerman ? "dd.MM.yyyy" : "yyyy-MM-dd", CultureInfo.InvariantCulture) : "–";

    private static string DateAge(DateTimeOffset? value)
    {
        if (value is not { } v)
        {
            return "–";
        }

        var days = Math.Max(0, (int)(DateTimeOffset.UtcNow - v).TotalDays);
        return $"{Date(v)} ({(days < 730 ? Days(days) : T($"{days / 365} Jahre", $"{days / 365} years"))})";
    }

    private static string Days(int days) => days == 1 ? T("1 Tag", "1 day") : T($"{days} Tage", $"{days} days");

    private static string Number(int value) => value.ToString(CultureInfo.InvariantCulture);

    private static string Positive(int value) => value > 0 ? Number(value) : "–";

    private static string Or(string? value) => string.IsNullOrWhiteSpace(value) ? "–" : value;

    private static string YesNo(bool value) => value ? T("Ja", "Yes") : T("Nein", "No");

    private static string T(string german, string english) => Loc.IsGerman ? german : english;
}
