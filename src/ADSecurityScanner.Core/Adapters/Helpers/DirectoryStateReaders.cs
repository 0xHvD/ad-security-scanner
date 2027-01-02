using System.Buffers.Binary;
using System.Globalization;
using System.Xml;
using System.Xml.Linq;

namespace ADSecurityScanner.Core.Adapters.Helpers;

/// <summary>The settings of an AD-integrated DNS zone: the values of <c>dNSProperty</c> ([MS-DNSP] 2.3.2.1).</summary>
internal static class DnsZoneProperties
{
    private const int HeaderLength = 20;   // DataLength, NameLength, Flag, Version, Id
    private const int AllowUpdateId = 2;
    private const int NonSecureAndSecure = 1;

    /// <summary><c>false</c> when the zone takes updates from anyone, <c>null</c> when the zone does not hold the setting.</summary>
    public static bool? SecureUpdatesOnly(IEnumerable<byte[]> properties)
    {
        foreach (var property in properties)
        {
            if (property.Length > HeaderLength
                && BinaryPrimitives.ReadInt32LittleEndian(property) > 0
                && BinaryPrimitives.ReadInt32LittleEndian(property.AsSpan(16)) == AllowUpdateId)
            {
                return property[HeaderLength] != NonSecureAndSecure;
            }
        }

        return null;
    }
}

/// <summary>How SYSVOL is replicated, from the objects of both replication services in the directory.</summary>
internal static class SysvolReplicationMode
{
    /// <param name="migrationState"><c>msDFSR-Flags</c> of CN=DFSR-GlobalSettings: 0 start, 16 prepared, 32 redirected, 48 eliminated; <c>null</c> when it is not set.</param>
    /// <param name="hasDfsrVolume">The replication group "Domain System Volume" of DFSR exists.</param>
    /// <param name="hasFrsVolume">The replica set "Domain System Volume (SYSVOL share)" of FRS exists.</param>
    /// <returns><c>null</c> when the directory does not tell.</returns>
    public static (bool UsesDfsr, string Detail)? Evaluate(int? migrationState, bool hasDfsrVolume, bool hasFrsVolume) => migrationState switch
    {
        48 => (true, "The migration to DFSR is complete (state Eliminated)."),
        32 => (false, "The migration to DFSR has stopped in the state Redirected."),
        16 => (false, "The migration to DFSR has stopped in the state Prepared."),
        _ when hasDfsrVolume && !hasFrsVolume => (true, "The domain has replicated SYSVOL with DFSR from the start."),
        _ when hasFrsVolume && !hasDfsrVolume => (false, "The migration to DFSR has not started."),
        _ => null
    };
}

/// <summary>
/// The last backup of a directory partition. Every backup of the directory writes <c>dSASignature</c> on the head of the partition, so the
/// replication metadata of this attribute holds the time and the domain controller (the source of <c>repadmin /showbackup</c>).
/// </summary>
internal static class BackupMetadata
{
    public static (DateTimeOffset Time, string Controller)? LastBackup(IEnumerable<string> replAttributeMetaData)
    {
        foreach (var value in replAttributeMetaData.Where(v => v.Contains("dSASignature", StringComparison.OrdinalIgnoreCase)))
        {
            try
            {
                var entry = XElement.Parse(value.Trim('\0', ' ', '\r', '\n', '\t'));
                if (string.Equals((string?)entry.Element("pszAttributeName"), "dSASignature", StringComparison.OrdinalIgnoreCase)
                    && DateTimeOffset.TryParse((string?)entry.Element("ftimeLastOriginatingChange"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var time))
                {
                    // CN=NTDS Settings,CN=<controller>,CN=Servers,...
                    var parts = ((string?)entry.Element("pszLastOriginatingDsaDN") ?? string.Empty).Split(',');
                    return (time, parts.Length > 1 && parts[1].StartsWith("CN=", StringComparison.OrdinalIgnoreCase) ? parts[1][3..] : string.Empty);
                }
            }
            catch (XmlException)
            {
                // not readable: the same as no value
            }
        }

        return null;
    }
}
