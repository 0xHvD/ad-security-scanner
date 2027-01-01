using System.Buffers.Binary;
using System.Text;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Adapters.Helpers;

/// <summary>
/// Reads the binary security descriptor that a CA keeps in its configuration (Security value) into the CA permissions. The
/// self-relative layout is parsed directly ([MS-DTYP] 2.4.6 and 2.4.5), so it works on every platform and malformed data cannot do
/// more than yield fewer entries.
/// </summary>
internal static class CaSecurityDescriptorParser
{
    private const int KnownRights = 0x1 | 0x2 | 0x4 | 0x8 | 0x100 | 0x200;
    private const int DaclPresent = 0x0004;
    private const byte AccessAllowedAce = 0;
    private const byte AccessDeniedAce = 1;

    public static IReadOnlyList<CaAccessEntry> Parse(byte[] descriptor, Func<string, string> resolveName)
    {
        var entries = new List<CaAccessEntry>();
        if (descriptor.Length < 20)
        {
            return entries;
        }

        var control = BinaryPrimitives.ReadUInt16LittleEndian(descriptor.AsSpan(2, 2));
        var daclOffset = BinaryPrimitives.ReadUInt32LittleEndian(descriptor.AsSpan(16, 4));
        if ((control & DaclPresent) != 0 && daclOffset == 0)
        {
            // a present but NULL DACL grants everyone every access
            entries.Add(new CaAccessEntry { PrincipalSid = "S-1-1-0", Principal = resolveName("S-1-1-0"), IsAllow = true, Rights = (CaAccessRights)KnownRights });
            return entries;
        }

        // compared without adding to the offset: an offset near UInt32.MaxValue must not wrap around
        if ((control & DaclPresent) == 0 || daclOffset > (uint)(descriptor.Length - 8))
        {
            return entries;
        }

        var aceCount = BinaryPrimitives.ReadUInt16LittleEndian(descriptor.AsSpan((int)daclOffset + 4, 2));
        var position = (int)daclOffset + 8;
        for (var i = 0; i < aceCount && position + 8 <= descriptor.Length; i++)
        {
            var type = descriptor[position];
            var size = BinaryPrimitives.ReadUInt16LittleEndian(descriptor.AsSpan(position + 2, 2));
            if (size < 8 || position + size > descriptor.Length)
            {
                break;
            }

            if (type is AccessAllowedAce or AccessDeniedAce && TryReadSid(descriptor.AsSpan(position + 8, size - 8), out var sid))
            {
                var mask = BinaryPrimitives.ReadUInt32LittleEndian(descriptor.AsSpan(position + 4, 4));
                entries.Add(new CaAccessEntry
                {
                    PrincipalSid = sid,
                    Principal = resolveName(sid),
                    IsAllow = type == AccessAllowedAce,
                    Rights = (CaAccessRights)(mask & KnownRights)
                });
            }

            position += size;
        }

        return entries;
    }

    private static bool TryReadSid(ReadOnlySpan<byte> bytes, out string sid)
    {
        sid = string.Empty;
        if (bytes.Length < 8 || bytes[0] != 1)
        {
            return false;
        }

        var subAuthorities = bytes[1];
        if (subAuthorities > 15 || bytes.Length < 8 + subAuthorities * 4)
        {
            return false;
        }

        var authority = 0UL;
        for (var i = 2; i < 8; i++)
        {
            authority = (authority << 8) | bytes[i];
        }

        var text = new StringBuilder($"S-1-{authority}");
        for (var i = 0; i < subAuthorities; i++)
        {
            text.Append('-').Append(BinaryPrimitives.ReadUInt32LittleEndian(bytes.Slice(8 + i * 4, 4)));
        }

        sid = text.ToString();
        return true;
    }
}
