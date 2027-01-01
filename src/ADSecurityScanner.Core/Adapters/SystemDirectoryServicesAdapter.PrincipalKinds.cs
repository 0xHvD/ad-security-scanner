using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Adapters;

// Whether a SID of a permission entry is a user, a group or a computer: from the object in the directory, and for principals of other
// domains from the same Windows lookup that also translates SIDs into names.
public sealed partial class SystemDirectoryServicesAdapter
{
    public Task<IReadOnlyDictionary<string, PrincipalKind>> GetPrincipalKindsAsync(IReadOnlyCollection<string> sids, CancellationToken cancellationToken = default) =>
        Task.Run<IReadOnlyDictionary<string, PrincipalKind>>(() =>
        {
            var kinds = new Dictionary<string, PrincipalKind>(StringComparer.OrdinalIgnoreCase);
            foreach (var sid in sids)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if ((KindInDirectory(sid) ?? KindInWindows(sid)) is { } kind)
                {
                    kinds[sid] = kind;
                }
            }

            return kinds;
        }, cancellationToken);

    private PrincipalKind? KindInDirectory(string sid)
    {
        try
        {
            using var entry = Bind($"<SID={sid}>");
            entry.RefreshCache(new[] { "objectClass" });
            var classes = ReadDirectoryEntryStrings(entry, "objectClass").ToHashSet(StringComparer.OrdinalIgnoreCase);
            return classes.Contains("group") ? PrincipalKind.Group
                : classes.Any(c => c.EndsWith("ManagedServiceAccount", StringComparison.OrdinalIgnoreCase)) ? PrincipalKind.User   // also has the class computer
                : classes.Contains("computer") ? PrincipalKind.Computer
                : classes.Contains("user") ? PrincipalKind.User
                : null;
        }
        catch (Exception)
        {
            return null;   // deleted, or a principal of another domain
        }
    }

    private static PrincipalKind? KindInWindows(string sid)
    {
        try
        {
            var identifier = new SecurityIdentifier(sid);
            var bytes = new byte[identifier.BinaryLength];
            identifier.GetBinaryForm(bytes, 0);
            var name = new StringBuilder(512);
            var domain = new StringBuilder(512);
            var nameLength = name.Capacity;
            var domainLength = domain.Capacity;
            if (!LookupAccountSid(null, bytes, name, ref nameLength, domain, ref domainLength, out var use))
            {
                return null;
            }

            return use switch
            {
                1 => name.ToString().EndsWith('$') ? PrincipalKind.Computer : PrincipalKind.User,   // SidTypeUser
                2 or 4 or 5 => PrincipalKind.Group,                                                  // group, alias, well-known group
                9 => PrincipalKind.Computer,
                _ => null
            };
        }
        catch (Exception)
        {
            return null;
        }
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "LookupAccountSidW")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool LookupAccountSid(string? system, byte[] sid, StringBuilder name, ref int nameLength, StringBuilder domain, ref int domainLength, out int use);
}
