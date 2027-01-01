using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-0807 – AD FS keeps the key that decrypts its token-signing certificate (the distributed key manager, DKM) in a container in
/// Active Directory. Whoever can read it can export the token-signing key and mint SAML tokens for any user (Golden SAML). Only the
/// AD FS service account and the directory administrators may read it, and the service account is a Tier 0 identity.
/// </summary>
public sealed class FederationKeyProtectionCheck : IHealthCheck
{
    private static readonly TimeSpan MaxPasswordAge = TimeSpan.FromDays(365);

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0807",
        Title: "AD FS Key Container Readable by Unexpected Principals",
        Category: "Privileged Access",
        Description: "Finds the AD FS distributed key manager container and checks who can read it and how the service account is protected.",
        Severity: CheckSeverity.Critical);

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var objects = (await adapter.GetDirectoryAclsAsync(cancellationToken)).Where(a => a.Kind == DirectoryAclKind.FederationKey).ToList();
        var users = await adapter.GetUserAccountsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Restrict read access to the DKM key objects to the AD FS service account (preferably a group managed service account) and the directory administrators, make sure inheritance does not add other readers, keep the service account out of privileged groups and treat the AD FS and WAP servers as Tier 0.",
            TechnicalBackground = "AD FS stores its DKM key under CN=ADFS,CN=Microsoft,CN=Program Data. The key objects below the container are read with the ACLs shown in the collection. Expected readers are SYSTEM, Administrators, Domain Admins, Enterprise Admins and the AD FS service account; the service account is recognised as the single remaining non-administrative principal and is looked up among the user accounts (a group managed service account is not a user account in the collection and is therefore not shown).",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-fs/deployment/best-practices-securing-ad-fs"
        };

        if (objects.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Assessment = CheckAssessment.NotPresent;
            result.Summary = "No AD FS configuration container was found in the domain.";
            return result;
        }

        var keys = objects.Where(o => !o.DistinguishedName.StartsWith("CN=ADFS,", StringComparison.OrdinalIgnoreCase)).ToList();
        var failures = new List<string>();
        var warnings = new List<string>();
        var readers = new Dictionary<string, DirectoryAclEntry>(StringComparer.OrdinalIgnoreCase);

        foreach (var key in keys)
        {
            foreach (var entry in key.Entries.Where(e => e.IsAllow && ((e.Rights.HasFlag(DirectoryAccessRights.ReadProperty) && e.ObjectType is null) || AclAnalysis.HasFullControl(e.Rights))))
            {
                if (IsExpected(entry.PrincipalSid))
                {
                    continue;
                }

                if (AclAnalysis.Classify(entry.PrincipalSid) == PrincipalClass.Broad)
                {
                    failures.Add($"{CheckHelpers.ShortDn(key.DistinguishedName)}: {entry.Principal} (broad group) can read the AD FS key: any such account can export the token-signing key (Golden SAML)");
                }
                else
                {
                    readers[entry.PrincipalSid] = entry;
                }
            }
        }

        if (keys.Count == 0)
        {
            warnings.Add("The AD FS container exists but no key object below it could be read; the ACL of the key objects was not assessed");
        }

        var now = DateTimeOffset.UtcNow;
        var accounts = readers.Values.Where(r => users.Any(u => u.SamAccountName.Equals(NameOf(r.Principal), StringComparison.OrdinalIgnoreCase))).ToList();
        foreach (var reader in readers.Values.Except(accounts))
        {
            // group managed service accounts are not part of the user collection: the recommended AD FS setup ends in "$"
            if (NameOf(reader.Principal).EndsWith('$'))
            {
                warnings.Add($"{reader.Principal} can read the AD FS key; verify that it is the AD FS (group managed) service account");
            }
            else
            {
                failures.Add($"{reader.Principal} can read the AD FS key; only the service account and administrators should be able to");
            }
        }

        if (accounts.Count > 1)
        {
            warnings.Add($"{accounts.Count} accounts can read the AD FS key ({string.Join(", ", accounts.Select(a => a.Principal))}); only the AD FS service account should");
        }

        foreach (var entry in accounts)
        {
            var user = users.First(u => u.SamAccountName.Equals(NameOf(entry.Principal), StringComparison.OrdinalIgnoreCase));
            if (PrivilegedAccounts.IsPrivileged(user))
            {
                failures.Add($"{user.SamAccountName}: the AD FS service account is in a privileged group or protected by AdminSDHolder; its compromise gives the directory away");
            }

            if (user.PasswordNeverExpires && user.PasswordLastSet is { } set && now - set > MaxPasswordAge)
            {
                warnings.Add($"{user.SamAccountName}: static service account password unchanged for {(int)(now - set).TotalDays} days; use a group managed service account");
            }
        }

        return result.Conclude(failures.Distinct().ToList(), warnings,
            "Only the AD FS service account and the directory administrators can read the AD FS key container and the service account is not privileged.",
            (f, w) => $"AD FS key and service account: {f} exposures, {w} warnings.");
    }

    private static bool IsExpected(string sid) =>
        sid is "S-1-5-18" or "S-1-5-32-544" || (AclAnalysis.TryGetDomainRid(sid, out var rid) && rid is 512 or 519);

    private static string NameOf(string principal)
    {
        var index = principal.LastIndexOf('\\');
        return index >= 0 ? principal[(index + 1)..] : principal;
    }
}
