using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.PrivilegedAccess;

/// <summary>
/// AD-0313 – how many accounts hold Tier 0 membership, and whether their passwords are changed. Few administrators is a
/// control, not just a tidy-up: every one of them is a way to the domain.
/// </summary>
public sealed class PrivilegedAccountPopulationCheck : IHealthCheck
{
    private const int WarnAbove = 5;
    private const int FailAbove = 10;
    private static readonly TimeSpan PasswordTooOld = TimeSpan.FromDays(365);

    private static readonly string[] Tier0Groups = { "Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators" };

    public CheckDefinition Definition { get; } = new(
        Id: "AD-0313",
        Title: "Too Many Privileged Accounts or Old Administrator Passwords",
        Category: "Privileged Access",
        Description: "Counts the enabled accounts in the Tier 0 groups (more than 5 is questioned, more than 10 fails) and flags administrator passwords older than a year.",
        Severity: CheckSeverity.High)
    {
        CvssScore = 7.5m,
        CvssVector = "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        ExtendedDescription = "Every account with Tier 0 membership can take over the domain, so the number of such accounts is the size of the attack surface that matters most. Domains tend to accumulate administrators: project staff, former employees, service accounts. Passwords of administrators that have not changed for a year have had a year to leak through reuse, phishing kits or old backups.",
        MitigationGuidance = "1. List the enabled members of Domain Admins, Enterprise Admins, Schema Admins and Administrators and have an owner confirm each one.\n2. Remove accounts that do not need permanent membership; use time-limited elevation for occasional tasks.\n3. Rotate administrator passwords at least yearly (immediately after staff changes) and prefer long random passphrases kept in a vault."
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var groups = (await adapter.GetPrivilegedGroupsAsync(cancellationToken)).Where(g => Tier0Groups.Contains(g.Name, StringComparer.OrdinalIgnoreCase)).ToList();
        var result = new CheckResult(Definition)
        {
            Remediation = "Reduce permanent Tier 0 membership to the smallest set that can run the domain and rotate the passwords of the accounts that remain.",
            TechnicalBackground = "Membership is counted through nested groups. Disabled accounts are listed separately by other checks (AD-0306, AD-0502) and are not counted here; enabled service accounts are counted, but excluded from the password age test.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory"
        };

        if (groups.Count == 0)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "No privileged group membership was returned.";
            return result;
        }

        var members = groups.SelectMany(g => g.EffectiveUsers.Select(u => (Group: g.Name, User: u)))
            .Where(m => m.User.Enabled)
            .GroupBy(m => m.User.SamAccountName, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var now = DateTimeOffset.UtcNow;
        var failures = new List<string>();
        var warnings = new List<string>();

        int? threshold = null;
        if (members.Count > FailAbove)
        {
            threshold = FailAbove;
            failures.Add($"{members.Count} enabled accounts hold Tier 0 membership (more than {FailAbove})");
        }
        else if (members.Count > WarnAbove)
        {
            threshold = WarnAbove;
            warnings.Add($"{members.Count} enabled accounts hold Tier 0 membership (more than {WarnAbove}): {string.Join(", ", members.Select(m => m.Key).OrderBy(n => n, StringComparer.OrdinalIgnoreCase))}");
        }

        var passwordAges = new List<int>();

        foreach (var member in members.OrderBy(m => m.Key, StringComparer.OrdinalIgnoreCase))
        {
            var account = member.First().User;
            if (!account.IsServiceAccount && account.PasswordLastSet is { } set && now - set > PasswordTooOld)
            {
                warnings.Add($"{member.Key} ({string.Join(", ", member.Select(m => m.Group).Distinct())}): password set {(int)(now - set).TotalDays} days ago");
                passwordAges.Add((int)(now - set).TotalDays);
            }
        }

        return result.Conclude(failures, warnings,
            $"{members.Count} enabled accounts hold Tier 0 membership and their passwords changed within a year.",
            (_, _) => (threshold, passwordAges.Count) switch
            {
                ({ } limit, 0) => $"{members.Count} enabled accounts hold Tier 0 membership (threshold: at most {limit}).",
                ({ } limit, 1) => $"{members.Count} enabled accounts hold Tier 0 membership (threshold: at most {limit}), and the password of one administrator account is very old ({passwordAges[0]} days).",
                ({ } limit, _) => $"{members.Count} enabled accounts hold Tier 0 membership (threshold: at most {limit}), and several administrator passwords are very old (up to {passwordAges.Max()} days).",
                (null, 1) => $"The password of one administrator account is very old ({passwordAges[0]} days).",
                _ => $"Several administrator passwords are very old (up to {passwordAges.Max()} days)."
            });
    }
}
