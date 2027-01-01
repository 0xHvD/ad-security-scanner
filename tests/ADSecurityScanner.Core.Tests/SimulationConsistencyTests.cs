using System.Text.Json;
using System.Text.Json.Serialization;
using ADSecurityScanner.Core.Adapters;
using ADSecurityScanner.Core.Adapters.Helpers;
using ADSecurityScanner.Core.Models;
using Xunit;

namespace ADSecurityScanner.Core.Tests;

/// <summary>
/// The built-in simulation describes one environment. Its parts are collected separately, so nothing forces them to agree: a user
/// who is in a group that lists no such member, or a status object that contradicts the policy it should be derived from, makes
/// every verdict that depends on both unreliable. These tests keep the parts consistent.
/// </summary>
public class SimulationConsistencyTests
{
    private static readonly SimulationActiveDirectoryAdapter Adapter = new(null);

    private static readonly JsonSerializerOptions Json = new() { Converters = { new JsonStringEnumConverter() } };

    // ---- B-27: users and privileged groups ----

    [Fact]
    public async Task Every_user_a_privileged_group_lists_exists_and_is_a_member_in_the_user_list()
    {
        var users = (await Adapter.GetUserAccountsAsync()).ToDictionary(u => u.SamAccountName, StringComparer.OrdinalIgnoreCase);
        var groups = await Adapter.GetPrivilegedGroupsAsync();
        var problems = new List<string>();

        foreach (var group in groups)
        {
            var directUsers = group.DirectMembers
                .Except(group.NestedGroups, StringComparer.OrdinalIgnoreCase)
                .Except(group.ComputerMembers, StringComparer.OrdinalIgnoreCase)
                .Where(name => groups.All(g => !g.Name.Equals(name, StringComparison.OrdinalIgnoreCase)));
            foreach (var name in directUsers)
            {
                if (!users.TryGetValue(name, out var user))
                {
                    problems.Add($"{group.Name} lists {name}, who is not in the user list");
                }
                else if (!user.GroupMembership.Contains(group.Name, StringComparer.OrdinalIgnoreCase))
                {
                    problems.Add($"{group.Name} lists {name}, whose group list says {string.Join(", ", user.GroupMembership)}");
                }
            }
        }

        Assert.True(problems.Count == 0, string.Join(Environment.NewLine, problems));
    }

    [Fact]
    public async Task Every_privileged_group_a_user_belongs_to_lists_that_user()
    {
        var users = await Adapter.GetUserAccountsAsync();
        var groups = (await Adapter.GetPrivilegedGroupsAsync()).ToDictionary(g => g.Name, StringComparer.OrdinalIgnoreCase);
        var problems = new List<string>();

        foreach (var user in users)
        {
            foreach (var name in user.GroupMembership.Where(groups.ContainsKey))
            {
                if (!groups[name].DirectMembers.Contains(user.SamAccountName, StringComparer.OrdinalIgnoreCase))
                {
                    problems.Add($"{user.SamAccountName} is in {name}, which does not list the account");
                }
            }
        }

        Assert.True(problems.Count == 0, string.Join(Environment.NewLine, problems));
    }

    [Fact]
    public async Task Effective_members_are_users_that_belong_to_the_group_directly_or_through_nesting_and_agree_on_their_flags()
    {
        var users = (await Adapter.GetUserAccountsAsync()).ToDictionary(u => u.SamAccountName, StringComparer.OrdinalIgnoreCase);
        var groups = (await Adapter.GetPrivilegedGroupsAsync()).ToDictionary(g => g.Name, StringComparer.OrdinalIgnoreCase);
        var problems = new List<string>();

        bool Belongs(UserAccountInfo user, PrivilegedGroupInfo group, HashSet<string> seen)
        {
            if (!seen.Add(group.Name))
            {
                return false;
            }

            if (group.DirectMembers.Contains(user.SamAccountName, StringComparer.OrdinalIgnoreCase)
                || user.GroupMembership.Any(g => group.NestedGroups.Contains(g, StringComparer.OrdinalIgnoreCase)))
            {
                return true;
            }

            return group.NestedGroups.Any(n => groups.TryGetValue(n, out var nested) && Belongs(user, nested, seen));
        }

        foreach (var group in groups.Values)
        {
            foreach (var member in group.EffectiveUsers)
            {
                if (!users.TryGetValue(member.SamAccountName, out var user))
                {
                    problems.Add($"{group.Name}: effective member {member.SamAccountName} is not in the user list");
                    continue;
                }

                if (!Belongs(user, group, new HashSet<string>(StringComparer.OrdinalIgnoreCase)))
                {
                    problems.Add($"{group.Name}: {member.SamAccountName} is neither a direct nor a nested member");
                }

                var differences = new List<string>();
                void Compare(string flag, bool inGroup, bool inUserList)
                {
                    if (inGroup != inUserList)
                    {
                        differences.Add($"{flag} {inGroup} (group) / {inUserList} (user list)");
                    }
                }

                Compare("enabled", member.Enabled, user.Enabled);
                Compare("service account", member.IsServiceAccount, user.IsServiceAccount);
                Compare("password never expires", member.PasswordNeverExpires, user.PasswordNeverExpires);
                Compare("smart card required", member.SmartCardRequired, user.SmartCardRequired);
                Compare("protected user", member.IsProtectedUser, user.IsProtectedUser);
                Compare("can be delegated", member.CanBeDelegated, !user.SensitiveAndNotDelegated);
                if (differences.Count > 0)
                {
                    problems.Add($"{group.Name}: {member.SamAccountName} differs from the user list: {string.Join(", ", differences)}");
                }
            }
        }

        Assert.True(problems.Count == 0, string.Join(Environment.NewLine, problems));
    }

    // ---- B-28: one set of group policy objects ----

    [Fact]
    public async Task The_group_policy_objects_and_the_policy_snapshot_describe_the_same_gpos_with_the_same_links()
    {
        var gpos = await Adapter.GetGroupPolicyObjectsAsync();
        var snapshot = await Adapter.GetPolicySettingsAsync();
        var problems = new List<string>();

        foreach (var gpo in gpos)
        {
            var settings = snapshot.Gpos.SingleOrDefault(g => g.Id == gpo.Id);
            if (settings is null)
            {
                problems.Add($"{gpo.Name} ({gpo.Id}) has no settings in the policy snapshot");
                continue;
            }

            if (!string.Equals(settings.Name, gpo.Name, StringComparison.Ordinal))
            {
                problems.Add($"{gpo.Id} is called '{gpo.Name}' in one source and '{settings.Name}' in the other");
            }

            var linked = snapshot.Containers.Where(c => c.Links.Any(l => l.GpoId == gpo.Id)).Select(c => c.DistinguishedName).Order().ToArray();
            if (!linked.SequenceEqual(gpo.LinkedTargets.Order(), StringComparer.OrdinalIgnoreCase))
            {
                problems.Add($"{gpo.Name} is linked to [{string.Join("; ", gpo.LinkedTargets)}] but the snapshot links it to [{string.Join("; ", linked)}]");
            }
        }

        foreach (var settings in snapshot.Gpos.Where(s => gpos.All(g => g.Id != s.Id)))
        {
            problems.Add($"{settings.Name} ({settings.Id}) is in the policy snapshot but not in the GPO list");
        }

        Assert.True(problems.Count == 0, string.Join(Environment.NewLine, problems));
    }

    // ---- B-14: status objects follow the policy ----

    private static string Serialize<T>(T value) => JsonSerializer.Serialize(value, Json);

    [Fact]
    public async Task The_first_generation_status_objects_are_derived_from_the_policy_snapshot_like_in_a_live_run()
    {
        var policy = await Adapter.GetPolicySettingsAsync();
        var acls = await Adapter.GetDirectoryAclsAsync();
        var gpos = await Adapter.GetGroupPolicyObjectsAsync();

        Assert.Equal(Serialize(PolicyStatusBuilder.Audit(policy, acls)), Serialize(await Adapter.GetAuditPolicyStatusAsync()));
        Assert.Equal(Serialize(PolicyStatusBuilder.Rdp(policy, gpos)), Serialize(await Adapter.GetRdpSecurityStatusAsync()));
        Assert.Equal(Serialize(PolicyStatusBuilder.Unc(policy)), Serialize(await Adapter.GetUncHardeningStatusAsync()));
        Assert.Equal(Serialize(PolicyStatusBuilder.ScriptEngines(policy)), Serialize(await Adapter.GetScriptEnginePolicyStatusAsync()));
        Assert.Equal(Serialize(PolicyStatusBuilder.NameResolution(policy)), Serialize(await Adapter.GetNameResolutionPolicyStatusAsync()));
        Assert.Equal(Serialize(PolicyStatusBuilder.Protocols(policy)), Serialize(await Adapter.GetInfrastructureProtocolsAsync()));
    }

    [Fact]
    public async Task The_password_policy_and_the_smb_signing_status_agree_with_the_domain_policy_in_the_snapshot()
    {
        var policy = await Adapter.GetPolicySettingsAsync();
        var password = await Adapter.GetPasswordPolicyAsync();
        var smb = await Adapter.GetSmbSigningStatusAsync();

        long? Access(string name) => policy.ForDomain(PolicyHive.Machine, PolicyValue.SystemAccessKey, name)?.Value.Number;

        Assert.Equal(password.MinimumPasswordLength, Access("minimumpasswordlength"));
        Assert.Equal(password.PasswordHistory, Access("passwordhistorysize"));
        Assert.Equal(password.ComplexityEnabled, Access("passwordcomplexity") == 1);
        Assert.Equal(password.ReversibleEncryptionEnabled, Access("cleartextpassword") == 1);
        Assert.Equal(password.LockoutThreshold, (int)(Access("lockoutbadcount") ?? 0));
        Assert.Equal(smb.ClientSigningRequired, policy.ForDomain(PolicyHive.Machine, @"system\currentcontrolset\services\lanmanworkstation\parameters", "RequireSecuritySignature")?.Value.Number == 1);
        Assert.Equal(smb.ServerSigningRequired, policy.ForDomainControllers(PolicyHive.Machine, @"system\currentcontrolset\services\lanmanserver\parameters", "RequireSecuritySignature")?.Value.Number == 1);
    }
}
