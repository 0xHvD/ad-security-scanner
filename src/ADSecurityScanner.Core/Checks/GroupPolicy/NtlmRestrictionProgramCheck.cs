using ADSecurityScanner.Core.Abstractions;
using ADSecurityScanner.Core.Checks.Support;
using ADSecurityScanner.Core.Models;

namespace ADSecurityScanner.Core.Checks.GroupPolicy;

/// <summary>
/// AD-0606 – a phased NTLM restriction program: audit first, then restrict incoming and outgoing NTLM. Policy values are the
/// "Network security: Restrict NTLM: …" Security Options.
/// </summary>
public sealed class NtlmRestrictionProgramCheck : IHealthCheck
{
    public CheckDefinition Definition { get; } = new(
        Id: "AD-0606",
        Title: "NTLM Restriction Program Not Implemented",
        Category: "Infrastructure Security",
        Description: "Checks whether NTLM usage is audited and whether incoming or outgoing NTLM is restricted on the domain controllers.",
        Severity: CheckSeverity.High)
    {
        // Scanner estimate: the risk pack entry for AD-0606 does not carry a CVSS score yet.
        CvssScore = 7.5m,
        CvssVector = "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"
    };

    public async Task<CheckResult> ExecuteAsync(AssessmentContext context, IActiveDirectoryAdapter adapter, CancellationToken cancellationToken = default)
    {
        var policy = await adapter.GetPolicySettingsAsync(cancellationToken);
        var result = new CheckResult(Definition)
        {
            Remediation = "Phase 1: enable 'Restrict NTLM: Audit incoming NTLM traffic' and 'Audit NTLM authentication in this domain' on the domain controllers and review the NTLM operational log. Phase 2: add exceptions for the remaining dependencies. Phase 3: set 'Restrict NTLM: Incoming NTLM traffic' to deny (domain accounts first, then all) and restrict outgoing NTLM.",
            TechnicalBackground = "NTLM can be relayed and cannot authenticate the server. Without auditing nobody knows which applications still depend on it, so it stays enabled indefinitely; an audit-then-restrict program removes it step by step without outages.",
            BestPracticeReference = "https://learn.microsoft.com/windows-server/security/kerberos/ntlm-overview"
        };

        if (!policy.HasData)
        {
            result.Outcome = CheckOutcome.NotApplicable;
            result.Summary = "Group Policy settings could not be collected.";
            return result;
        }

        var auditIncoming = policy.ForDomainControllers(PolicyHive.Machine, PolicyKeys.Msv1, "AuditReceivingNTLMTraffic");
        var auditDomain = policy.ForDomainControllers(PolicyHive.Machine, PolicyKeys.Netlogon, "AuditNTLMInDomain");
        var incoming = policy.ForDomainControllers(PolicyHive.Machine, PolicyKeys.Msv1, "RestrictReceivingNTLMTraffic");
        var outgoing = policy.ForDomainControllers(PolicyHive.Machine, PolicyKeys.Msv1, "RestrictSendingNTLMTraffic");

        // outgoing: 0 allow all, 1 audit all, 2 deny all; incoming: 0 allow all, 1 deny domain accounts, 2 deny all accounts
        var auditing = PolicyValues.Number(auditIncoming) > 0 || PolicyValues.Number(auditDomain) > 0 || PolicyValues.Number(outgoing) == 1;
        var restricting = PolicyValues.Number(incoming) > 0 || PolicyValues.Number(outgoing) == 2;

        var details = new List<string>
        {
            PolicyValues.Describe("Audit incoming NTLM traffic", auditIncoming),
            PolicyValues.Describe("Audit NTLM authentication in this domain", auditDomain),
            PolicyValues.Describe("Restrict incoming NTLM traffic", incoming),
            PolicyValues.Describe("Restrict outgoing NTLM traffic to remote servers", outgoing)
        };

        if (auditing && restricting)
        {
            result.AddDetails(details);
            result.Outcome = CheckOutcome.Pass;
            result.Summary = "NTLM usage is audited and restricted on the domain controllers.";
            return result;
        }

        result.AddDetails(details);
        var either = auditing || restricting;
        result.Outcome = either ? CheckOutcome.Warning : CheckOutcome.Fail;
        result.RiskScore = either ? 55 : CheckHelpers.CvssRisk(Definition, 75);
        var incomingRestricted = PolicyValues.Number(incoming) > 0;
        var outgoingRestricted = PolicyValues.Number(outgoing) == 2;
        result.Summary = auditing
            ? "NTLM is audited but not yet restricted on the domain controllers."
            : (incomingRestricted, outgoingRestricted) switch
            {
                (false, true) => "Outgoing NTLM traffic of the domain controllers is restricted. Incoming NTLM traffic is neither restricted nor audited, so used or blocked NTLM sign-ins appear in no log.",
                (true, false) => "Incoming NTLM traffic of the domain controllers is restricted, but not audited; outgoing NTLM traffic is not restricted. Blocked NTLM sign-ins appear in no log.",
                (true, true) => "Incoming and outgoing NTLM traffic of the domain controllers is restricted, but not audited, so blocked NTLM sign-ins appear in no log.",
                _ => "Neither NTLM auditing nor NTLM restrictions are configured on the domain controllers."
            };
        return result;
    }
}
