---
format: "security-scanner-dashboard"
formatVersion: 1
product: "Security Scanner"
tool: "ad-security-scanner"
toolVersion: "v1.0.0"
title: "AD Security Check"
subject: "Active Directory Security"
profile: "Ad"
badge: "AD Security Check"
filePrefix: "ad-security-scanner"
profileTitle: "AD Security Check"
customer: "Example Ltd"
domain: "lab.local"
context: "lab.local"
contextLine: "Domain: lab.local"
date: "2 January 2027, 16:24"
mode: "Simulation"
version: "ad-security-scanner v1.0.0"
language: "en"
simulated: true
anonymized: false
completedAt: "2027-01-02T15:24:45.109645+00:00"
kind: "findings"
---

# AD Security Check

## posture

- index: 49
- grade: F
- total: 185
- assessed: 180
- pass: 109
- fail: 71
- accepted: 0
- manual: 0
- notAssessable: 5
- notApplicable: 0
- other: 5
- failBySeverity:
  - critical: 19
  - high: 25
  - medium: 22
  - low: 5
  - info: 0
- objects: 1203

## summary

- summary: The Active Directory environment is insufficiently protected. Urgent action is required. There are weaknesses through which an attacker who controls the entry account of an attack path or a privileged account can take over the domain. 13 of 13 audit areas contain unmet requirements; 19 findings are critical. Weakest: Attack paths (0) and Object ACLs (49). The attack path analysis shows 9 paths to domain takeover, none of them open to every account of the domain. The measures of the first phase of the action plan should be implemented immediately. 2 checks were only partly assessed. 5 checks could not be assessed (data not readable or not collected).

## statusLabels

- pass: Met
- fail: Not met
- accepted: Risk accepted
- manual: Review by hand
- notAssessable: Not assessable
- notApplicable: Not applicable

## unrated

- label: not rated
- tip: Severity and CVSS apply only to a rated check and are not rated here.

## kpis

| label | value |
| --- | --- |
| Audit areas | 13 |
| Checks | 177 |
| Assessed | 172 |
| Findings | 71 |
| Critical findings | 19 |
| Affected objects | 1203 |


## areas


### PG01

- id: PG01
- code: PG01
- title: Domain, forest and trust configuration
- short: Domain &amp; trusts
- summary: Functional levels as well as type and hardening of existing trusts
- status: fail
- index: 71
- grade: C
- total: 14
- assessed: 14
- pass: 10
- fail: 4
- accepted: 0
- manual: 0
- notAssessable: 0
- notApplicable: 0
- other: 0
- itemIds:
  - AD-0101
  - AD-0102
  - AD-0103
  - AD-0104
  - AD-0105
  - AD-0106
  - AD-0107
  - AD-0108
  - AD-0109
  - AD-0110
  - AD-0111
  - AD-0112
  - AD-0113
  - AD-0601

### PG02

- id: PG02
- code: PG02
- title: Password, account and fine-grained password policies
- short: Password policies
- summary: Policies for password quality and account lockout including fine-grained policies for special groups of accounts
- status: fail
- index: 54
- grade: D
- total: 14
- assessed: 13
- pass: 5
- fail: 8
- accepted: 0
- manual: 0
- notAssessable: 1
- notApplicable: 0
- other: 1
- itemIds:
  - AD-0201
  - AD-0202
  - AD-0203
  - AD-0204
  - AD-0205
  - AD-0206
  - AD-0207
  - AD-0208
  - AD-0209
  - AD-0210
  - AD-0211
  - AD-0212
  - AD-0314
  - AD-1106

### PG03

- id: PG03
- code: PG03
- title: Privileged accounts, groups and separation of administrative accounts
- short: Privileged accounts
- summary: Membership and nesting of highly privileged groups as well as separation of administrative and personal accounts
- status: fail
- index: 69
- grade: D
- total: 22
- assessed: 21
- pass: 15
- fail: 6
- accepted: 0
- manual: 0
- notAssessable: 1
- notApplicable: 0
- other: 1
- itemIds:
  - AD-0301
  - AD-0302
  - AD-0303
  - AD-0304
  - AD-0305
  - AD-0306
  - AD-0307
  - AD-0308
  - AD-0309
  - AD-0310
  - AD-0311
  - AD-0312
  - AD-0313
  - AD-0314
  - AD-0315
  - AD-0316
  - AD-0317
  - AD-0318
  - AD-0319
  - AD-0320
  - AD-0321
  - AD-0704

### PG04

- id: PG04
- code: PG04
- title: Inactive and stale user and computer accounts
- short: Stale accounts
- summary: Identification of accounts no longer in use as attack surface
- status: fail
- index: 75
- grade: C
- total: 7
- assessed: 6
- pass: 3
- fail: 3
- accepted: 0
- manual: 0
- notAssessable: 1
- notApplicable: 0
- other: 1
- itemIds:
  - AD-0401
  - AD-0402
  - AD-0403
  - AD-0404
  - AD-0405
  - AD-0406
  - AD-0306

### PG05

- id: PG05
- code: PG05
- title: Service accounts, service principal names and gMSA
- short: Service accounts
- summary: Hardening of service accounts, SPNs relevant to kerberoasting and use of managed service accounts
- status: fail
- index: 53
- grade: D
- total: 6
- assessed: 6
- pass: 3
- fail: 3
- accepted: 0
- manual: 0
- notAssessable: 0
- notApplicable: 0
- other: 0
- itemIds:
  - AD-0501
  - AD-0502
  - AD-0503
  - AD-0504
  - AD-0505
  - AD-0808

### PG06

- id: PG06
- code: PG06
- title: Hardening, support and patch level of the domain controllers
- short: Domain controllers
- summary: Operating system and update level as well as baseline hardening of the domain controllers
- status: fail
- index: 69
- grade: D
- total: 30
- assessed: 30
- pass: 22
- fail: 8
- accepted: 0
- manual: 0
- notAssessable: 0
- notApplicable: 0
- other: 0
- itemIds:
  - AD-0601
  - AD-0602
  - AD-0603
  - AD-0604
  - AD-0605
  - AD-0606
  - AD-0607
  - AD-0608
  - AD-0609
  - AD-0610
  - AD-0611
  - AD-0612
  - AD-0613
  - AD-0614
  - AD-0615
  - AD-0616
  - AD-0617
  - AD-0618
  - AD-0619
  - AD-0620
  - AD-0621
  - AD-0622
  - AD-0623
  - AD-0624
  - AD-0625
  - AD-0626
  - AD-0627
  - AD-0628
  - AD-0629
  - AD-0630

### PG07

- id: PG07
- code: PG07
- title: Kerberos delegation
- short: Delegation
- summary: Unconstrained, constrained and resource-based delegation and its potential for abuse
- status: fail
- index: 53
- grade: D
- total: 4
- assessed: 4
- pass: 2
- fail: 2
- accepted: 0
- manual: 0
- notAssessable: 0
- notApplicable: 0
- other: 0
- itemIds:
  - AD-0701
  - AD-0702
  - AD-0703
  - AD-0704

### PG08

- id: PG08
- code: PG08
- title: Permissions on critical AD objects
- short: Object ACLs
- summary: Permission structures (ACLs) on security-critical objects including replication rights (DCSync among others)
- status: fail
- index: 49
- grade: F
- total: 11
- assessed: 11
- pass: 5
- fail: 6
- accepted: 0
- manual: 0
- notAssessable: 0
- notApplicable: 0
- other: 0
- itemIds:
  - AD-0801
  - AD-0802
  - AD-0803
  - AD-0804
  - AD-0805
  - AD-0806
  - AD-0807
  - AD-0808
  - AD-0809
  - AD-0810
  - AD-0811

### PG09

- id: PG09
- code: PG09
- title: Group Policy
- short: Group Policy
- summary: Permissions on Group Policy objects, security-critical settings and stored credentials
- status: fail
- index: 80
- grade: B
- total: 36
- assessed: 36
- pass: 19
- fail: 17
- accepted: 0
- manual: 0
- notAssessable: 0
- notApplicable: 0
- other: 0
- itemIds:
  - AD-0901
  - AD-0902
  - AD-0903
  - AD-0904
  - AD-0905
  - AD-0906
  - AD-0907
  - AD-0908
  - AD-0909
  - AD-0910
  - AD-0911
  - AD-0912
  - AD-0913
  - AD-0914
  - AD-0915
  - AD-0916
  - AD-0917
  - AD-0918
  - AD-0919
  - AD-0920
  - AD-0921
  - AD-0922
  - AD-0923
  - AD-0924
  - AD-0925
  - AD-0926
  - AD-0927
  - AD-0928
  - AD-0929
  - AD-0930
  - AD-0931
  - AD-0932
  - AD-0933
  - AD-0934
  - AD-0935
  - AD-0936

### PG10

- id: PG10
- code: PG10
- title: Active Directory Certificate Services (if present)
- short: AD CS
- summary: Certificate templates as well as enrollment and CA permissions
- status: fail
- index: 69
- grade: D
- total: 22
- assessed: 22
- pass: 20
- fail: 2
- accepted: 0
- manual: 0
- notAssessable: 0
- notApplicable: 0
- other: 0
- itemIds:
  - PKI-ESC1
  - PKI-ESC2
  - PKI-ESC3
  - PKI-ESC4
  - PKI-ESC5
  - PKI-ESC6
  - PKI-ESC7
  - PKI-ESC8
  - PKI-ESC9
  - PKI-ESC10
  - PKI-ESC11
  - PKI-ESC12
  - PKI-ESC13
  - PKI-ESC14
  - PKI-ESC15
  - PKI-ESC16
  - AD-1001
  - AD-1002
  - AD-1003
  - AD-1004
  - AD-1005
  - AD-1006

### PG11

- id: PG11
- code: PG11
- title: Administration model and tiering
- short: Tiering
- summary: Separation of administrative tiers and protection of privileged administration paths
- status: fail
- index: 68
- grade: D
- total: 7
- assessed: 6
- pass: 2
- fail: 4
- accepted: 0
- manual: 0
- notAssessable: 1
- notApplicable: 0
- other: 1
- itemIds:
  - AD-1101
  - AD-1102
  - AD-1103
  - AD-1104
  - AD-1105
  - AD-1106
  - AD-1107

### PG12

- id: PG12
- code: PG12
- title: Recoverability and protection of critical AD components
- short: Recoverability
- summary: Backup and recovery concept for domain controllers and the AD data
- status: fail
- index: 81
- grade: B
- total: 10
- assessed: 9
- pass: 7
- fail: 2
- accepted: 0
- manual: 0
- notAssessable: 1
- notApplicable: 0
- other: 1
- itemIds:
  - AD-1201
  - AD-1202
  - AD-1203
  - AD-1204
  - AD-1205
  - AD-1206
  - AD-1207
  - AD-1208
  - AD-1209
  - AD-0603

### PG13

- id: PG13
- code: PG13
- title: Attack path analysis
- short: Attack paths
- summary: Tool-based analysis of chained permissions up to highly privileged access
- status: fail
- index: 0
- grade: F
- total: 9
- assessed: 9
- pass: 0
- fail: 9
- accepted: 0
- manual: 0
- notAssessable: 0
- notApplicable: 0
- other: 0
- itemIds:
  - AD-1301.1
  - AD-1301.2
  - AD-1301.3
  - AD-1301.4
  - AD-1301.5
  - AD-1301.6
  - AD-1301.7
  - AD-1301.8
  - AD-1301.9

## items


### AD-0207

- id: AD-0207
- title: Password Not Required
- area: PG02
- areas:
  - PG02
- status: fail
- raw: Fail
- label: Not met
- severity: critical
- severityRank: 4
- summary: User accounts exist that do not require passwords.
- cvss: 9.1
- affected: 1
- details:
  - kiosk.lobby (user account)
- moreDetails: 0
- risk:
  > The flag PASSWD_NOTREQD allows setting no or an empty password for an account and thereby bypassing the password policy.
  > - Tier 0/1: If present on privileged identities, risk is critical (credentialless or weak-credential accounts become immediate compromise).
  > - Tier 2: Enables persistence and makes password hygiene auditing unreliable.
  > - Business impact: Unauthorized access, easy compromise via password spraying, increased support burden and audit findings.
- mitigation:
  > Step-by-step remediation
  > - Immediate containment
  > - Disable any enabled PASSWD_NOTREQD account not explicitly required.
  > - For privileged accounts, remove from privileged groups before disable if compromise is suspected.
  > - Correct provisioning
  > - For legitimate accounts: set a strong password, then clear the flag.
  > - Prefer modern provisioning methods and enforce policy-based validation in the join/provision pipeline.
  > - Clear the flag
  > - Use ADUC (Account tab) or PowerShell to remove the flag via Set-ADAccountControl (preferred) or by updating userAccountControl safely.
  > - Enforce endpoint policy
  > - Ensure Accounts: Limit local account use of blank passwords to console logon only is Enabled across all tiers, especially Tier 0/1 systems.
  > - Prevent recurrence
  > - Monitor account change events (DC Security logs) for modifications to userAccountControl and alert on enabling password-not-required related flags.
  > Rollback
  > - If clearing the flag causes operational issues for a legacy process, disable the legacy provisioning path and redesign the process; do not re-enable password-not-required on production identities as a “fix”.
- remediation:
  > Force password requirements on all interactive accounts. For service principals, convert them to managed service accounts or rotate credentials regularly.
  > See also AD-0211 (only pre-created computer accounts that never signed in).
- references:
  - https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/accounts-domain-member-passwords-must-meet-complexity-requirements
  - https://learn.microsoft.com/en-us/windows/win32/adschema/a-useraccountcontrol
  - https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/accounts-limit-local-account-use-of-blank-passwords-to-console-logon-only
  - https://attack.mitre.org/techniques/T1078/
  - https://attack.mitre.org/techniques/T1098/
- category: Account Security
- postureWeight: 9.1

#### table

| Object | Finding |
| --- | --- |
| kiosk.lobby | user account |

- more: 0

### AD-0208

- id: AD-0208
- title: AS-REP Roastable Accounts (Kerberos Pre-authentication Disabled)
- area: PG02
- areas:
  - PG02
- status: fail
- raw: Warning
- label: Not met
- severity: critical
- severityRank: 4
- summary: 1 AS-REP roastable accounts found.
- cvss: 9.0
- affected: 1
- details:
  - scan.copier (groups: Domain Users)
- moreDetails: 0
- risk:
  > Without Kerberos pre-authentication anyone can request an encrypted ticket for the account without signing in and crack its password offline.
  > - Security impact: Offline password cracking, leading to account compromise.
  > - Tier implications:
  > - Tier 0: If enabled on privileged accounts, this can be a direct escalator to forest compromise.
  > - Tier 1/2: Enables lateral movement and can become Tier 0 compromise via credential reuse, delegation abuse, or ACL control paths.
  > - Business impact: Compromise of service accounts, data access, privilege escalation, and persistence.
- mitigation:
  > - Identify and classify
  > - Enumerate all accounts with pre-auth disabled.
  > - Classify by function, Tier impact, and privileges.
  > - Re-enable Kerberos pre-authentication
  > - Remove DONT_REQ_PREAUTH by clearing the “Do not require Kerberos preauthentication” option.
  > - Prefer PowerShell for repeatable remediation:
  > # Clear the DoesNotRequirePreAuth flag
  > Set-ADAccountControl -Identity &lt;SamAccountName> -DoesNotRequirePreAuth $false
  > - Rotate credentials
  > - Force password reset for every remediated account (assume prior AS-REP could have been captured historically).
  > - If service accounts are involved, coordinate with service owners, update service configurations, and validate.
  > - Migrate automation to gMSA where feasible
  > - Replace user-based service accounts with gMSA to eliminate static passwords.
  > - Harden privileged/Tier 0 accounts
  > - Prohibit pre-auth disablement on all Tier 0 and privileged accounts by process and monitoring controls.
  > - Consider Protected Users group where feasible (after compatibility validation).
- remediation: Enable Kerberos pre-authentication on all accounts, rotate credentials for impacted principals, and migrate service automation to gMSA. Restrict privileged accounts to Protected Users / smart-card enforced policies.
- references:
  - https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/accounts-kerberos-preauthentication
  - https://attack.mitre.org/techniques/T1558/004/
  - https://learn.microsoft.com/openspecs/windows_protocols/ms-kile/4ce3ddc0-aaaa-4a1b-b48b-62a07e906926
  - https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4771
  - https://learn.microsoft.com/windows-server/security/windows-authentication/how-to-configure-protected-accounts
- mitre:
  - T1558.004
  - T1558
- category: Account Security
- postureWeight: 9.0

#### table

| Object | Finding |
| --- | --- |
| scan.copier | groups: Domain Users |

- more: 0

### AD-0303

- id: AD-0303
- title: Backup Operators Membership Not Minimized
- area: PG03
- areas:
  - PG03
- status: fail
- raw: Fail
- label: Not met
- severity: critical
- severityRank: 4
- summary: Members of Backup Operators: 1; interactive user accounts among them: 1.
- cvss: 9.1
- affected: 1
- details:
  - e.schulz (user account)
- moreDetails: 0
- risk: Members of Backup Operators may back up and restore files regardless of file permissions, also on domain controllers. The database NTDS.dit with all password hashes (including krbtgt) can thereby be copied. This is in effect the compromise of the domain.
- mitigation:
  > - Treat DC backups as Tier 0 assets:
  > - Restrict who can back up DCs and who can read backup data.
  > - Harden backup storage:
  > - Use access-controlled repositories, separate admin identities, and (where available) immutability/WORM protections.
  > - Reduce standing privilege:
  > - Avoid persistent Backup Operators rights; use time-bound access and change control.
  > - Monitor backup access:
  > - Alert on unusual reads, exports, or large transfers from backup repositories.
  > - Incident response integration:
  > - If backup data exposure is suspected, treat it as potential credential compromise and plan rotations accordingly.
- remediation:
  > Restrict Backup Operators to the dedicated backup service identities, protect their credentials like Tier 0 secrets, prefer agent-based backup software that does not need the group, secure and monitor access to backup repositories and VSS snapshots.
  > See also AD-0302 (members of the operator groups), AD-0319 (exclusion of the operator groups from the AdminSDHolder protection).
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-b--privileged-accounts-and-groups-in-active-directory
- category: Privileged Access
- postureWeight: 9.1

#### table

| Object | Finding |
| --- | --- |
| e.schulz | user account |

- more: 0

### AD-0604

- id: AD-0604
- title: LDAP Signing and Channel Binding
- area: PG06
- areas:
  - PG06
- status: fail
- raw: Fail
- label: Not met
- severity: critical
- severityRank: 4
- summary: LDAP hardening is incomplete: channel binding is not enforced.
- cvss: 9.3
- affected: 1
- details:
  - LDAP channel binding tokens are not required.
- moreDetails: 0
- risk: LDAP signing and channel binding protect the connection to the directory against tampering and relaying. Without them an attacker in the network can relay sign-ins to LDAP through man-in-the-middle or NTLM relay and make changes to the directory on behalf of the victim, for example set delegations or group memberships. This reaches up to takeover of the domain.
- mitigation:
  > Step 1 — Prepare and discover non-compliant clients
  > - Ensure domain controllers are updated to versions that support discovery eventing for LDAP signing and channel binding hardening.
  > - Enable discovery/auditing per Microsoft guidance.
  > - Collect and analyze LDAP-related events on DCs to identify:
  > - Clients using unsigned binds
  > - Clients missing CBT on LDAPS binds
  > - Engage application owners to remediate non-compliant clients before enforcement.
  > Step 2 — Enforce LDAP signing on domain controllers
  > - Configure a Tier 0 baseline GPO:
  > - “Domain controller: LDAP server signing requirements” = Require signing
  > - Validate:
  > - LDAP applications continue to function.
  > - Clients using simple binds are using LDAPS/TLS as required.
  > Step 3 — Enforce LDAP channel binding in a phased approach
  > - Start with:
  > - “Domain controller: LDAP server channel binding token requirements” = When supported
  > - Monitor discovery events and remediate remaining non-compliant clients.
  > - After compliance is achieved:
  > - Set the policy to Always
  > - If an exception is required for a specific legacy client:
  > - Isolate that client (network segmentation)
  > - Implement compensating controls
  > - Time-bound the exception with a decommission/upgrade plan
  > Step 4 — Harden LDAPS prerequisites
  > - Ensure DCs have valid server authentication certificates for LDAPS.
  > - Maintain modern TLS configurations (TLS 1.2+ baseline) to ensure CBT is meaningful and the channel is protected.
  > Step 5 — Validate and operationalize
  > - Update runbooks and monitoring:
  > - Alert on LDAP binds rejected due to signing/CBT enforcement.
  > - Ensure Tier 0 administrative tooling uses compliant libraries and configurations.
- remediation: Set the LDAP server signing requirement to 'Require signing' and enable channel binding tokens on all domain controllers.
- references:
  - https://support.microsoft.com/topic/2020-ldap-changes-and-security-hardening-6b3ba5f2-08a5-348e-9b96-1c4ce83a2723
  - https://support.microsoft.com/topic/2020-2023-and-2024-ldap-channel-binding-and-ldap-signing-requirements-for-windows-kb4520412-ef185fb8-00f7-167d-744c-f299a66fc00a
  - https://learn.microsoft.com/troubleshoot/windows-server/active-directory/enable-ldap-signing-in-windows-server
  - https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/domain-controller-ldap-server-channel-binding-token-requirements
  - https://attack.mitre.org/techniques/T1557/
- category: Infrastructure Security
- postureWeight: 9.3

#### table

| Finding |
| --- |
| LDAP channel binding tokens are not required. |

- more: 0

### AD-0608

- id: AD-0608
- title: Pass-the-Credential Surface (Spooler/WebClient)
- area: PG06
- areas:
  - PG06
- status: fail
- raw: Fail
- label: Not met
- severity: critical
- severityRank: 4
- summary: High-risk services remain enabled on Domain Controllers.
- cvss: 9.3
- affected: 1
- details:
  - DC02: Print Spooler enabled
- moreDetails: 0
- risk:
  > - Security impact: Enables credential replay and relay paths leading to lateral movement and privilege escalation; accelerates Tier 0 compromise.
  > - Tier 0 impact: Credential theft/relay involving DCs or privileged accounts can become full forest compromise.
  > - Business impact: High likelihood of rapid domain takeover and ransomware propagation.
- mitigation:
  > - Remove unnecessary services from Domain Controllers
  > - Print Spooler
  > - If DC is not a print server (preferred): disable the service.
  > - Steps:
  > Stop-Service Spooler -Force
  > Set-Service Spooler -StartupType Disabled
  > - Ensure printing is moved to dedicated print servers (Tier 1/2), not DCs.
  > - WebClient
  > - If WebDAV client functionality is not explicitly required on DCs: disable.
  > Stop-Service WebClient -Force
  > Set-Service WebClient -StartupType Disabled
  > - Harden against NTLM relay
  > - Apply Microsoft’s guidance for mitigating NTLM relay attacks (especially where AD CS or HTTP endpoints exist).
  > - Enforce signing and extended protections where available (SMB signing, LDAP signing/channel binding, EPA for IIS/HTTP endpoints).
  > - Reduce credential material exposure
  > - Implement privileged account protections:
  > - Add Tier 0 admin accounts to Protected Users (after testing Kerberos/AES prerequisites).
  > - Use Authentication Policies/Silos to restrict where privileged accounts can log on.
  > - Enable Credential Guard/Remote Credential Guard where feasible for administrative endpoints.
  > - Reduce NTLM usage strategically
  > - Audit and reduce NTLM dependencies; progressively restrict incoming and outgoing NTLM according to Microsoft baselines and compatibility.
  > - Ensure Kerberos is healthy (DNS/time/SPNs) to avoid operational backslides to NTLM.
  > - Tiering enforcement
  > - Require privileged logons to occur only from PAWs in Tier 0/1 admin networks.
  > - Prevent privileged accounts from interactive logon on Tier 2 endpoints.
- remediation: Disable the Print Spooler service on all Domain Controllers and WebClient on Tier 0 systems unless explicitly required and isolated.
- references:
  - https://learn.microsoft.com/defender-for-identity/recommendations/disable-print-spooler-service-on-domain-controllers
  - https://support.microsoft.com/topic/kb5005010
  - https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/protected-users-security-group
  - https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/authentication-policies-and-authentication-policy-silos
  - https://attack.mitre.org/techniques/T1550/002/
  - https://support.microsoft.com/topic/kb5005413-mitigating-ntlm-relay-attacks-on-active-directory-certificate-services-ad-cs-3612b773-4043-4aa9-b23d-b87910cd3429
- category: Operations
- postureWeight: 9.3

#### table

| Object | Finding |
| --- | --- |
| DC02 | Print Spooler enabled |

- more: 0

### AD-0801

- id: AD-0801
- title: Non-DC Principals with Directory Replication Rights (DCSync)
- area: PG08
- areas:
  - PG08
- status: fail
- raw: Fail
- label: Not met
- severity: critical
- severityRank: 4
- summary: 1 principal besides domain controllers (Monitoring) holds replication rights and can perform DCSync.
- cvss: 9.1
- affected: 1
- details:
  - LAB\Monitoring: can perform DCSync
- moreDetails: 0
- risk: DCSync means: an account with the right “Replicating Directory Changes All” can behave like a DC towards a domain controller and retrieve the password hashes of all accounts, including krbtgt. This enables Golden Tickets and the permanent takeover of the forest. The abuse often needs no interactive sign-in on a DC and therefore hardly stands out.
- mitigation:
  > - Inventory and justify replication rights
  > - Produce a definitive list of principals holding replication extended rights.
  > - Require explicit business justification for any non-DC principal (typical exception: tightly-scoped directory sync service accounts).
  > - Remove replication rights from non-approved principals
  > - Strip Get-Changes, Get-Changes-All, and Get-Changes-In-Filtered-Set from any identity that is not a DC or formally approved sync account.
  > - Harden directory synchronization exceptions
  > - If a sync solution requires replication rights, isolate the sync identity:
  > - Use a dedicated account (no mailbox, no interactive logon, no local admin rights).
  > - Constrain logon to approved hosts only (tier-aligned, hardened, monitored).
  > - Document ownership, use case, and break-glass rollback procedure.
  > - Enable monitoring and drift control
  > - Alert on any change to these rights on the domain root.
  > - Monitor for replication activity from non‑DC systems and investigate immediately.
- remediation:
  > Remove the replication rights from every principal that is not a domain controller or a documented directory-synchronisation account. For synchronisation accounts such as the Entra Connect connector, keep the account in Tier 0, restrict where it can log on and monitor its use.
  > See also AD-1301 (attack path analysis across rights and memberships).
- references:
  - https://learn.microsoft.com/windows/win32/adschema/r-ds-replication-get-changes-all
- category: Privileged Access
- postureWeight: 9.1

#### table

| Object | Finding |
| --- | --- |
| LAB\\Monitoring | can perform DCSync |

- more: 0

### AD-0802

- id: AD-0802
- title: Sensitive AD Object ACL Exposure
- area: PG08
- areas:
  - PG08
- status: fail
- raw: Fail
- label: Not met
- severity: critical
- severityRank: 4
- summary: 2 entries grant control over Tier 0 objects to non-Tier-0 principals.
- cvss: 9.9
- affected: 2
- details:
  - CN=Domain Admins: LAB\IAM Connector write access to all properties (GenericWrite)
  - Domain root: LAB\Exchange Windows Permissions WriteDacl (can change the permissions)
- moreDetails: 0
- risk:
  > The ACL (access control list) of an AD object defines who may read it, change it or grant new permissions on it. If a principal outside Tier 0 has write rights on Tier 0 objects, it can obtain domain rights.
  > - Security impact: Direct privilege escalation; persistence; credential theft via replication rights.
  > - Tier implications:
  > - Tier 0: Any unauthorized write/control rights on Tier 0 objects is a high-confidence forest compromise path.
  > - Tier 1/2: May create indirect control paths into Tier 0 via delegated rights and group nesting.
  > - Business impact: Loss of domain integrity, inability to trust identity system, extensive incident response and recovery.
- mitigation:
  > - Establish Tier 0 ACL baselines
  > - Define baseline ACLs for Tier 0 objects/containers (Domain root, AdminSDHolder, privileged groups, DC OU).
  > - Limit write/control permissions to Tier 0 admin groups only.
  > - Remediate unauthorized ACEs
  > - Remove GenericAll, WriteDacl, WriteOwner, and broad WriteProperty rights from non-approved principals.
  > - Validate inheritance and protected object behaviors (AdminSDHolder/SDProp).
  > - Control replication rights
  > - Ensure only Domain Controllers (and explicitly authorized sync services, if required) have replication rights.
  > - Remove replication extended rights from non-approved accounts.
  > - Enable and tune auditing
  > - Enable Advanced Audit Policy for Directory Service Changes.
  > - Apply SACLs on Tier 0 objects for sensitive attribute changes and permission changes.
  > - Change management
  > - Require Tier 0 change control for all ACL modifications on sensitive objects.
  > - Implement routine drift detection.
- remediation: Remove the listed entries and owners (or move the principal into a Tier 0 group), re-run the check, and review the Directory Service Changes audit log (event 5136) for who added them. Document legitimate delegations such as Exchange or provisioning tools and restrict them to the minimum rights and scope.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory
  - https://attack.mitre.org/techniques/T1003/006/
  - https://learn.microsoft.com/windows/win32/adschema/r-ds-replication-get-changes
  - https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-directory-service-changes
  - https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5136
  - https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration
- mitre:
  - T1003.006
  - T1098
- category: Privileged Access
- postureWeight: 9.9

#### table

| Object | Finding |
| --- | --- |
| CN=Domain Admins | LAB\\IAM Connector write access to all properties (GenericWrite) |
| Domain root | LAB\\Exchange Windows Permissions WriteDacl (can change the permissions) |

- more: 0

### AD-0804

- id: AD-0804
- title: Excessive Rights Delegated on Organizational Units
- area: PG08
- areas:
  - PG08
- status: fail
- raw: Fail
- label: Not met
- severity: critical
- severityRank: 4
- summary: OU delegations: 4 critical, 1 to review.
- cvss: 9.9
- affected: 5
- details:
  - OU=Servers: LAB\Server Team full control (GenericAll) (OU contains protected Tier 0 objects)
  - OU=Servers: LAB\SQL Team write access to all properties (GenericWrite) (OU contains protected Tier 0 objects)
  - OU=Service: LAB\Helpdesk full control (GenericAll) (OU contains protected Tier 0 objects)
  - OU=Service: LAB\Onboarding Service write access to all properties (GenericWrite) (OU contains protected Tier 0 objects)
  - OU=Workstations: LAB\Helpdesk full control (GenericAll)
- moreDetails: 0
- risk: Whoever holds far-reaching rights on an organizational unit (full control, WriteDACL, WriteOwner) can take over the objects it contains, link GPOs and reset passwords. If the OU contains Tier 0 objects or sensitive GPOs apply there, this leads to the compromise of higher tiers.
- mitigation:
  > - Re-baseline delegation using role separation:
  > - Build tier-specific delegation groups (Tier-1 server ops, Tier-2 workstation ops) and ensure they have no write access to Tier-0 scopes.
  > - Eliminate dangerous rights where not strictly required:
  > - Replace “GenericAll” style delegation with precise, minimal tasks (e.g., password reset only on a defined OU of standard users).
  > - Avoid WriteDACL/WriteOwner delegation except for Tier-0 security administrators.
  > - Protect high-value containers:
  > - Apply protected ACLs to Tier-0 OUs (DC OU, admin workstation OU, PKI/CA OU).
  > - Disable inheritance where it creates accidental privilege flows from lower tiers.
  > - Operational governance:
  > - Document delegations (owner, purpose, ticket reference).
  > - Audit delegation periodically; stale delegations are common and dangerous.
- remediation: Replace full-control delegations by task-specific rights (for example reset password or create computer objects), never delegate to Domain Users or Authenticated Users, and keep Tier 0 objects out of delegated OUs. Review every WriteDacl/WriteOwner delegation.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/plan/delegating-administration-of-account-ous-and-resource-ous
- category: Privileged Access
- postureWeight: 9.9

#### table

| Object | Finding |
| --- | --- |
| OU=Servers | LAB\\Server Team full control (GenericAll) (OU contains protected Tier 0 objects) |
| OU=Servers | LAB\\SQL Team write access to all properties (GenericWrite) (OU contains protected Tier 0 objects) |
| OU=Service | LAB\\Helpdesk full control (GenericAll) (OU contains protected Tier 0 objects) |
| OU=Service | LAB\\Onboarding Service write access to all properties (GenericWrite) (OU contains protected Tier 0 objects) |
| OU=Workstations | LAB\\Helpdesk full control (GenericAll) |

- more: 0

### AD-1106

- id: AD-1106
- title: LAPS / Windows LAPS Coverage
- area: PG11
- areas:
  - PG11
  - PG02
- status: fail
- raw: Warning
- label: Not met
- severity: critical
- severityRank: 4
- summary: LAPS manages 84% of 33 active member computers (signed in within the last 90 days, domain controllers excluded).
- cvss: 9.6
- affected: 5
- details:
  - SRV-ERP01: no LAPS password expiration time set
  - SRV-SCAN01: no LAPS password expiration time set
  - WKS-007: no LAPS password expiration time set
  - WKS-011: no LAPS password expiration time set
  - WKS-019: no LAPS password expiration time set
- moreDetails: 0
- risk: LAPS (Local Administrator Password Solution) gives the local administrator account of every computer a unique, random and regularly changed password and stores it in the directory. Without LAPS computers often share the same local administrator password. If it is stolen on one system (pass-the-hash), the attacker gains administrator access to all systems with the same password. This enables fast spreading, for example of ransomware, access to servers with sensitive workloads and indirectly also up to Tier 0.
- mitigation:
  > - Design tier-aligned LAPS policy
  > - Define separate LAPS policies per tier (Tier 1 server class vs Tier 2 endpoint class) with appropriate rotation.
  > - Ensure “password readers” are restricted to the minimum operational groups per tier.
  > - Deploy Windows LAPS
  > - Enable LAPS policies via GPO and ensure the LAPS client is available on managed endpoints (per OS support).
  > - Enable password rotation and enforce complexity requirements.
  > - Harden ACLs
  > - Restrict read access to password attributes:
  > - Remove broad principals.
  > - Delegate to tier-specific helpdesk/admin groups only.
  > - Ensure OU inheritance is correct and does not inadvertently grant access across tiers.
  > - Operationalize rotation and monitoring
  > - Enforce rotation cadence and validate.
  > - Alert on unusual reads of LAPS password attributes and bulk access patterns.
  > - Legacy compatibility and exceptions
  > - Document non-managed systems and establish compensating controls (network isolation, restricted admin access, accelerated upgrade).
- remediation: Introduce Windows LAPS: extend the AD schema (Update-LapsADSchema), roll out the LAPS policy to all member computers through Group Policy and restrict reading the passwords per OU to the responsible tier.
- references:
  - https://learn.microsoft.com/windows-server/identity/laps/laps-overview
- category: Domain Configuration
- postureWeight: 9.6

#### table

| Computer | Operating system | LAPS expiration time | Status |
| --- | --- | --- | --- |
| SRV-ERP01 | Windows Server 2012 R2 Standard |  | Not managed by LAPS |
| SRV-SCAN01 | Windows Server 2016 Standard |  | Not managed by LAPS |
| WKS-007 | Windows 11 Enterprise |  | Not managed by LAPS |
| WKS-011 | Windows 11 Enterprise |  | Not managed by LAPS |
| WKS-019 | Windows 11 Enterprise |  | Not managed by LAPS |

- more: 0

### AD-1301.1

- id: AD-1301.1
- title: Attack path from Exchange Windows Permissions to Domain root through WriteDacl
- area: PG13
- areas:
  - PG13
- status: fail
- raw: Fail
- label: Not met
- severity: critical
- severityRank: 4
- summary: The group Exchange Windows Permissions reaches Domain root in 1 step (WriteDacl) and can take over the domain with it.
- path: 0
- cvss: 9.0
- affected: 1
- moreDetails: 0
- risk: - WriteDacl: Exchange Windows Permissions can change the permissions of the domain object, grant itself replication rights and then read all password hashes (DCSync).
- mitigation:
  > - WriteDacl: Remove the permission WriteDacl of Exchange Windows Permissions on Domain root. Then check the ACL for entries that were already added with it.
  > - Repeat the analysis afterwards: a longer path can remain.
- remediation: Remove the permission WriteDacl of Exchange Windows Permissions on Domain root.
- references:
  - https://learn.microsoft.com/security/privileged-access-workstations/privileged-access-access-model
  - https://attack.mitre.org/techniques/T1484/
- mitre:
  - T1484
  - T1098
  - T1003.006
  - T1558
  - T1222.001
- category: Privileged Access
- postureWeight: 9.0

### AD-1301.2

- id: AD-1301.2
- title: Attack path from IAM Connector to Domain Admins through GenericWrite
- area: PG13
- areas:
  - PG13
- status: fail
- raw: Fail
- label: Not met
- severity: critical
- severityRank: 4
- summary: The user IAM Connector reaches Domain Admins in 1 step (GenericWrite) and can take over the domain with it.
- path: 1
- cvss: 9.0
- affected: 1
- moreDetails: 0
- risk: - GenericWrite: IAM Connector can change the properties of the group Domain Admins, the attribute member too: any account can be added as a member.
- mitigation:
  > - GenericWrite: Remove the permission GenericWrite of IAM Connector on Domain Admins. When a task is delegated, grant only the single right, for example to reset passwords.
  > - Repeat the analysis afterwards: a longer path can remain.
- remediation: Remove the permission GenericWrite of IAM Connector on Domain Admins.
- references:
  - https://learn.microsoft.com/security/privileged-access-workstations/privileged-access-access-model
  - https://attack.mitre.org/techniques/T1484/
- mitre:
  - T1484
  - T1098
  - T1003.006
  - T1558
  - T1222.001
- category: Privileged Access
- postureWeight: 9.0

### AD-1301.3

- id: AD-1301.3
- title: Attack path from Monitoring to Domain root through DCSync
- area: PG13
- areas:
  - PG13
- status: fail
- raw: Fail
- label: Not met
- severity: critical
- severityRank: 4
- summary: The user Monitoring reaches Domain root in 1 step (DCSync) and can take over the domain with it.
- path: 2
- cvss: 9.0
- affected: 1
- moreDetails: 0
- risk: - DCSync: Monitoring may replicate directory data like a domain controller and can read all password hashes of the domain with it, the one of krbtgt too.
- mitigation:
  > - DCSync: Remove the replication rights of Monitoring on Domain root. Only domain controllers and a documented directory synchronization account need them. If it may have been used, reset the password of krbtgt twice and the passwords of privileged accounts.
  > - Repeat the analysis afterwards: a longer path can remain.
- remediation: Remove the replication rights of Monitoring on Domain root. Only domain controllers and a documented directory synchronization account need them.
- references:
  - https://learn.microsoft.com/security/privileged-access-workstations/privileged-access-access-model
  - https://attack.mitre.org/techniques/T1484/
- mitre:
  - T1484
  - T1098
  - T1003.006
  - T1558
  - T1222.001
- category: Privileged Access
- postureWeight: 9.0

### AD-1301.4

- id: AD-1301.4
- title: Attack path from SRV-ERP01 to Domain Controllers through Unconstrained
- area: PG13
- areas:
  - PG13
- status: fail
- raw: Fail
- label: Not met
- severity: critical
- severityRank: 4
- summary: The computer SRV-ERP01 reaches Domain Controllers in 1 step (Unconstrained) and can take over the domain with it.
- path: 3
- cvss: 9.0
- affected: 1
- moreDetails: 0
- risk: - Unconstrained: SRV-ERP01 keeps the Kerberos tickets (TGT) of all accounts that log on there. When a domain controller is coerced to authenticate to SRV-ERP01, its ticket is enough to take over the domain.
- mitigation:
  > - Unconstrained: Remove the unconstrained delegation of SRV-ERP01. If the service needs delegation, constrain it to the single target services. Mark privileged accounts as "Account is sensitive and cannot be delegated" and disable the print spooler on domain controllers.
  > - Repeat the analysis afterwards: a longer path can remain.
- remediation: Remove the unconstrained delegation of SRV-ERP01. If the service needs delegation, constrain it to the single target services.
- references:
  - https://learn.microsoft.com/security/privileged-access-workstations/privileged-access-access-model
  - https://attack.mitre.org/techniques/T1484/
- mitre:
  - T1484
  - T1098
  - T1003.006
  - T1558
  - T1222.001
- category: Privileged Access
- postureWeight: 9.0

### AD-1301.5

- id: AD-1301.5
- title: Attack path from SRV-WEB01 to DC01 through AllowedToDelegate
- area: PG13
- areas:
  - PG13
- status: fail
- raw: Fail
- label: Not met
- severity: critical
- severityRank: 4
- summary: The computer SRV-WEB01 reaches DC01 in 1 step (AllowedToDelegate) and can take over the domain with it.
- path: 4
- cvss: 9.0
- affected: 1
- moreDetails: 0
- risk: - AllowedToDelegate: SRV-WEB01 may act as another user towards a service of DC01, also as a domain administrator whose account is not protected against delegation.
- mitigation:
  > - AllowedToDelegate: Remove the services of DC01 from the delegation targets of SRV-WEB01 (msDS-AllowedToDelegateTo). Add privileged accounts to the group Protected Users or protect them against delegation.
  > - Repeat the analysis afterwards: a longer path can remain.
- remediation: Remove the services of DC01 from the delegation targets of SRV-WEB01 (msDS-AllowedToDelegateTo).
- references:
  - https://learn.microsoft.com/security/privileged-access-workstations/privileged-access-access-model
  - https://attack.mitre.org/techniques/T1484/
- mitre:
  - T1484
  - T1098
  - T1003.006
  - T1558
  - T1222.001
- category: Privileged Access
- postureWeight: 9.0

### AD-1301.6

- id: AD-1301.6
- title: Attack path from Helpdesk to Domain Admins through GenericAll
- area: PG13
- areas:
  - PG13
- status: fail
- raw: Fail
- label: Not met
- severity: critical
- severityRank: 4
- summary: The group Helpdesk reaches Domain Admins in 3 steps (GenericAll → Contains → MemberOf) and can take over the domain with it.
- path: 5
- cvss: 9.0
- affected: 1
- moreDetails: 0
- risk:
  > - GenericAll: Helpdesk has full control of OU=Service and can set permissions that the objects in it inherit.
  > - Contains: svc_backup is in OU=Service. Who controls OU=Service also reaches svc_backup through inherited permissions or a linked Group Policy object.
  > - MemberOf: svc_backup is a member of Domain Admins. Who takes over svc_backup has all rights of this group.
- mitigation:
  > - GenericAll: Remove the permission GenericAll of Helpdesk on OU=Service. When a task is delegated, grant only the single right, for example to reset passwords.
  > - Contains: Move svc_backup from OU=Service to an OU that only domain administrators control.
  > - MemberOf: Remove svc_backup from the group Domain Admins. If the account needs single rights, delegate exactly these.
  > - Repeat the analysis afterwards: a longer path can remain.
- remediation: Remove the permission GenericAll of Helpdesk on OU=Service. Also move svc_backup from OU=Service to an OU that only domain administrators control.
- references:
  - https://learn.microsoft.com/security/privileged-access-workstations/privileged-access-access-model
  - https://attack.mitre.org/techniques/T1484/
- mitre:
  - T1484
  - T1098
  - T1003.006
  - T1558
  - T1222.001
- category: Privileged Access
- postureWeight: 9.0

### AD-1301.7

- id: AD-1301.7
- title: Attack path from Onboarding Service to Domain Admins through GenericWrite
- area: PG13
- areas:
  - PG13
- status: fail
- raw: Fail
- label: Not met
- severity: critical
- severityRank: 4
- summary: The user Onboarding Service reaches Domain Admins in 3 steps (GenericWrite → Contains → MemberOf) and can take over the domain with it.
- path: 6
- cvss: 9.0
- affected: 1
- moreDetails: 0
- risk:
  > - GenericWrite: Onboarding Service can change the properties of OU=Service, for example link a Group Policy object through gPLink that applies to the objects in it.
  > - Contains: svc_backup is in OU=Service. Who controls OU=Service also reaches svc_backup through inherited permissions or a linked Group Policy object.
  > - MemberOf: svc_backup is a member of Domain Admins. Who takes over svc_backup has all rights of this group.
- mitigation:
  > - GenericWrite: Remove the permission GenericWrite of Onboarding Service on OU=Service. When a task is delegated, grant only the single right, for example to reset passwords.
  > - Contains: Move svc_backup from OU=Service to an OU that only domain administrators control.
  > - MemberOf: Remove svc_backup from the group Domain Admins. If the account needs single rights, delegate exactly these.
  > - Repeat the analysis afterwards: a longer path can remain.
- remediation: Remove the permission GenericWrite of Onboarding Service on OU=Service. Also move svc_backup from OU=Service to an OU that only domain administrators control.
- references:
  - https://learn.microsoft.com/security/privileged-access-workstations/privileged-access-access-model
  - https://attack.mitre.org/techniques/T1484/
- mitre:
  - T1484
  - T1098
  - T1003.006
  - T1558
  - T1222.001
- category: Privileged Access
- postureWeight: 9.0

### AD-1301.8

- id: AD-1301.8
- title: Attack path from Server Team to DC01 through GenericAll
- area: PG13
- areas:
  - PG13
- status: fail
- raw: Fail
- label: Not met
- severity: critical
- severityRank: 4
- summary: The group Server Team reaches DC01 in 3 steps (GenericAll → Contains → AllowedToDelegate) and can take over the domain with it.
- path: 7
- cvss: 9.0
- affected: 1
- moreDetails: 0
- risk:
  > - GenericAll: Server Team has full control of OU=Servers and can set permissions that the objects in it inherit.
  > - Contains: SRV-WEB01 is in OU=Servers. Who controls OU=Servers also reaches SRV-WEB01 through inherited permissions or a linked Group Policy object.
  > - AllowedToDelegate: SRV-WEB01 may act as another user towards a service of DC01, also as a domain administrator whose account is not protected against delegation.
- mitigation:
  > - GenericAll: Remove the permission GenericAll of Server Team on OU=Servers. When a task is delegated, grant only the single right, for example to reset passwords.
  > - Contains: Move SRV-WEB01 from OU=Servers to an OU that only domain administrators control.
  > - AllowedToDelegate: Remove the services of DC01 from the delegation targets of SRV-WEB01 (msDS-AllowedToDelegateTo). Add privileged accounts to the group Protected Users or protect them against delegation.
  > - Repeat the analysis afterwards: a longer path can remain.
- remediation: Remove the permission GenericAll of Server Team on OU=Servers. Also move SRV-WEB01 from OU=Servers to an OU that only domain administrators control.
- references:
  - https://learn.microsoft.com/security/privileged-access-workstations/privileged-access-access-model
  - https://attack.mitre.org/techniques/T1484/
- mitre:
  - T1484
  - T1098
  - T1003.006
  - T1558
  - T1222.001
- category: Privileged Access
- postureWeight: 9.0

### AD-1301.9

- id: AD-1301.9
- title: Attack path from SQL Team to DC01 through GenericWrite
- area: PG13
- areas:
  - PG13
- status: fail
- raw: Fail
- label: Not met
- severity: critical
- severityRank: 4
- summary: The group SQL Team reaches DC01 in 3 steps (GenericWrite → Contains → AllowedToDelegate) and can take over the domain with it.
- path: 8
- cvss: 9.0
- affected: 1
- moreDetails: 0
- risk:
  > - GenericWrite: SQL Team can change the properties of OU=Servers, for example link a Group Policy object through gPLink that applies to the objects in it.
  > - Contains: SRV-WEB01 is in OU=Servers. Who controls OU=Servers also reaches SRV-WEB01 through inherited permissions or a linked Group Policy object.
  > - AllowedToDelegate: SRV-WEB01 may act as another user towards a service of DC01, also as a domain administrator whose account is not protected against delegation.
- mitigation:
  > - GenericWrite: Remove the permission GenericWrite of SQL Team on OU=Servers. When a task is delegated, grant only the single right, for example to reset passwords.
  > - Contains: Move SRV-WEB01 from OU=Servers to an OU that only domain administrators control.
  > - AllowedToDelegate: Remove the services of DC01 from the delegation targets of SRV-WEB01 (msDS-AllowedToDelegateTo). Add privileged accounts to the group Protected Users or protect them against delegation.
  > - Repeat the analysis afterwards: a longer path can remain.
- remediation: Remove the permission GenericWrite of SQL Team on OU=Servers. Also move SRV-WEB01 from OU=Servers to an OU that only domain administrators control.
- references:
  - https://learn.microsoft.com/security/privileged-access-workstations/privileged-access-access-model
  - https://attack.mitre.org/techniques/T1484/
- mitre:
  - T1484
  - T1098
  - T1003.006
  - T1558
  - T1222.001
- category: Privileged Access
- postureWeight: 9.0

### PKI-ESC1

- id: PKI-ESC1
- title: Requester-Supplied Subject on Authentication Templates (ESC1)
- area: PG10
- areas:
  - PG10
- status: fail
- raw: Fail
- label: Not met
- severity: critical
- severityRank: 4
- summary: Published templates that allow requesting certificates for other identities: 1 open to broad groups, 0 open to delegated groups.
- cvss: 9.9
- affected: 1
- details:
  - VPN-Client (VPN Client): ESC1: the requester supplies the subject and the certificate allows authentication; enrollment by LAB\Domain Users (broad group)
- moreDetails: 0
- risk: Every member of a group that may enroll can obtain a certificate in the name of a domain administrator and log on with it. A password reset does not help: the certificate stays valid until it expires or is revoked.
- mitigation:
  > - Set the subject name of the template to "Build from this Active Directory information".
  > - Where the requester has to supply the name, require the approval of a CA certificate manager.
  > - Limit Enroll and Autoenroll to the group that needs the template and unpublish it when nobody uses it.
  > - Review issued certificates whose subject differs from the requester.
- remediation:
  > Build the subject from Active Directory instead of "Supply in the request", or require the approval of a CA certificate manager. Remove Enroll and Autoenroll from broad groups and unpublish templates that are not used.
  > See also PKI-ESC4 and PKI-ESC5 (rights on templates and PKI objects), PKI-ESC15 (schema version 1 templates), AD-1005 (exportable private keys).
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-cs/certificate-template-concepts
  - https://posts.specterops.io/certified-pre-owned-d95910965cd2
- mitre:
  - T1649
- category: PKI
- postureWeight: 9.9

#### table

| Object | Finding |
| --- | --- |
| VPN-Client (VPN Client) | ESC1: the requester supplies the subject and the certificate allows authentication; enrollment by LAB\\Domain Users (broad group) |

- more: 0

### AD-0101

- id: AD-0101
- title: Trust Boundary Weakening (SID Filtering / TGT Delegation)
- area: PG01
- areas:
  - PG01
- status: fail
- raw: Warning
- label: Not met
- severity: high
- severityRank: 3
- summary: The two-way trust to partner.example does not use selective authentication. No weaknesses of SID filtering or TGT delegation were found.
- cvss: 8.5
- affected: 1
- details:
  - partner.example: selective authentication is not enabled (Bidirectional)
- moreDetails: 0
- risk: A trust allows accounts of another domain to access resources of this domain. Without selective authentication every account of the trusted domain can authenticate to every server of this domain as soon as permissions allow it (for example through “Authenticated Users”). If the trusted domain is compromised, an attacker can advance from there into this domain. In the worst case this leads up to Tier 0 of the trusting forest.
- mitigation:
  > Step 1 — Rationalize trust necessity and scope
  > - For each trust, document:
  > - Business owner and purpose
  > - Systems/resources accessed across the trust
  > - Authentication direction and required principals
  > - If a trust is no longer required:
  > - Plan removal (see AD-0102 for lifecycle steps).
  > Step 2 — Enable and enforce SID filtering appropriately
  > - For external trusts, enable SID filtering (quarantine) unless there is a documented migration reason not to.
  > - If SIDHistory must be allowed (temporary migration):
  > - Limit to the minimal migration window.
  > - Use explicit governance: start date, end date, rollback plan.
  > - Implement via supported tooling:
  > - Use netdom trust to configure quarantine / SID history settings as applicable.
  > Step 3 — Enable selective authentication for least privilege across the boundary
  > - Enable selective authentication on the trust where feasible.
  > - After enabling selective authentication:
  > - Explicitly grant “Allowed to authenticate” permissions on the specific servers/services that must be accessed by principals from the trusted domain.
  > - Validate that only approved cross-domain principals can authenticate to resources.
  > Step 4 — Disable unnecessary TGT delegation
  > - If not required, disable TGT delegation across the trust.
  > - Validate application functionality after change.
  > Step 5 — Monitoring and governance
  > - Establish a recurring trust review:
  > - Validate still required
  > - Validate attributes remain hardened
  > - Alert on trust configuration changes via directory service change auditing.
- remediation: Enable selective authentication for the trust to partner.example and grant the “Allowed to authenticate” right only for the servers and services that are actually needed. Keep SID filtering (quarantine) enabled and TGT delegation disabled. If the trust is no longer needed, remove it (see AD-0102).
- references:
  - https://learn.microsoft.com/openspecs/windows_protocols/ms-pac/55fc19f2-55ba-4251-8a6a-103dd7c66280
  - https://learn.microsoft.com/windows-server/administration/windows-commands/netdom-trust
  - https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/
  - https://learn.microsoft.com/openspecs/windows_protocols/ms-pac/
  - https://attack.mitre.org/techniques/T1134/005/
- category: Trusts
- postureWeight: 8.5

#### table

| Object | Finding |
| --- | --- |
| partner.example | selective authentication is not enabled (Bidirectional) |

- more: 0

### AD-0103

- id: AD-0103
- title: Entra Seamless SSO Account Key Not Rotated
- area: PG01
- areas:
  - PG01
- status: fail
- raw: Fail
- label: Not met
- severity: high
- severityRank: 3
- summary: The AZUREADSSOACC key is 420 days old (expected: at most 30 days).
- cvss: 8.0
- affected: 1
- details:
  - AZUREADSSOACC password last set 2025-11-08 15:24:44Z (420 days ago).
- moreDetails: 0
- risk: The computer account AZUREADSSOACC provides the Kerberos key for Seamless SSO in the domain. If this key is not renewed regularly, a key that was stolen once stays usable for good: an attacker can forge Kerberos tickets for Entra ID sign-ins of synchronised users with it, for privileged accounts also for administrators. The risk does not exist as long as Seamless SSO is not set up.
- mitigation:
  > Step 1 — Implement a formal rotation schedule
  > - Define an explicit rotation policy for AZUREADSSOACC:
  > - Frequency aligned to organizational credential rotation standards.
  > - Implement an automated or operationally repeatable rotation using supported tooling.
  > Step 2 — Rotate the AZUREADSSOACC password using Microsoft Entra Connect procedures
  > - On the Microsoft Entra Connect server (or designated management host):
  > - Use the Seamless SSO PowerShell module and run the supported rotation command for each configured forest.
  > - Ensure the operator performing the rotation:
  > - Uses a Tier 0 administrative context and a secured admin workstation.
  > - Rollout sequence:
  > - Rotate in a maintenance window for large environments.
  > - Validate SSO behavior immediately after rotation (pilot user sign-in tests).
  > Step 3 — Protect the AZUREADSSOACC object
  > - Place the account in a controlled OU (if feasible) with:
  > - Strict delegation model
  > - Limited administrative write access
  > - Remove any broad delegated permissions that allow:
  > - GenericWrite/GenericAll
  > - WriteDACL/WriteOwner
  > - Ensure directory change auditing covers this object for:
  > - Attribute changes
  > - ACL changes
  > - Disable/enable events
  > Step 4 — Monitor and alert
  > - Alert on:
  > - AZUREADSSOACC disabled
  > - Unexpected password changes outside the approved rotation process
  > - ACL changes on the object
- remediation: Roll over the Kerberos decryption key with the Entra Connect cmdlet Update-AzureADSSOForest (or the Seamless SSO documentation for your version) at least every 30 days and automate the task.
- references:
  - https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-sso-faq
  - https://learn.microsoft.com/azure/active-directory/hybrid/how-to-connect-sso-faq
  - https://learn.microsoft.com/entra/identity/hybrid/connect/how-to-connect-sso
- category: Trusts
- postureWeight: 8.0

#### table

| Object | Finding |
| --- | --- |
| AZUREADSSOACC | password last set 2025-11-08 15:24:44Z (420 days ago). |

- more: 0

### AD-0108

- id: AD-0108
- title: MachineAccountQuota Not Reduced
- area: PG01
- areas:
  - PG01
- status: fail
- raw: Fail
- label: Not met
- severity: high
- severityRank: 3
- summary: Authenticated users can join up to 10 computers to the domain.
- cvss: 8.5
- affected: 1
- details:
  - ms-DS-MachineAccountQuota = 10
- moreDetails: 0
- risk: The MachineAccountQuota (attribute ms-DS-MachineAccountQuota on the domain object) defines how many computer accounts an ordinary user without special rights may join to the domain (default: 10). With any domain account an attacker can thus create computer accounts under their own control. These serve as a building block for NTLM relay attacks on LDAP, for abuse of resource-based constrained delegation (RBCD) and for further Kerberos attacks. An ordinary user account thereby becomes a path of privilege escalation up to Tier 0.
- mitigation:
  > - Reduce the MachineAccountQuota (MAQ) to 0 unless there is a strong business requirement:
  > - If your environment relies on user-driven domain join, replace it with a controlled provisioning process (imaging, Intune/ConfigMgr, or delegated join operators).
  > - Delegate join rights correctly (if domain joins must be performed by non-Tier-0 personnel):
  > - Delegate *Create Computer Objects* only in the correct Tier-2 OU(s).
  > - Do not delegate broad rights such as WriteDACL/WriteOwner/GenericAll.
  > - Monitor new computer account creation:
  > - Alert on new computer accounts, especially those created outside expected OUs or naming conventions.
  > - Review for abuse indicators:
  > - Unexpected computer objects with no corresponding asset inventory entry.
  > - Computer objects created shortly before suspicious delegation/RBCD changes.
- remediation: Set ms-DS-MachineAccountQuota to 0 on the domain object and delegate the 'Create Computer objects' right only to the dedicated join operators or provisioning tooling.
- references:
  - https://learn.microsoft.com/troubleshoot/windows-server/identity/default-workstation-numbers-join-domain
- category: Domain Configuration
- postureWeight: 8.5

#### table

| Finding |
| --- |
| ms-DS-MachineAccountQuota = 10 |

- more: 0

### AD-0109

- id: AD-0109
- title: KRBTGT Password Rotation (Golden Ticket Resilience)
- area: PG01
- areas:
  - PG01
- status: fail
- raw: Fail
- label: Not met
- severity: high
- severityRank: 3
- summary: The password of the krbtgt account was last set on 2023-06-12 and is 1300 days old (target: at most 365 days).
- cvss: 8.0
- affected: 1
- details:
  - krbtgt password last set 2023-06-12 15:24:44Z (1300 days ago).
- moreDetails: 0
- risk:
  > The krbtgt account is the service account of the Kerberos Key Distribution Center (KDC). Its key signs all Ticket Granting Tickets (TGTs) of the domain. Whoever knows the key can forge any ticket (“Golden Ticket”): for every account, with any group memberships and without knowing a password.
  > How an attacker obtains the krbtgt secret: It already requires far-reaching rights. Typical ways are (1) DCSync, i.e. retrieving the password hashes through AD replication with the right “Replicating Directory Changes All”, for example as a Domain Admin or through a wrongly privileged account (MITRE T1003.006, see AD-0801); (2) reading the NTDS.dit database on a domain controller or from a DC backup or VM snapshot (T1003.003, see AD-0303); (3) compromising a domain controller itself.
  > Impact on Tier 0: Compromise of krbtgt is in effect compromise of the domain, in the root domain of a forest possibly of the whole forest. Forged tickets survive password resets of all other accounts and stay valid until krbtgt has been rotated twice. An old password extends the period in which a secret stolen earlier can still be used. This undermines incident response and clean-up.
- mitigation:
  > Step 1 — Check the prerequisites
  > - Replication and time synchronisation of all DCs are free of errors; fix replication errors before the rotation.
  > - Current system state backups of the DCs and a tested recovery plan are available.
  > - Identify sensitive workloads (services with very long-lived tickets, external trusts).
  > Step 2 — Preventive rotation (hygiene)
  > - In a maintenance window reset the krbtgt password for the first time with an approved procedure.
  > - Wait for replication to all DCs and wait at least 12 hours (ticket lifetime 10 h plus buffer).
  > - Reset the password a second time to invalidate the previous key, and monitor authentication (DC logs, application tests).
  > Step 3 — Rotation after a compromise (Golden Ticket suspicion)
  > - Handle it as a Tier 0 incident and align it with the domain/forest recovery plan following Microsoft guidance.
  > - Rotate krbtgt twice (waiting time as above), close the access vector in parallel and reset further privileged credentials.
  > Step 4 — Secure the operation
  > - Document the rotation cadence and the responsibility.
  > - Alert on unexpected password resets of krbtgt (for example event 4724).
  > _Note:_ The rotation cannot be undone. If authentication fails, only restoring a DC/system state or correcting replication and policy problems helps. Prerequisites and tests are therefore mandatory.
- remediation: Reset the krbtgt password at least yearly, and twice after every suspicion of a domain compromise. The regular ticket lifetime (TGT) is 10 hours. In regular operation therefore keep an interval of 12 hours between the two resets: all existing tickets have then expired, and daylight saving changes and replication latency are ruled out. Rotate only while replication is healthy.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/manage/ad-forest-recovery-resetting-the-krbtgt-password
  - https://attack.mitre.org/techniques/T1558/001/
  - https://learn.microsoft.com/windows-server/identity/ad-ds/manage/ad-forest-recovery-reset-krbtgt-passwords
- category: Domain Configuration
- postureWeight: 8.0

#### table

| Finding |
| --- |
| krbtgt password last set 2023-06-12 15:24:44Z (1300 days ago). |

- more: 0

### AD-0201

- id: AD-0201
- title: Weak Password Policy (Default Domain Policy)
- area: PG02
- areas:
  - PG02
- status: fail
- raw: Warning
- label: Not met
- severity: high
- severityRank: 3
- summary: The password policy of the domain (Default Domain Policy) deviates from the recommended values in 1 point.
- cvss: 7.4
- affected: 1
- details:
  - Minimum length is 10, below recommended 14 characters.
- moreDetails: 0
- risk: The password policy of the domain defines length, complexity, history and age of passwords. Weak settings make it easier to guess and crack passwords. Tier 0: Weak password controls for administrators allow the compromise of the domain through guessed or cracked credentials. Tier 1/2: The success rate of password spraying and of the abuse of phished credentials rises. Business: Account takeover, ransomware staging, higher incident response cost.
- mitigation:
  > Step-by-step remediation
  > - Establish a domain-wide baseline
  > - Set a minimum length of at least 14 characters (passphrases), history 24, complexity, a minimum password age of at least 1 day and no reversible encryption in the Default Domain Policy (or equivalent configuration management).
  > - Stop forcing periodic password changes
  > - Set no maximum password age: passwords do not expire on a schedule. Current guidance (NIST SP 800-63B, Microsoft security baselines) advises against time-based changes: they lead to predictable passwords. Expiry or regular rotation applies only to service accounts without gMSA.
  > - Change passwords on events: on suspicion of a compromise, after security incidents, on changes of role or staff, when a password is found in a breach or banned-password check, and after every use of a break-glass account.
  > - Apply stronger controls to privileged accounts through one group per tier
  > - Use a Fine-Grained Password Policy (PSO) for privileged accounts and assign it to a dedicated security group per tier.
  > - For Tier 0 this group contains only the break-glass admins and the Tier 0 group (the nested group with the day-to-day Tier 0 administrators). Individual accounts and other groups are not added.
  > - Give break-glass accounts a very long random password that is stored offline, and raise an alert on every sign-in.
  > - Replace the password as the main protection
  > - Require multi-factor authentication or passwordless sign-in (FIDO2 security keys, Windows Hello for Business, certificate-based sign-in) for privileged access first, then for all users.
  > - Provide a password manager for users and administrators so that long, unique passwords are practical; do not allow shared passwords.
  > - Use a banned-password list (for example Microsoft Entra Password Protection for on-premises AD) and check for passwords known from breaches.
  > - Implement credential hygiene improvements
  > - Eliminate shared passwords and static service account passwords by migrating to gMSA/MSA.
  > - Test → deploy → enforce
  > - Validate legacy applications and authentication flows (NTLM fallback, legacy protocols).
  > - Roll out changes with staged OU/group targeting before full enforcement.
  > - Document exceptions
  > - Any policy exception must be time-bound, approved, and compensated with monitoring/segmentation.
- remediation:
  > Align the Default Domain Policy with the company standards and the Microsoft security baselines: password length at least 14 characters (administrators see AD-0203), password history 24, complexity enforced, minimum password age at least 1 day. Check passwords against compromised and obvious passwords (for example Microsoft Entra Password Protection with a custom banned-password list). Change passwords on events instead of on a schedule: on suspicion of a compromise, after security incidents and on changes of role or staff. Expiry or regular rotation applies only to service accounts without gMSA. Use multi-factor authentication or passwordless sign-in (FIDO2 security keys, Windows Hello for Business), first for privileged access, and provide users and administrators with a password manager. For privileged groups add fine-grained password policies, assigned to one group per tier; for Tier 0 that group contains only the break-glass admins and the Tier 0 group.
  > See also AD-0624 (account policy and security options against the Microsoft baseline), AD-0202 (account lockout policy of the domain), AD-0926 (account policy and security options against the CIS benchmark).
- references:
  - https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/password-policy
  - https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/password-policy
  - https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/minimum-password-length
  - https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/maximum-password-age
  - https://attack.mitre.org/techniques/T1201/
  - https://csrc.nist.gov/pubs/sp/800/63/b/upd2/final
- category: Account Security
- postureWeight: 7.4

#### table

| Finding |
| --- |
| Minimum length is 10, below recommended 14 characters. |

- more: 0

### AD-0202

- id: AD-0202
- title: Account Lockout Policy Missing or Weak
- area: PG02
- areas:
  - PG02
- status: fail
- raw: Fail
- label: Not met
- severity: high
- severityRank: 3
- summary: Accounts are never locked after failed sign-ins; password guessing and spraying are not limited.
- cvss: 7.4
- affected: 1
- details:
  - Account lockout threshold is 0: accounts are never locked, however many wrong passwords are tried.
- moreDetails: 0
- risk: The account lockout policy limits how often a password may be entered wrongly for an account before the account is locked. With the threshold 0 accounts are never locked. Attackers can guess passwords without limit (brute force) or test a few common passwords against many accounts (password spraying) without any account locking and without standing out in monitoring. A hit leads to account takeover, for Tier 0 accounts to takeover of the domain. Values that are too strict, on the other hand, allow targeted lockouts of accounts (denial of service).
- mitigation:
  > - Set the account lockout threshold to a value between 5 and 10 in the Default Domain Policy (Computer Configuration > Policies > Windows Settings > Security Settings > Account Policies > Account Lockout Policy).
  > - Set the lockout duration and the reset time of the counter to at least 15 minutes.
  > - Keep the break-glass accounts reachable by other means and watch the lockout events (4740) on the domain controllers.
  > - Add smart-card or MFA sign-in for administrators; lockout does not stop attacks that guess below the threshold.
- remediation:
  > In the Default Domain Policy set an account lockout threshold of 5 to 10 failed sign-ins and a lockout duration and a reset window of at least 15 minutes.
  > See also AD-0624 (account policy and security options against the Microsoft baseline), AD-0201 (password policy of the domain), AD-0926 (account policy and security options against the CIS benchmark).
- collectionNote: The values are read from the domain object (lockoutThreshold, lockoutDuration, lockOutObservationWindow). Fine-grained password policies carry no assessed lockout settings and can override the domain values for their target accounts.
- references:
  - https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/account-lockout-threshold
  - https://attack.mitre.org/techniques/T1110/003/
- mitre:
  - T1110.001
  - T1110.003
- category: Account Security
- postureWeight: 7.4

#### table

| Finding |
| --- |
| Account lockout threshold is 0: accounts are never locked, however many wrong passwords are tried. |

- more: 0

### AD-0203

- id: AD-0203
- title: Weak Password Baseline for Privileged Accounts
- area: PG02
- areas:
  - PG02
- status: fail
- raw: Fail
- label: Not met
- severity: high
- severityRank: 3
- summary: Domain Admins and Enterprise Admins are below the 14-character baseline (weakest policy: 10).
- cvss: 7.4
- affected: 2
- details:
  - Domain policy: minimum length 10
  - Domain Admins: minimum length 10 (domain policy)
  - Enterprise Admins: minimum length 10 (domain policy)
  - Fine-grained password policy for Domain Admins: none assigned
  - Fine-grained password policy for Enterprise Admins: none assigned
- moreDetails: 0
- risk: For privileged accounts the effective password policy determines how easily their passwords can be cracked offline. Short or reused passwords are cracked quickly once they were obtained through common AD attack chains. Privileged accounts are particularly valuable targets; weak policies create a disproportionate risk here. Impact: Tier 0 and Tier 1 (credential compromise, escalation).
- mitigation:
  > - Introduce FGPP for privileged accounts
  > - Create a dedicated FGPP for Tier 0/Tier 1 admin groups and apply stricter controls than the baseline.
  > - Align with modern password guidance
  > - Prefer long passphrases; screen against common/compromised passwords and enforce reuse controls.
  > - Avoid “complexity theater” that reduces usability without improving entropy.
  > - Tighten lockout and monitoring for privileged accounts
  > - Apply lockout thresholds and observation windows that balance brute-force resistance with operational resilience.
  > - Alert on repeated failed logons for privileged identities.
  > - Pair with stronger authentication
  > - Use MFA where applicable and enforce tier-restricted logon.
- remediation: Create a fine-grained password policy with a minimum length of at least 14 characters (password history 24, lockout enabled) and apply it to Domain Admins and Enterprise Admins. Prefer passphrases or smart cards for administrators.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100-#fine_grained_pswd_policy_mgmt
- category: Account Security
- postureWeight: 7.4

#### table

| Object | Finding |
| --- | --- |
| Domain policy | minimum length 10 |
| Domain Admins | minimum length 10 (domain policy) |
| Enterprise Admins | minimum length 10 (domain policy) |
| Fine-grained password policy for Domain Admins | none assigned |
| Fine-grained password policy for Enterprise Admins | none assigned |

- more: 0

### AD-0206

- id: AD-0206
- title: Accounts with passwords that never expire
- area: PG02
- areas:
  - PG02
- status: fail
- raw: Fail
- label: Not met
- severity: high
- severityRank: 3
- summary: 2 enabled accounts have a password that never expires.
- cvss: 8.2
- affected: 2
- details:
  - svc_backup (service account)
  - svc_sql (service account)
- moreDetails: 0
- risk: The account flag “password never expires” (DONT_EXPIRE_PASSWORD) takes an account out of password rotation. A password that was stolen or guessed once therefore stays valid for good. Tier 0: For privileged accounts a very likely path to the compromise of the domain/forest. Tier 1: Persistent access to servers, often the trigger for credential dumping and for escalation paths. Tier 2: Persistence in the user population, greater damage from phishing and password spraying.
- mitigation:
  > Step-by-step remediation
  > - Categorize accounts with the flag:
  > - Human admin accounts (Tier 0/1) — treat as highest priority.
  > - Service accounts with SPNs.
  > - Application/service identities without SPNs.
  > - Migrate service accounts to managed identities where possible:
  > - For Windows services, scheduled tasks, IIS app pools: migrate to gMSA (preferred) or standalone MSA where applicable.
  > - For accounts that must remain user accounts (exception-based):
  > - Enforce strong, random, high-entropy passwords (length typically ≥ 30 chars for non-human accounts).
  > - Store secrets in an approved vault and restrict retrieval to Tier-appropriate admins.
  > - Apply “Account is sensitive and cannot be delegated” when appropriate.
  > - Remove the flag (DONT_EXPIRE_PASSWORD) and align to password policy:
  > - If policy uses expiration: set a suitable maximum age for human accounts; for non-human accounts, prefer gMSA.
  > - Credential rotation sequencing:
  > - For each service: test the change in non-production, deploy, then rotate the credential after successful cutover.
  > - Monitoring:
  > - Enable auditing for account change events and alert on adding/removing DONT_EXPIRE_PASSWORD.
  > Rollback
  > - If service disruption occurs, revert the service identity (temporarily), restore previous credentials from vault, and re-plan migration to gMSA.
- remediation:
  > Re-enable password expiry for user accounts or migrate them to managed service accounts. For service accounts that cannot rotate passwords automatically, implement regular manual rotation.
  > See also AD-0314 (only privileged accounts with a password that never expires).
- references:
  - https://learn.microsoft.com/windows/security/identity-protection/kerberos/validate-kerberos-overview
  - https://learn.microsoft.com/en-us/windows/win32/adschema/a-useraccountcontrol
  - https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/password-policy
  - https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-service-accounts
  - https://learn.microsoft.com/windows-server/identity/ad-ds/manage/group-managed-service-accounts/group-managed-service-accounts/manage-group-managed-service-accounts
  - https://attack.mitre.org/techniques/T1098/
- category: Account Security
- postureWeight: 8.2

#### table

| Account | Account type | Audit area | Status |
| --- | --- | --- | --- |
| svc_backup | service account | PG02 | Enabled |
| svc_sql | service account | PG02 | Enabled |

- more: 0

### AD-0301

- id: AD-0301
- title: Domain Admins membership
- area: PG03
- areas:
  - PG03
- status: fail
- raw: Fail
- label: Not met
- severity: high
- severityRank: 3
- summary: The group Domain Admins contains 1 user account (target: only the break-glass administrators and the Tier 0 group).
- cvss: 8.5
- affected: 2
- details:
  - svc_backup (service account)
  - adm.weber (user account)
- moreDetails: 0
- risk: Domain Admins have full control over the whole domain. Every additional member is one more account whose theft hands over the domain. Administrators of lower tiers in this group remove the tier boundaries and leave credentials on less secure hosts. The probability of a complete compromise of the domain and of long-lasting attacker persistence rises.
- mitigation:
  > Step-by-step remediation (tiering-aligned)
  > - Define the Tier 0 asset set and admin model
  > - Adopt Microsoft’s enterprise access model / tiering approach and explicitly define what is Tier 0 (DCs, identity services, PKI where applicable).
  > - Create separate admin accounts
  > - Provide dedicated Tier 0 admin accounts that are never used for email/web browsing or Tier 2 activities.
  > - Reduce Tier 0 memberships
  > - Remove non-essential users from Tier 0 groups.
  > - Replace broad membership with delegated rights scoped to OUs where possible (Tier 1/2).
  > - Implement PAWs and logon restrictions
  > - Require Tier 0 admins to operate only from hardened admin workstations and only to Tier 0 systems.
  > - Enforce “deny logon locally/through RDP” for Tier 0 accounts on non-Tier 0 hosts.
  > - Implement time-bound elevation
  > - Use a just-in-time approach (where available) and formal approvals for Tier 0 elevation.
  > - Monitoring
  > - Enable and alert on changes to Tier 0 group membership and nested group structure.
  > Rollback
  > - If operational dependency is discovered, implement a time-bound exception and create a remediation plan to eliminate the dependency, rather than restoring broad DA access permanently.
- remediation:
  > Populate the group Domain Admins only with the break-glass administrators and the Tier 0 group through which the Tier 0 administrators are assigned to the tier; do not add individual administrator accounts directly. Delegate everyday administration tasks through groups with least privilege.
  > See also AD-0313 (number of accounts with Tier 0 membership), AD-1103 (Tier 0 accounts without just-in-time or PAW protection), AD-0312 (built-in administrator account (RID 500)).
- references:
  - https://aka.ms/aadjp-tiering
  - https://learn.microsoft.com/en-us/security/privileged-access-workstations/privileged-access-access-model
  - https://learn.microsoft.com/en-us/microsoft-identity-manager/pam/tier-model-for-partitioning-administrative-privileges
  - https://learn.microsoft.com/en-us/security/privileged-access-workstations/privileged-access-devices
  - https://attack.mitre.org/techniques/T1098/
- category: Privileged Access
- postureWeight: 8.5

#### table

| Object | Finding |
| --- | --- |
| svc_backup | service account |
| adm.weber | user account |

- more: 0

### AD-0314

- id: AD-0314
- title: Privileged Accounts With Passwords That Never Expire
- area: PG03
- areas:
  - PG03
  - PG02
- status: fail
- raw: Warning
- label: Not met
- severity: high
- severityRank: 3
- summary: 1 privileged service account has a password that never expires. Privileged user accounts are not affected.
- cvss: 7.0
- affected: 1
- details:
  - svc_backup (service account): password never expires, member of Domain Admins
- moreDetails: 0
- risk: For privileged accounts a password that was stolen or guessed once stays valid indefinitely. For members of Domain Admins this is a direct path to takeover of the domain.
- mitigation: Remove the flag from interactive administrators and enforce the password age of the policy. Replace service accounts in privileged groups by group managed service accounts, or give them long random passwords that are rotated on a schedule. Use smart card enforcement, which rotates the password hash, for accounts that cannot expire.
- remediation:
  > Clear the "Password never expires" flag on the listed accounts, rotate their passwords and move service accounts to group managed service accounts.
  > See also AD-0206 (all enabled accounts with a password that never expires).
- collectionNote: The flag is read from userAccountControl (DONT_EXPIRE_PASSWORD). Only groups marked as privileged Tier 0 groups are assessed. Disabled members are ignored.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory
- mitre:
  - T1078.002
- category: Privileged Access
- postureWeight: 7.0

#### table

| Object | Finding |
| --- | --- |
| svc_backup | service account: password never expires, member of Domain Admins |

- more: 0

### AD-0315

- id: AD-0315
- title: Privileged Users Not in the Protected Users Group
- area: PG03
- areas:
  - PG03
- status: fail
- raw: Fail
- label: Not met
- severity: high
- severityRank: 3
- summary: 3 of 4 privileged accounts (75%) are not members of Protected Users.
- cvss: 7.4
- affected: 3
- details:
  - adm.weber
  - e.schulz
  - svc_backup
- moreDetails: 0
- risk: “Protected Users” is a security group for which Windows enforces particularly strict protection rules: no NTLM, no delegation, no cached credentials, no weak Kerberos encryption and a TGT lifetime limited to 4 hours. Privileged accounts outside this group can sign in with weaker methods. Stolen credentials can then be reused more easily (pass-the-hash, delegation abuse), which quickly endangers Tier 0 and Tier 1.
- mitigation:
  > - Start with Tier-0 interactive admin identities:
  > - Add compatible Tier-0 admin accounts to Protected Users.
  > - Validate operational impact using a controlled pilot (one or two admins, then expand).
  > - Fix the environment rather than exempting admins:
  > - If Protected Users breaks workflows, the usual fix is to modernize authentication and administrative paths (Kerberos, modern management tooling, tiered admin workstations).
  > - Complement with hard sign-in boundaries:
  > - Combine Protected Users with Tier logon restrictions (deny logon to lower tiers).
  > - Use separate admin identities per tier to reduce accidental exposure.
- remediation: Pilot Protected Users with one or two Tier 0 administrators, fix the workflows that break (legacy NTLM, delegation, cached logons) and then add all compatible privileged accounts. Keep at most a documented break-glass account outside.
- references:
  - https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/protected-users-security-group
- category: Privileged Access
- postureWeight: 7.4

#### table

| Account | Account type | Privileged through | In Protected Users | Marked as sensitive |
| --- | --- | --- | --- | --- |
| adm.weber | User account | Domain Admins | No | No |
| e.schulz | User account | Backup Operators | No | No |
| svc_backup | Service account | Domain Admins | No | No |

- more: 0

### AD-0321

- id: AD-0321
- title: Administrative Accounts Not Separated From Personal Accounts
- area: PG03
- areas:
  - PG03
- status: fail
- raw: Warning
- label: Not met
- severity: high
- severityRank: 3
- summary: 1 finding shows administrative accounts that are not clearly separated from personal accounts.
- cvss: 7.5
- affected: 1
- details:
  - OU=Staff: 1 privileged account (e.schulz) in the same container as 17 standard accounts
  - 1 of 3 privileged accounts follows an administrative naming convention and has a separate standard account.
- moreDetails: 0
- risk: A phishing mail or a drive-by download on the workstation of an administrator directly compromises a privileged account. Its credentials are cached on every system the person logs on to for daily work. For members of Domain Admins this is a direct path to the domain.
- mitigation:
  > - Give every administrator a dedicated administrative account (for example adm-&lt;name>) that is used only for administration, and remove all privileged group memberships from the personal account.
  > - Remove mailboxes and e-mail addresses from administrative accounts; send alerts to the personal account instead.
  > - Move administrative accounts into a separate OU per tier with its own Group Policy (logon restrictions, no internet access) and its own delegation.
  > - Block internet access and mail clients for administrative accounts (for example by AppLocker/WDAC and proxy rules on the admin workstations).
- remediation: Give every administrator a dedicated administrative account without mailbox and e-mail address, keep the privileged group memberships off the personal accounts and move the administrative accounts into a separate OU per tier.
- references:
  - https://learn.microsoft.com/security/privileged-access-workstations/privileged-access-accounts
  - https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/implementing-least-privilege-administrative-models
- mitre:
  - T1078.002
  - T1566
  - T1204
- category: Privileged Access
- postureWeight: 7.5

#### table

| Object | Finding |
| --- | --- |
| OU=Staff | 1 privileged account (e.schulz) in the same container as 17 standard accounts |
|  | 1 of 3 privileged accounts follows an administrative naming convention and has a separate standard account. |

- more: 0

### AD-0401

- id: AD-0401
- title: Inactive User Accounts
- area: PG04
- areas:
  - PG04
- status: fail
- raw: Warning
- label: Not met
- severity: high
- severityRank: 3
- summary: 3 enabled user accounts appear inactive for longer than 90 days.
- cvss: 8.7
- affected: 3
- details:
  - extern.meyer last logon: 2025-09-09 15:24:44Z
  - q.seidel last logon: 2026-01-27 15:24:44Z
  - p.lang last logon: 2026-06-06 15:24:44Z
- moreDetails: 0
- risk: Inactive accounts are no longer maintained and monitored. An attacker can take them over unnoticed, for example by password spraying, and keeps access for good. Orphaned privileged accounts can lead directly to the compromise of the forest; server and administrator accounts enable lateral movement up to Tier 0. Unmanaged identities increase the damage of a breach and endanger traceability.
- mitigation:
  > Step-by-step remediation (recommended sequencing)
  > - Inventory and classify stale principals:
  > - Identify inactivity threshold(s) per object type: e.g., users 90 days, computers 60–90 days (align to HR/IT processes and device lifecycle).
  > - Separate by tier impact: Tier 0 first, then Tier 1, then Tier 2.
  > - Validate with owners (minimize false positives):
  > - Confirm exceptions such as break-glass accounts, kiosk devices, seasonal accounts, lab systems.
  > - Disable first, then delete:
  > - Disable inactive accounts (retention window, e.g., 30–90 days) before deletion to allow rollback.
  > - Move disabled objects to a quarantine OU with:
  > - Deny logon (interactive/network), deny delegation, no group memberships changes except by controlled process.
  > - Remove privileged memberships immediately for any stale privileged account:
  > - Remove from Tier 0 groups and privileged delegations before or at the time of disable.
  > - Remediate stale computers:
  > - Disable and (after retention) remove computer objects that are not in service.
  > - Where reimaging/renaming is common, implement join automation that prevents duplicate/orphaned computer objects.
  > - Enforce machine account password rotation:
  > - Ensure the domain policy for Maximum machine account password age is not disabled and aligns with organizational policy (default behavior is periodic rotation).
  > - Operationalize:
  > - Monthly review job + ticket workflow, or automatic disable after verification gates (e.g., CMDB correlation).
  > Rollback/compatibility notes
  > - If a stale account is later confirmed legitimate, re-enable from quarantine, reapply correct OU placement, and force credential reset (and MFA if applicable).
- remediation: Disable or remove accounts that are no longer needed, and regularly review inactive accounts.
- references:
  - https://www.cisecurity.org/controls/account-monitoring-and-control
  - https://learn.microsoft.com/en-us/services-hub/unified/health/remediation-steps-ad/regularly-check-for-and-remove-inactive-user-accounts-in-active-directory
  - https://learn.microsoft.com/en-us/windows/win32/adschema/a-lastlogontimestamp
  - https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-logontimesyncinterval
  - https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada3/9663282b-c880-4061-ba8e-e8509c8aa336
  - https://attack.mitre.org/techniques/T1078/
  - https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final
- category: Account Security
- postureWeight: 8.7

#### table

| Object | Finding |
| --- | --- |
| extern.meyer | last logon: 2025-09-09 15:24:44Z |
| q.seidel | last logon: 2026-01-27 15:24:44Z |
| p.lang | last logon: 2026-06-06 15:24:44Z |

- more: 0

### AD-0406

- id: AD-0406
- title: Unsupported Operating Systems on Member Computers
- area: PG04
- areas:
  - PG04
- status: fail
- raw: Warning
- label: Not met
- severity: high
- severityRank: 3
- summary: 1 active computer (SRV-ERP01) runs a Windows version that is no longer supported (Windows Server 2012 / 2012 R2); 1 computer runs a version whose support ends soon.
- cvss: 7.5
- affected: 2
- details:
  - Windows Server 2012 / 2012 R2: 1 computer (SRV-ERP01) - support ended 2023-10-10; paid extended security updates exist
  - Windows Server 2016: 1 computer (SRV-SCAN01) - support ends 2027-01-12; paid extended security updates exist
- moreDetails: 0
- risk: No regular security updates are released any more for Windows versions that are no longer supported. Known vulnerabilities stay open for good. Such systems are the usual first entry point of a breach, and the credentials of every administrator who signs in to them can be harvested.
- mitigation:
  > - Export the affected computers with owner and purpose.
  > - Upgrade or replace them; where that is impossible, isolate them (dedicated VLAN/OU), block inbound administrative protocols and never log on with privileged accounts.
  > - Disable and delete computer objects of systems that no longer exist.
  > - Where extended security updates are bought, document the contract and end date.
- remediation: Upgrade, isolate or retire the listed computers.
- references:
  - https://learn.microsoft.com/lifecycle/products/
- category: Operations
- postureWeight: 7.5

#### table

| Object | Finding |
| --- | --- |
| Windows Server 2012 / 2012 R2 | 1 computer (SRV-ERP01) - support ended 2023-10-10; paid extended security updates exist |
| Windows Server 2016 | 1 computer (SRV-SCAN01) - support ends 2027-01-12; paid extended security updates exist |

- more: 0

#### objectGroups


##### 1

- label: Windows Server 2012 / 2012 R2
- names:
  - SRV-ERP01

##### 2

- label: Windows Server 2016
- names:
  - SRV-SCAN01

### AD-0501

- id: AD-0501
- title: Kerberoasting Exposure (SPN Accounts with Weak Kerberos Encryption Posture)
- area: PG05
- areas:
  - PG05
- status: fail
- raw: Fail
- label: Not met
- severity: high
- severityRank: 3
- summary: 2 Kerberos service accounts allow weak encryption and expose Tier 0 assets.
- cvss: 8.5
- affected: 2
- details:
  - svc_backup encTypes=0x0 spnCount=1 (SPNs: backup/srv-file01.lab.local) [password never expires, Tier 0 membership]
  - svc_sql encTypes=0x4 spnCount=1 (SPNs: MSSQLSvc/srv-sql01.lab.local:1433) [password never expires]
- moreDetails: 0
- risk: For accounts with a service principal name (SPN) every domain user can request an encrypted service ticket that can be cracked offline (Kerberoasting). With weak passwords or RC4 encryption this succeeds quickly. If the service account belongs to Tier 0 or has administrator rights, the path leads up to takeover of the forest.
- mitigation:
  > Objective: Ensure Kerberos service accounts are resistant to offline cracking and cannot become Tier boundary breaches.
  > - Inventory and classify
  > - Enumerate all SPN-bearing accounts.
  > - Classify each account by service criticality, privilege level, and Tier 0/1/2 boundary.
  > - Replace traditional service accounts with gMSA where feasible
  > - Migrate IIS app pools, Windows services, scheduled tasks, and supported applications to group Managed Service Accounts (gMSA).
  > - Ensure KDS root key exists in the domain and gMSA prerequisites are met.
  > - Remove interactive logon rights and prohibit delegated admin use.
  > - If gMSA is not possible: enforce strong credential hygiene
  > - Set long, random passwords (high entropy) and rotate on a defined cadence (and immediately on suspicion).
  > - Ensure passwords are generated and stored via an enterprise credential management process.
  > - Enforce modern Kerberos encryption posture
  > - Configure domain and account settings such that AES is supported and preferred.
  > - Explicitly remediate accounts lacking AES support; ensure passwords are changed on modern DCs where needed.
  > - Remove/avoid DES and minimize RC4 dependence; treat any required RC4 usage as an exception requiring compensating controls.
  > - Reduce privileges and constrain where the credential can be used
  > - Apply least privilege on local admin, service rights, and application roles.
  > - Restrict logon rights (deny interactive, deny RDP, deny network logon where appropriate).
  > - Constrain service account usage to required hosts and services; align with Tiering.
  > - Deploy monitoring and detection
  > - Enable audit policy on DCs and centralize logs.
  > - Monitor for abnormal TGS request patterns against high-value SPNs and unusual client hosts.
  > Sequencing guidance
  > - Test → Deploy → Enforce: pilot changes on non-critical services; validate auth and service continuity; then enforce domain-wide hardening.
  > Rollback/validation
  > - Maintain service account rollback credentials and documented SPN registrations.
  > - Validate service operation and Kerberos ticket issuance post-change.
- remediation:
  > Migrate services to gMSA where possible, rotate legacy service account passwords with long random values, and configure msDS-SupportedEncryptionTypes to restrict accounts to AES-only. Remove unnecessary administrative group membership from service accounts.
  > See also AD-0504 (DES and AES encryption types), AD-0502 (password age of service accounts).
- references:
  - https://learn.microsoft.com/windows-server/security/kerberos/kerberos-constrained-delegation-overview
  - https://attack.mitre.org/techniques/T1558/003/
  - https://www.microsoft.com/security/blog/kerberoasting
  - https://learn.microsoft.com/windows-server/security/group-managed-service-accounts/group-managed-service-accounts-overview
- mitre:
  - T1558.003
  - T1558
- category: Account Security
- postureWeight: 8.5

#### table

| Object | Finding |
| --- | --- |
| svc_backup | encTypes=0x0 spnCount=1 (SPNs: backup/srv-file01.lab.local) [password never expires, Tier 0 membership] |
| svc_sql | encTypes=0x4 spnCount=1 (SPNs: MSSQLSvc/srv-sql01.lab.local:1433) [password never expires] |

- more: 0

### AD-0502

- id: AD-0502
- title: Service Accounts with Static Passwords
- area: PG05
- areas:
  - PG05
- status: fail
- raw: Fail
- label: Not met
- severity: high
- severityRank: 3
- summary: 2 service accounts have static passwords, including privileged accounts.
- cvss: 8.5
- affected: 2
- details:
  - svc_backup: password 1100 days old, never expires, privileged
  - svc_sql: password 1500 days old, never expires
- moreDetails: 0
- risk: Service accounts with a password that never expires and is rarely changed are favourite targets for Kerberoasting: a password cracked once stays valid for years. Service accounts often run with far-reaching rights. Taking them over allows access to applications and data and the escalation towards Tier 0.
- mitigation:
  > - Prioritize migration to gMSA:
  > - gMSA reduces operational burden and enforces automatic password rotation, making Kerberoasting materially less useful.
  > - Where gMSA is not possible:
  > - Enforce strong, randomly generated passwords (high entropy).
  > - Rotate passwords on a defined schedule, and validate service start-up after changes.
  > - Reduce privileges aggressively:
  > - Service accounts should not be Domain Admins. If that is currently the case, treat it as technical debt requiring redesign.
  > - Grant only the minimal rights needed (file access, service logon, specific application permissions).
  > - Add detection:
  > - Monitor for abnormal service ticket requests (volume, unusual clients, unusual encryption types).
  > - Alert on SPN changes and privilege changes to service identities.
- remediation:
  > Migrate the services to group managed service accounts (gMSA). Where that is not possible, use long random passwords (25+ characters), rotate them at least yearly, and remove privileged group memberships from service accounts.
  > See also AD-0501 (weak Kerberos encryption of SPN accounts (Kerberoasting)), AD-0504 (DES and AES encryption types).
- references:
  - https://learn.microsoft.com/windows-server/security/group-managed-service-accounts/group-managed-service-accounts-overview
- category: Account Security
- postureWeight: 8.5

#### table

| Object | Finding |
| --- | --- |
| svc_backup | password 1100 days old, never expires, privileged |
| svc_sql | password 1500 days old, never expires |

- more: 0

### AD-0504

- id: AD-0504
- title: Legacy Kerberos Encryption (DES enabled / AES missing)
- area: PG05
- areas:
  - PG05
- status: fail
- raw: Warning
- label: Not met
- severity: high
- severityRank: 3
- summary: 0 accounts allow DES encryption; 2 service accounts have no AES encryption type.
- cvss: 7.5
- affected: 2
- details:
  - svc_backup: service account without AES encryption types
  - svc_sql: service account without AES encryption types
- moreDetails: 0
- risk:
  > - Security impact: Higher success rate for offline cracking and downgrade; larger blast radius for ticket theft scenarios.
  > - Tier implications: Kerberos posture weaknesses on Tier 0 principals (or Tier 0-adjacent service accounts) amplify compromise paths.
  > - Business impact: Lateral movement, privileged compromise, outage due to breach response.
- mitigation:
  > - Set domain policy to modern encryption types
  > - Configure “encryption types allowed for Kerberos” to prefer AES.
  > - Remove DES completely; minimize RC4 by exception only.
  > - Remediate SPN-bearing and privileged accounts first
  > - Inventory SPN accounts; ensure AES keys are present.
  > - Rotate passwords (or migrate to gMSA) after changing posture so keys are regenerated.
  > - Phase and validate
  > - Pilot on non-critical services.
  > - Validate Kerberos etype behavior in logs / authentication traces.
  > - Exception handling
  > - Where RC4 remains required, isolate by tier and network policy and document a retirement plan.
- remediation:
  > Clear the DES bits in msDS-SupportedEncryptionTypes, set service accounts to AES128+AES256 (value 24), reset their passwords so AES keys exist, and restrict the domain to AES via the 'Configure encryption types allowed for Kerberos' policy once audits show no dependency.
  > See also AD-0501 (weak Kerberos encryption of SPN accounts (Kerberoasting)), AD-0502 (password age of service accounts).
- references:
  - https://learn.microsoft.com/windows-server/security/kerberos/preventing-kerberos-change-password-that-uses-rc4-secret-keys
  - https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-configure-encryption-types-allowed-for-kerberos
  - https://techcommunity.microsoft.com/blog/coreinfrastructureandsecurityblog/decrypting-the-selection-of-supported-kerberos-encryption-types/1628797
  - https://attack.mitre.org/techniques/T1558/
- mitre:
  - T1558
- category: Account Security
- postureWeight: 7.5

#### table

| Object | Finding |
| --- | --- |
| svc_backup | service account without AES encryption types |
| svc_sql | service account without AES encryption types |

- more: 0

### AD-0628

- id: AD-0628
- title: Current Updates Missing on Domain Controllers
- area: PG06
- areas:
  - PG06
- status: fail
- raw: Fail
- label: Not met
- severity: high
- severityRank: 3
- summary: Domain controllers without current updates: 1; not readable: 0.
- cvss: 8.1
- affected: 1
- details:
  - DC02: last update on 2026-08-12 (KB5000000), monthly releases missed since then: 4
- moreDetails: 0
- risk: The vulnerabilities that an update closes are public from its release day on. An attacker in the network can use them against a domain controller without the update, take it over and with it the whole domain.
- mitigation: Install the monthly cumulative update on all domain controllers within 14 days after its release, first on one controller and then on the others. Monitor the installation centrally and restart the controllers afterwards.
- remediation:
  > Install the current cumulative update on the listed domain controllers, restart them and find out why the update process did not reach them.
  > See also AD-0627 (last restart of the domain controllers).
- collectionNote: The check looks at the day of the last installation, not at the content of the update: an installation of another Windows update, for example for .NET, also counts. A controller without a finding can therefore still lack the cumulative update. Compare the KB numbers with the Microsoft update history in case of doubt.
- references:
  - https://learn.microsoft.com/windows/deployment/update/release-cycle
- mitre:
  - T1210
  - T1068
- category: Domain Controller Health
- postureWeight: 8.1

#### table

| Object | Finding |
| --- | --- |
| DC02 | last update on 2026-08-12 (KB5000000), monthly releases missed since then: 4 |

- more: 0

### AD-0703

- id: AD-0703
- title: Risky Kerberos Delegation on Computer Accounts
- area: PG07
- areas:
  - PG07
- status: fail
- raw: Fail
- label: Not met
- severity: high
- severityRank: 3
- summary: 2 computer delegation settings are risky; 0 of them use protocol transition.
- cvss: 8.8
- affected: 2
- details:
  - SRV-ERP01: trusted for unconstrained delegation (it caches the tickets of everyone who connects)
  - SRV-WEB01: may delegate to services of domain controllers (cifs/dc01.lab.local)
- moreDetails: 0
- risk: Kerberos delegation allows a computer or service to sign in to other services on behalf of a user. With domain controllers, unconstrained delegation or protocol transition an attacker who controls the computer can impersonate any user towards the target services, including an administrator, and obtain tickets. Through domain controllers this leads directly to Tier 0.
- mitigation:
  > - Remove *Trust this computer for delegation to any service* from every member computer; use constrained or resource-based delegation limited to specific services where delegation is needed.
  > - Clear msDS-AllowedToDelegateTo and msDS-AllowedToActOnBehalfOfOtherIdentity on domain controllers and remove domain controller services from the delegation targets of other computers.
  > - Add privileged accounts to the Protected Users group or mark them *Account is sensitive and cannot be delegated*.
- remediation:
  > Remove unconstrained delegation from member computers and all delegation settings from domain controllers.
  > See also AD-0701 (unconstrained delegation of user accounts), AD-0702 (constrained and resource-based delegation of user accounts), AD-0704 (privileged accounts that can be delegated).
- collectionNote: Delegations of user accounts are covered by AD-0701 and AD-0702. This check reads the delegation attributes of computer accounts: userAccountControl, msDS-AllowedToDelegateTo and msDS-AllowedToActOnBehalfOfOtherIdentity.
- references:
  - https://learn.microsoft.com/windows-server/security/kerberos/kerberos-constrained-delegation-overview
- category: Account Security
- postureWeight: 8.8

#### table

| Object | Finding |
| --- | --- |
| SRV-ERP01 | trusted for unconstrained delegation (it caches the tickets of everyone who connects) |
| SRV-WEB01 | may delegate to services of domain controllers (cifs/dc01.lab.local) |

- more: 0

### AD-0704

- id: AD-0704
- title: Privileged Users Not Marked as Sensitive
- area: PG03
- areas:
  - PG03
  - PG07
- status: fail
- raw: Fail
- label: Not met
- severity: high
- severityRank: 3
- summary: 3 of 4 privileged accounts are not marked as sensitive and can be impersonated through Kerberos delegation.
- cvss: 7.4
- affected: 3
- details:
  - adm.weber: not marked as sensitive and not in Protected Users
  - e.schulz: not marked as sensitive and not in Protected Users
  - svc_backup: not marked as sensitive and not in Protected Users
- moreDetails: 0
- risk: Accounts that may be delegated can be used by services that are allowed to delegate on behalf of the account. If an attacker controls such a service, they can impersonate the privileged account and use its rights. The flag “Account is sensitive and cannot be delegated” or the group Protected Users prevents this.
- mitigation:
  > - For all Tier-0 and Tier-1 privileged users, enable “Account is sensitive and cannot be delegated.”
  > - Validate operational impact:
  > - This setting can break specific legacy delegation-based application flows, but those flows should not involve privileged admin identities in the first place.
  > - If a privileged user is required for an application to function, that is a design flaw; refactor the design using service identities (gMSA) and constrained delegation with strict scope.
  > - Combine with Tiering enforcement:
  > - Prevent privileged accounts from logging on to systems that are configured for delegation or that reside in lower tiers.
  > - Use dedicated admin identities and admin workstations (PAW/SAW) to keep Tier-0 credentials off Tier-2 endpoints.
- remediation:
  > Set 'Account is sensitive and cannot be delegated' (UAC NOT_DELEGATED) on every privileged account, or add the account to Protected Users.
  > See also AD-0701 (unconstrained delegation of user accounts), AD-0702 (constrained and resource-based delegation of user accounts), AD-0703 (delegation of computer accounts).
- references:
  - https://learn.microsoft.com/windows-server/security/kerberos/kerberos-constrained-delegation-overview
- category: Privileged Access
- postureWeight: 7.4

#### table

| Account | Account type | Privileged through | In Protected Users | Marked as sensitive |
| --- | --- | --- | --- | --- |
| adm.weber | User account | Domain Admins | No | No |
| e.schulz | User account | Backup Operators | No | No |
| svc_backup | Service account | Domain Admins | No | No |

- more: 0

### AD-0806

- id: AD-0806
- title: Exchange Groups Hold Control Over the Domain Root
- area: PG08
- areas:
  - PG08
- status: fail
- raw: Fail
- label: Not met
- severity: high
- severityRank: 3
- summary: Exchange rights on Tier 0 directory objects: 1; Exchange group memberships in privileged groups: 0.
- cvss: 8.8
- affected: 1
- details:
  - Domain root: LAB\Exchange Windows Permissions holds WriteDacl (can change the permissions)
- moreDetails: 0
- risk: During installation Exchange creates groups that by default receive far-reaching rights on the domain root (for example WriteDACL). Whoever is a member of these groups or controls them can give themselves any right in the domain, including the replication rights for DCSync.
- mitigation:
  > - Apply Exchange's split permissions or the Active Directory split permissions model so that Exchange no longer holds WriteDacl on the domain root (Exchange cumulative update with the /PrepareAD switch, or Setup /PrepareAD /ActiveDirectorySplitPermissions:true).
  > - Remove the entries of Exchange Windows Permissions from the domain root, AdminSDHolder and the Domain Controllers OU after Exchange has been decommissioned.
  > - Take the Exchange groups out of privileged groups.
  > - Treat Exchange servers as Tier 0 for as long as they hold these rights.
- remediation: Switch to split permissions, remove the Exchange entries from the domain root and AdminSDHolder once Exchange is gone, and keep the Exchange groups out of privileged groups.
- collectionNote: The entries are found by the name of the principal (the groups are created by Exchange setup and have no fixed SID). An entry on the domain root with WriteDacl, write access to all properties or all extended rights lets its holder give itself any right on the domain, replication included.
- references:
  - https://learn.microsoft.com/exchange/permissions/split-permissions/split-permissions
- mitre:
  - T1098
  - T1003.006
- category: Privileged Access
- postureWeight: 8.8

#### table

| Object | Finding |
| --- | --- |
| Domain root | LAB\\Exchange Windows Permissions holds WriteDacl (can change the permissions) |

- more: 0

### AD-0809

- id: AD-0809
- title: Delegated Managed Service Accounts Allow Taking Over Any Account (BadSuccessor)
- area: PG08
- areas:
  - PG08
- status: fail
- raw: Fail
- label: Not met
- severity: high
- severityRank: 3
- summary: Ways to take over an account through delegated managed service accounts: 3; migrations to review: 0.
- cvss: 8.8
- affected: 3
- details:
  - OU=Servers: LAB\Server Team can create delegated managed service accounts (as part of creating child objects of any class)
  - OU=Service: LAB\Helpdesk can create delegated managed service accounts (as part of creating child objects of any class)
  - OU=Workstations: LAB\Helpdesk can create delegated managed service accounts (as part of creating child objects of any class)
- moreDetails: 0
- risk: Windows Server 2025 introduces delegated managed service accounts (dMSA) that can be created with a reference to a predecessor account. Whoever may create such accounts in an OU can thereby take over the rights of any account, including Domain Admins (BadSuccessor). Without a Windows Server 2025 schema the technique cannot be used.
- mitigation:
  > - Remove the right to create msDS-DelegatedManagedServiceAccount objects (or 'all child objects') from every principal outside Tier 0, on the domain root and on all OUs.
  > - Delegate creation of computer, user and group objects by object type instead of 'all child objects'.
  > - Review the existing dMSAs and clear any predecessor link that was not set during a planned migration.
  > - Apply the Microsoft update for the Windows Server 2025 domain controllers that addresses the issue.
  > - Audit changes of msDS-ManagedAccountPrecededByLink and msDS-DelegatedMSAState.
- remediation: Remove the create-child right for delegated managed service accounts (and 'all child objects') from principals outside Tier 0 and clear predecessor links that were not set by a planned migration.
- collectionNote: The class msDS-DelegatedManagedServiceAccount exists only in the Windows Server 2025 schema. An access control entry that allows creating child objects either names the schema GUID of the class or leaves the object type empty (all classes). Either form lets the holder create a dMSA below the container.
- references:
  - https://learn.microsoft.com/windows-server/security/group-managed-service-accounts/delegated-managed-service-accounts-overview
- mitre:
  - T1098
  - T1078.002
- category: Privileged Access
- postureWeight: 8.8

#### table

| Object | Finding |
| --- | --- |
| OU=Servers | LAB\\Server Team can create delegated managed service accounts (as part of creating child objects of any class) |
| OU=Service | LAB\\Helpdesk can create delegated managed service accounts (as part of creating child objects of any class) |
| OU=Workstations | LAB\\Helpdesk can create delegated managed service accounts (as part of creating child objects of any class) |

- more: 0

### AD-0811

- id: AD-0811
- title: Configuration Manager Container Writable by Unexpected Principals
- area: PG08
- areas:
  - PG08
- status: fail
- raw: Warning
- label: Not met
- severity: high
- severityRank: 3
- summary: Unexpected control of the System Management container: 0, entries to verify: 1.
- cvss: 8.5
- affected: 1
- details:
  - CN=System Management: LAB\Client Team full control (GenericAll); verify that it holds only the site servers
- moreDetails: 0
- risk: An attacker who controls the published data can point computers that look for their management point to a server of their own. In the worst case this affects every managed computer, including servers.
- mitigation:
  > - List the site servers of the hierarchy, the passive ones included.
  > - Give Full Control on the container to their computer accounts only, directly or through a group that holds nothing else.
  > - Remove personal accounts, broad groups and the accounts of retired site servers from the ACL.
  > - Delete the container's published objects of sites that no longer exist.
- remediation: Leave Full Control on the System Management container to the computer accounts of the current site servers and remove every other write access.
- references:
  - https://learn.microsoft.com/intune/configmgr/core/plan-design/network/extend-the-active-directory-schema
- mitre:
  - T1222.001
  - T1072
- category: Privileged Access
- postureWeight: 8.5

#### table

| Object | Finding |
| --- | --- |
| CN=System Management | LAB\\Client Team full control (GenericAll); verify that it holds only the site servers |

- more: 0

### AD-1003

- id: AD-1003
- title: Key Lengths Too Short (RSA Below 3000 Bits)
- area: PG10
- areas:
  - PG10
- status: fail
- raw: Warning
- label: Not met
- severity: high
- severityRank: 3
- summary: Keys that are too short: 1.
- cvss: 7.4
- affected: 1
- details:
  - Template VPN-Client (VPN Client): RSA key of 2048 bits (at least 3000 bits)
- moreDetails: 0
- risk: If the key of a CA is broken, all certificates of this CA lose their trust, and an attacker can log on as any account. Replacing a CA key takes months; certificates that are valid beyond 2030 should therefore be renewed first.
- mitigation:
  > - Renew the CA certificates with a new key: RSA with 4096 bits (at least 3072), or P-256 and above.
  > - Raise the minimum key size of the templates to 3072 bits and issue the certificates again.
  > - Start with certificates that are valid beyond 2030 and with the CAs themselves.
  > - Check before the change that devices and smart cards support the longer keys.
  > - Plan the change to quantum-safe signatures: the BSI recommends RSA and ECDSA signatures only until the end of 2035.
- remediation: Renew CA certificates with short keys and raise the minimum key size of the templates to at least 3072 bits (RSA) or P-256. Begin with everything that is valid beyond 2030.
- collectionNote: The CA certificates and the templates are read from the Configuration partition. RSA below 2048 bits, DSA and curves below 250 bits fail. RSA with 2048 to 2999 bits fails when the CA certificate, or a certificate that the template issues today, is valid beyond 31 December 2030, and warns otherwise. The CA can shorten the validity that a template asks for; this limit is not read.
- references:
  - https://www.bsi.bund.de/dok/TR-02102
- mitre:
  - T1649
- category: PKI
- postureWeight: 7.4

#### table

| Object | Finding |
| --- | --- |
| Template VPN-Client (VPN Client) | RSA key of 2048 bits (at least 3000 bits) |

- more: 0

### AD-1107

- id: AD-1107
- title: Configuration Manager Servers Not Protected Like the Computers They Manage
- area: PG11
- areas:
  - PG11
- status: fail
- raw: Warning
- label: Not met
- severity: high
- severityRank: 3
- summary: Configuration Manager servers: 1, weaknesses: 0, points to verify: 2.
- cvss: 7.5
- affected: 2
- details:
  - SRV-CM01: LAB\Server Team controls OU=Servers, which holds the Configuration Manager server
  - SRV-CM01: LAB\SQL Team controls OU=Servers, which holds the Configuration Manager server
- moreDetails: 0
- risk: Control of the site server leads to code execution on all of its clients. A privileged installation account is exposed on every computer it signs in to and gives the domain away when it is stolen.
- mitigation:
  > - Decide whether domain controllers and other Tier 0 computers are clients. If they are, treat the site servers, the site database and their administrators as Tier 0; better, take Tier 0 computers out of the site.
  > - Put the servers into an OU that only the responsible administrators control.
  > - Remove Configuration Manager accounts from privileged groups; the installation account needs only local administrator rights on the target computers.
  > - Do not install roles of Configuration Manager on domain controllers and remove unconstrained delegation.
  > - Turn off automatic client push, or at least its fallback to NTLM, and stop using the network access account.
- remediation: Protect the Configuration Manager servers like the most critical computer they manage, take their accounts out of privileged groups and keep the roles off domain controllers.
- references:
  - https://learn.microsoft.com/intune/configmgr/core/clients/deploy/deploy-clients-to-windows-computers
  - https://attack.mitre.org/techniques/T1072/
- mitre:
  - T1072
  - T1078.002
- category: Privileged Access
- postureWeight: 7.5

#### table

| Object | Finding |
| --- | --- |
| SRV-CM01 | LAB\\Server Team controls OU=Servers, which holds the Configuration Manager server |
| SRV-CM01 | LAB\\SQL Team controls OU=Servers, which holds the Configuration Manager server |

- more: 0

### AD-0402

- id: AD-0402
- title: Stale Computer Accounts and Machine Passwords
- area: PG04
- areas:
  - PG04
- status: fail
- raw: Warning
- label: Not met
- severity: medium
- severityRank: 2
- summary: 2 of 35 computer accounts (6%) have not signed in for more than 90 days; no further account has a machine password older than 90 days.
- cvss: 5.4
- affected: 2
- details:
  - AZUREADSSOACC: no logon since 2025-11-08 (420 days)
  - WKS-023: no logon since 2026-06-26 (190 days)
- moreDetails: 0
- risk: Computer accounts that have not signed in for a long time or whose password is not rotated (default: every 30 days) usually belong to decommissioned systems. As trusted accounts they remain usable: an attacker can take over their password or abuse the account for resource-based delegation. A stolen machine password stays valid for good.
- mitigation:
  > - Disable stale computer accounts, move them to a quarantine OU and delete them after a grace period.
  > - Investigate enabled machines whose password is older than 90 days: reset the secure channel (Reset-ComputerMachinePassword) and check for a policy that disables password changes.
  > - Make the clean-up a recurring task and report it.
- remediation: Disable and remove computer accounts that have not logged on for 90 days, and reset the secure channel of machines whose password has not changed for 90 days.
- collectionNote: The last sign-in comes from lastLogonTimestamp (accuracy about 14 days). For accounts without a sign-in the date of the password change counts as creation date, so new computers are not reported.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/manage/component-updates/machine-account-password-process
- category: Operations
- postureWeight: 5.4

#### table

| Object | Finding |
| --- | --- |
| AZUREADSSOACC | no logon since 2025-11-08 (420 days) |
| WKS-023 | no logon since 2026-06-26 (190 days) |

- more: 0

### AD-0623

- id: AD-0623
- title: Microsoft Baseline (DC): Registry-Based Settings Deviate
- area: PG06
- areas:
  - PG06
- status: fail
- raw: Fail
- label: Not met
- severity: medium
- severityRank: 2
- summary: Baseline comparison of the registry-based settings: 125 assessed, 2 deviating, 93 not configured, 30 compliant.
- cvss: 5.9
- affected: 95
- details:
  - GPB-R283 Device Guard: Turn On Virtualization Based Security (LsaCfgFlags) Expected 0, found 1 via GPO 'Default Domain Policy' (DC=lab)
  - GPB-R327 Security: Specify the maximum log file size (KB) Expected 196608, found 1048576 via GPO 'Default Domain Controllers Policy' (OU=Domain Controllers) (the CIS benchmark expects at least 196608 here; the two baselines cannot both be met)
  - GPB-R280 Device Guard: Turn On Virtualization Based Security (RequirePlatformSecurityFeatures) Not configured by Group Policy (expected 1)
  - GPB-R281 Device Guard: Turn On Virtualization Based Security (HypervisorEnforcedCodeIntegrity) Not configured by Group Policy (expected 1)
  - GPB-R282 Device Guard: Turn On Virtualization Based Security (HVCIMATRequired) Not configured by Group Policy (expected 1)
  - GPB-R284 Device Guard: Turn On Virtualization Based Security (ConfigureSystemGuardLaunch) Not configured by Group Policy (expected 1)
  - GPB-R325 Remote host allows delegation of non-exportable credentials Not configured by Group Policy (expected 1)
  - GPB-R363 Disallow Digest authentication Not configured by Group Policy (expected 0)
  - GPB-R366 Disallow WinRM from storing RunAs credentials Not configured by Group Policy (expected 1)
  - GPB-R369 Do not allow passwords to be saved Not configured by Group Policy (expected 1)
  - GPB-R370 Do not allow drive redirection Not configured by Group Policy (expected 1)
  - GPB-R388 Configure SMB v1 server Not configured by Group Policy (expected 0)
  - GPB-R389 Configure SMB v1 client driver Not configured by Group Policy (expected 4)
  - GPB-R395 Network security: Allow LocalSystem NULL session fallback Not configured by Group Policy (expected 0)
  - GPB-R406 Network security: LDAP client signing requirements Not configured by Group Policy (expected 1)
  - GPB-R408 Network security: Minimum session security for NTLM SSP based (including secure RPC) clients Not configured by Group Policy (expected 537395200)
  - GPB-R410 Network security: Minimum session security for NTLM SSP based (including secure RPC) servers Not configured by Group Policy (expected 537395200)
  - ... and 78 more settings are not configured; see the Baseline page
- moreDetails: 0
- risk: The Microsoft Security Baseline is the security configuration recommended by the vendor. Deviating or unconfigured settings leave defaults with known weaknesses in place on the domain controllers. Because domain controllers belong to Tier 0, gaps affect the entire domain. Among other things, these settings control Credential Guard, virtualisation-based security and the behaviour of SMB and TLS. Deviations make attacks on credentials and network protocols easier.
- mitigation: Set the listed values in a hardening GPO linked to the Domain Controllers OU (or the domain for settings that apply everywhere), starting with the high-impact items for authentication, SMB, LDAP and credential protection. Deploy through a pilot, watch the Netlogon, NTLM and SMB audit events for breakage and then enforce.
- remediation: Review the listed registry-based settings in the Default Domain Policy and the Default Domain Controllers Policy (or a dedicated hardening GPO linked to the Domain Controllers OU) and align them with the Microsoft Security Baseline Windows Server 2022. Test the change on a pilot system first: several settings change the behaviour of legacy clients and applications.
- collectionNote:
  > The expected values come from the Microsoft Security Baseline for Windows Server 2022. The assessment reads the configured Group Policy from SYSVOL and works out the value that wins for the domain controllers; it cannot see local policy, WMI filters, security filtering or the live registry. "Not configured" means that no GPO sets the value, which leaves the Windows default in place. The complete list with expected and actual values is on the Baseline page of the report.
  > Source: Microsoft Security Baseline Windows Server 2022.
- references:
  - https://learn.microsoft.com/windows/security/operating-system-security/device-management/windows-security-configuration-framework/windows-security-baselines
- mitre:
  - T1562.001
  - T1484.001
- category: Group Policy
- postureWeight: 5.9

#### table

| ID | Setting | Expected | Found |
| --- | --- | --- | --- |
| GPB-R283 | Device Guard: Turn On Virtualization Based Security (LsaCfgFlags) | 0 | 1 via GPO 'Default Domain Policy' (DC=lab) |
| GPB-R327 | Security: Specify the maximum log file size (KB) | 196608 | 1048576 via GPO 'Default Domain Controllers Policy' (OU=Domain Controllers) (the CIS benchmark expects at least 196608 here; the two baselines cannot both be met) |
| GPB-R280 | Device Guard: Turn On Virtualization Based Security (RequirePlatformSecurityFeatures) | 1 | Not configured by Group Policy |
| GPB-R281 | Device Guard: Turn On Virtualization Based Security (HypervisorEnforcedCodeIntegrity) | 1 | Not configured by Group Policy |
| GPB-R282 | Device Guard: Turn On Virtualization Based Security (HVCIMATRequired) | 1 | Not configured by Group Policy |
| GPB-R284 | Device Guard: Turn On Virtualization Based Security (ConfigureSystemGuardLaunch) | 1 | Not configured by Group Policy |
| GPB-R325 | Remote host allows delegation of non-exportable credentials | 1 | Not configured by Group Policy |
| GPB-R363 | Disallow Digest authentication | 0 | Not configured by Group Policy |
| GPB-R366 | Disallow WinRM from storing RunAs credentials | 1 | Not configured by Group Policy |
| GPB-R369 | Do not allow passwords to be saved | 1 | Not configured by Group Policy |
| GPB-R370 | Do not allow drive redirection | 1 | Not configured by Group Policy |
| GPB-R388 | Configure SMB v1 server | 0 | Not configured by Group Policy |
| GPB-R389 | Configure SMB v1 client driver | 4 | Not configured by Group Policy |
| GPB-R395 | Network security: Allow LocalSystem NULL session fallback | 0 | Not configured by Group Policy |
| GPB-R406 | Network security: LDAP client signing requirements | 1 | Not configured by Group Policy |
| GPB-R408 | Network security: Minimum session security for NTLM SSP based (including secure RPC) clients | 537395200 | Not configured by Group Policy |
| GPB-R410 | Network security: Minimum session security for NTLM SSP based (including secure RPC) servers | 537395200 | Not configured by Group Policy |
|  | ... and 78 more settings are not configured; see the Baseline page |  |  |

- more: 0

### AD-0624

- id: AD-0624
- title: Microsoft Baseline (DC): Account Policy and Security Options Are Not Configured by Group Policy
- area: PG06
- areas:
  - PG06
- status: fail
- raw: Warning
- label: Not met
- severity: medium
- severityRank: 2
- summary: Baseline comparison of the account policy and security option settings: 8 assessed, 0 deviating, 3 not configured, 5 compliant.
- cvss: 5.3
- affected: 3
- details:
  - GPB-S226 Network access: Allow anonymous SID/Name translation Not configured by Group Policy (expected 0)
  - GPB-P313 Reset account lockout counter after Not configured by Group Policy (expected at least 15)
  - GPB-P314 Account lockout duration Not configured by Group Policy (expected at least 15)
- moreDetails: 0
- risk: The Microsoft Security Baseline is the security configuration recommended by the vendor. Deviating or unconfigured settings leave defaults with known weaknesses in place on the domain controllers. Because domain controllers belong to Tier 0, gaps affect the entire domain. Weak password and lockout settings make password spraying and account takeover easier.
- mitigation: Set the baseline values in the Default Domain Policy: password length of at least 14, complexity enabled, history of 24, lockout after 10 failed attempts for 15 minutes with a 15 minute reset, reversible encryption off and anonymous name lookup disabled. Use fine-grained password policies for accounts that need stronger values.
- remediation:
  > Review the listed account policy and security option settings in the Default Domain Policy and the Default Domain Controllers Policy (or a dedicated hardening GPO linked to the Domain Controllers OU) and align them with the Microsoft Security Baseline Windows Server 2022. Test the change on a pilot system first: several settings change the behaviour of legacy clients and applications.
  > See also AD-0926 (account policy and security options against the CIS benchmark), AD-0202 (account lockout policy of the domain), AD-0201 (password policy of the domain).
- collectionNote:
  > The expected values come from the Microsoft Security Baseline for Windows Server 2022. The assessment reads the configured Group Policy from SYSVOL and works out the value that wins for the domain controllers; it cannot see local policy, WMI filters, security filtering or the live registry. "Not configured" means that no GPO sets the value, which leaves the Windows default in place. The complete list with expected and actual values is on the Baseline page of the report.
  > Source: Microsoft Security Baseline Windows Server 2022.
- references:
  - https://learn.microsoft.com/windows/security/operating-system-security/device-management/windows-security-configuration-framework/windows-security-baselines
- mitre:
  - T1562.001
  - T1484.001
- category: Group Policy
- postureWeight: 5.3

#### table

| ID | Setting | Expected | Found |
| --- | --- | --- | --- |
| GPB-S226 | Network access: Allow anonymous SID/Name translation | 0 | Not configured by Group Policy |
| GPB-P313 | Reset account lockout counter after | at least 15 | Not configured by Group Policy |
| GPB-P314 | Account lockout duration | at least 15 | Not configured by Group Policy |

- more: 0

### AD-0625

- id: AD-0625
- title: Microsoft Baseline (DC): User Rights Assignment Is Not Configured by Group Policy
- area: PG06
- areas:
  - PG06
- status: fail
- raw: Warning
- label: Not met
- severity: medium
- severityRank: 2
- summary: Baseline comparison of the user rights: 22 assessed, 0 deviating, 22 not configured, 0 compliant.
- cvss: 6.1
- affected: 22
- details:
  - GPB-U228 Create a token object Not configured by Group Policy (expected no accounts)
  - GPB-U232 Load and unload device drivers Not configured by Group Policy (expected Administrators)
  - GPB-U233 Restore files and directories Not configured by Group Policy (expected Administrators)
  - GPB-U237 Enable computer and user accounts to be trusted for delegation Not configured by Group Policy (expected Administrators)
  - GPB-U239 Debug programs Not configured by Group Policy (expected Administrators)
  - GPB-U241 Back up files and directories Not configured by Group Policy (expected Administrators)
  - GPB-U242 Access this computer from the network Not configured by Group Policy (expected Administrators, S-1-5-11, S-1-5-9)
  - GPB-U244 Impersonate a client after authentication Not configured by Group Policy (expected Administrators, S-1-5-6, S-1-5-19, S-1-5-20)
  - GPB-U247 Act as part of the operating system Not configured by Group Policy (expected no accounts)
  - GPB-U248 Take ownership of files or other objects Not configured by Group Policy (expected Administrators)
  - GPB-U429 Allow log on through Remote Desktop Services Not configured by Group Policy (expected Administrators)
  - GPB-U227 Manage auditing and security log Not configured by Group Policy (expected Administrators)
  - GPB-U230 Create a pagefile Not configured by Group Policy (expected Administrators)
  - GPB-U231 Force shutdown from a remote system Not configured by Group Policy (expected Administrators)
  - GPB-U234 Create global objects Not configured by Group Policy (expected Administrators, S-1-5-6, S-1-5-19, S-1-5-20)
  - ... and 7 more settings are not configured; see the Baseline page
- moreDetails: 0
- risk: The Microsoft Security Baseline is the security configuration recommended by the vendor. Deviating or unconfigured settings leave defaults with known weaknesses in place on the domain controllers. Because domain controllers belong to Tier 0, gaps affect the entire domain. Rights that are too broad (for example loading drivers, backing up files, logging on locally) allow privilege escalation up to the takeover of systems.
- mitigation: Remove the unexpected accounts from the user rights in the Default Domain Controllers Policy, grant remote logon only to the administrative groups that need it, and keep debug, backup and driver rights restricted to Administrators.
- remediation:
  > Review the listed user rights in the Default Domain Policy and the Default Domain Controllers Policy (or a dedicated hardening GPO linked to the Domain Controllers OU) and align them with the Microsoft Security Baseline Windows Server 2022. Test the change on a pilot system first: several settings change the behaviour of legacy clients and applications.
  > See also AD-0927 (user rights assignment against the CIS benchmark).
- collectionNote:
  > The expected values come from the Microsoft Security Baseline for Windows Server 2022. The assessment reads the configured Group Policy from SYSVOL and works out the value that wins for the domain controllers; it cannot see local policy, WMI filters, security filtering or the live registry. "Not configured" means that no GPO sets the value, which leaves the Windows default in place. The complete list with expected and actual values is on the Baseline page of the report.
  > Source: Microsoft Security Baseline Windows Server 2022.
- references:
  - https://learn.microsoft.com/windows/security/operating-system-security/device-management/windows-security-configuration-framework/windows-security-baselines
- mitre:
  - T1562.001
  - T1484.001
- category: Group Policy
- postureWeight: 6.1

#### table

| ID | Setting | Expected | Found |
| --- | --- | --- | --- |
| GPB-U228 | Create a token object | no accounts | Not configured by Group Policy |
| GPB-U232 | Load and unload device drivers | Administrators | Not configured by Group Policy |
| GPB-U233 | Restore files and directories | Administrators | Not configured by Group Policy |
| GPB-U237 | Enable computer and user accounts to be trusted for delegation | Administrators | Not configured by Group Policy |
| GPB-U239 | Debug programs | Administrators | Not configured by Group Policy |
| GPB-U241 | Back up files and directories | Administrators | Not configured by Group Policy |
| GPB-U242 | Access this computer from the network | Administrators, S-1-5-11, S-1-5-9 | Not configured by Group Policy |
| GPB-U244 | Impersonate a client after authentication | Administrators, S-1-5-6, S-1-5-19, S-1-5-20 | Not configured by Group Policy |
| GPB-U247 | Act as part of the operating system | no accounts | Not configured by Group Policy |
| GPB-U248 | Take ownership of files or other objects | Administrators | Not configured by Group Policy |
| GPB-U429 | Allow log on through Remote Desktop Services | Administrators | Not configured by Group Policy |
| GPB-U227 | Manage auditing and security log | Administrators | Not configured by Group Policy |
| GPB-U230 | Create a pagefile | Administrators | Not configured by Group Policy |
| GPB-U231 | Force shutdown from a remote system | Administrators | Not configured by Group Policy |
| GPB-U234 | Create global objects | Administrators, S-1-5-6, S-1-5-19, S-1-5-20 | Not configured by Group Policy |
|  | ... and 7 more settings are not configured; see the Baseline page |  |  |

- more: 0

### AD-0626

- id: AD-0626
- title: Microsoft Baseline (DC): Advanced Audit Policy Is Not Configured by Group Policy
- area: PG06
- areas:
  - PG06
- status: fail
- raw: Warning
- label: Not met
- severity: medium
- severityRank: 2
- summary: Baseline comparison of the audit subcategories: 29 assessed, 0 deviating, 19 not configured, 10 compliant.
- cvss: 4.8
- affected: 19
- details:
  - GPB-A253 Audit PNP Activity Not configured by Group Policy (expected success)
  - GPB-A255 Audit Account Lockout Not configured by Group Policy (expected failure)
  - GPB-A256 Audit Group Membership Not configured by Group Policy (expected success)
  - GPB-A258 Audit Other Logon/Logoff Events Not configured by Group Policy (expected success and failure)
  - GPB-A259 Audit Special Logon Not configured by Group Policy (expected success)
  - GPB-A260 Audit Detailed File Share Not configured by Group Policy (expected failure)
  - GPB-A261 Audit File Share Not configured by Group Policy (expected success and failure)
  - GPB-A262 Audit Other Object Access Events Not configured by Group Policy (expected success and failure)
  - GPB-A263 Audit Removable Storage Not configured by Group Policy (expected success and failure)
  - GPB-A265 Audit Authentication Policy Change Not configured by Group Policy (expected success)
  - GPB-A266 Audit MPSSVC Rule-Level Policy Change Not configured by Group Policy (expected success and failure)
  - GPB-A267 Audit Other Policy Change Events Not configured by Group Policy (expected failure)
  - GPB-A268 Audit Sensitive Privilege Use Not configured by Group Policy (expected success and failure)
  - GPB-A269 Audit Other System Events Not configured by Group Policy (expected success and failure)
  - GPB-A270 Audit Security State Change Not configured by Group Policy (expected success)
  - ... and 4 more settings are not configured; see the Baseline page
- moreDetails: 0
- risk: The Microsoft Security Baseline is the security configuration recommended by the vendor. Deviating or unconfigured settings leave defaults with known weaknesses in place on the domain controllers. Because domain controllers belong to Tier 0, gaps affect the entire domain. Missing audit subcategories mean that attacks are not logged and not detected.
- mitigation: Configure the subcategories of the baseline in the Default Domain Controllers Policy with advanced audit policy, enable the policy Force audit policy subcategory settings so that legacy categories do not override them, size the Security event log for the volume and forward the events to a central collector.
- remediation:
  > Review the listed audit subcategories in the Default Domain Policy and the Default Domain Controllers Policy (or a dedicated hardening GPO linked to the Domain Controllers OU) and align them with the Microsoft Security Baseline Windows Server 2022. Test the change on a pilot system first: several settings change the behaviour of legacy clients and applications.
  > See also AD-0928 (advanced audit policy against the CIS benchmark).
- collectionNote:
  > The expected values come from the Microsoft Security Baseline for Windows Server 2022. The assessment reads the configured Group Policy from SYSVOL and works out the value that wins for the domain controllers; it cannot see local policy, WMI filters, security filtering or the live registry. "Not configured" means that no GPO sets the value, which leaves the Windows default in place. The complete list with expected and actual values is on the Baseline page of the report.
  > Source: Microsoft Security Baseline Windows Server 2022.
- references:
  - https://learn.microsoft.com/windows/security/operating-system-security/device-management/windows-security-configuration-framework/windows-security-baselines
- mitre:
  - T1562.001
  - T1484.001
- category: Group Policy
- postureWeight: 4.8

#### table

| ID | Setting | Expected | Found |
| --- | --- | --- | --- |
| GPB-A253 | Audit PNP Activity | success | Not configured by Group Policy |
| GPB-A255 | Audit Account Lockout | failure | Not configured by Group Policy |
| GPB-A256 | Audit Group Membership | success | Not configured by Group Policy |
| GPB-A258 | Audit Other Logon/Logoff Events | success and failure | Not configured by Group Policy |
| GPB-A259 | Audit Special Logon | success | Not configured by Group Policy |
| GPB-A260 | Audit Detailed File Share | failure | Not configured by Group Policy |
| GPB-A261 | Audit File Share | success and failure | Not configured by Group Policy |
| GPB-A262 | Audit Other Object Access Events | success and failure | Not configured by Group Policy |
| GPB-A263 | Audit Removable Storage | success and failure | Not configured by Group Policy |
| GPB-A265 | Audit Authentication Policy Change | success | Not configured by Group Policy |
| GPB-A266 | Audit MPSSVC Rule-Level Policy Change | success and failure | Not configured by Group Policy |
| GPB-A267 | Audit Other Policy Change Events | failure | Not configured by Group Policy |
| GPB-A268 | Audit Sensitive Privilege Use | success and failure | Not configured by Group Policy |
| GPB-A269 | Audit Other System Events | success and failure | Not configured by Group Policy |
| GPB-A270 | Audit Security State Change | success | Not configured by Group Policy |
|  | ... and 4 more settings are not configured; see the Baseline page |  |  |

- more: 0

### AD-0627

- id: AD-0627
- title: Domain Controllers Not Restarted for a Long Time
- area: PG06
- areas:
  - PG06
- status: fail
- raw: Fail
- label: Not met
- severity: medium
- severityRank: 2
- summary: Domain controllers without a restart for more than 45 days: 1; not readable: 0.
- cvss: 5.3
- affected: 1
- details:
  - DC02: last restart on 2026-08-13, 142 days ago
- moreDetails: 0
- risk: Security updates take effect only after a restart. Until then, a domain controller runs with the known vulnerabilities, although the update may already count as installed. A controller that runs for months also carries the risk that it does not start correctly when a restart is forced, for example after a failure.
- mitigation: Set up a monthly maintenance window for the domain controllers after the Microsoft release day. Restart them one after the other, and check replication and the logon services before the next one.
- remediation:
  > Restart the listed domain controllers one after the other in a maintenance window and include the restart in the monthly update process.
  > See also AD-0628 (current updates on the domain controllers).
- collectionNote: Microsoft does not name a maximum uptime. The limits are derived from the release cycle: 45 days are one monthly cycle and about ten days to install the update, 100 days are one quarter and about ten days. Servers with hotpatching (Windows Server 2025 with Azure Arc) plan a restart only every three months; for them a warning up to 100 days is expected.
- references:
  - https://learn.microsoft.com/windows-server/get-started/hotpatch
- mitre:
  - T1210
  - T1068
- category: Domain Controller Health
- postureWeight: 5.3

#### table

| Object | Finding |
| --- | --- |
| DC02 | last restart on 2026-08-13, 142 days ago |

- more: 0

### AD-0920

- id: AD-0920
- title: Systems Not Reached by Group Policy
- area: PG09
- areas:
  - PG09
- status: fail
- raw: Warning
- label: Not met
- severity: medium
- severityRank: 2
- summary: Computers with gaps in their policy coverage: 34 of 36 (enabled computer accounts including domain controllers); gaps: 0 critical, 2 to review.
- cvss: 6.5
- affected: 34
- details:
  - Workstations (Windows 11 computers, 24 systems): Only 42 of 541 settings of the CIS Microsoft Windows 11 Enterprise Benchmark v5.1.1 (7 %) are configured by a GPO that applies.
  - Servers (Member servers, 10 systems): Only 39 of 347 settings of the CIS Microsoft Windows Server 2022 Benchmark v5.1.0 (11 %) are configured by a GPO that applies.
- moreDetails: 0
- risk: Computers that no baseline GPO applies to stay unhardened: security settings, logging, firewall and Defender are not set. Reasons are for example the default container “Computers”, blocked inheritance or security filters that are too narrow. Such systems are the weakest link: an attacker uses them as an entry point and for lateral movement.
- mitigation:
  > - Move the computers out of the default container into OUs that match their role (redircmp sets the default for new computers).
  > - Link the baseline GPOs to the OUs of every kind of system: domain controllers, member servers, clients.
  > - Remove 'Block inheritance' from OUs that hold managed systems, or link the baseline GPOs at the blocked OU or enforce them.
  > - Check the security filter of each GPO: add the missing group, or remove a stale filter.
  > - Re-run the assessment and compare the baseline coverage of each group.
- remediation:
  > Move computers out of the default container, link the baseline GPOs to every kind of system, remove blocked inheritance from managed OUs and correct the security filters.
  > See also AD-0112 (computers that already are in the container “Computers” and receive no OU-linked GPOs), AD-0113 (redirection of the default containers for new accounts).
- collectionNote: The processing order is the domain, then the OUs down to the computer, enforced links last; “Block inheritance” discards the non-enforced links above. Site GPOs, local policies, loopback processing and WMI filters are not evaluated; such GPOs count as conditional.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/manage/group-policy/group-policy-processing
- mitre:
  - T1562.001
  - T1484.001
- category: Group Policy
- postureWeight: 6.5

#### table

| Object | Finding |
| --- | --- |
| Workstations (Windows 11 computers, 24 systems) | Only 42 of 541 settings of the CIS Microsoft Windows 11 Enterprise Benchmark v5.1.1 (7 %) are configured by a GPO that applies. |
| Servers (Member servers, 10 systems) | Only 39 of 347 settings of the CIS Microsoft Windows Server 2022 Benchmark v5.1.0 (11 %) are configured by a GPO that applies. |

- more: 0

#### objectGroups


##### 1

- label: Workstations
- kind: Windows 11 computers
- names:
  - WKS-001
  - WKS-002
  - WKS-003
  - WKS-004
  - WKS-005
  - WKS-006
  - WKS-007
  - WKS-008
  - WKS-009
  - WKS-010
  - WKS-011
  - WKS-012
  - WKS-013
  - WKS-014
  - WKS-015
  - WKS-016
  - WKS-017
  - WKS-018
  - WKS-019
  - WKS-020
  - WKS-021
  - WKS-022
  - WKS-023
  - WKS-024

##### 2

- label: Servers
- kind: Member servers
- names:
  - CA01
  - EX01
  - SRV-CM01
  - SRV-ERP01
  - SRV-FILE01
  - SRV-PRINT01
  - SRV-SCAN01
  - SRV-SQL01
  - SRV-SYNC01
  - SRV-WEB01

### AD-0921

- id: AD-0921
- title: CIS Server 2022 (DC): Authentication, Credential and Protocol Settings Deviate
- area: PG09
- areas:
  - PG09
- status: fail
- raw: Fail
- label: Not met
- severity: medium
- severityRank: 2
- summary: Baseline comparison of the authentication and protocol settings: 100 assessed, 1 deviating, 72 not configured, 27 compliant.
- cvss: 5.9
- affected: 73
- details:
  - CIS-18.9.5.6 (NG) Ensure 'Turn On Virtualization Based Security: Credential Guard Configuration' is set to 'Disabled' (DC Only) Expected 0, found 1 via GPO 'Default Domain Policy' (DC=lab)
  - CIS-18.10.15.1 (L1) Ensure 'Do not display the password reveal button' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CIS-18.10.6.1 (L1) Ensure 'Allow Microsoft accounts to be optional' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CIS-18.10.77.2.1 (L1) Ensure 'Configure Windows Defender SmartScreen' is set to 'Enabled: Warn and prevent bypass' Not configured by Group Policy (expected 1)
  - CIS-18.10.77.2.1-2 (L1) Ensure 'Configure Windows Defender SmartScreen' is set to 'Enabled: Warn and prevent bypass' Not configured by Group Policy (expected Block)
  - CIS-18.10.83.1 (L1) Ensure 'Configure the transmission of the user's password in the content of MPR notifications sent by winlogon.' is set to 'Disabled' Not configured by Group Policy (expected 0)
  - CIS-18.10.83.2 (L1) Ensure 'Sign-in and lock last interactive user automatically after a restart' is set to 'Disabled' Not configured by Group Policy (expected 1)
  - CIS-18.4.2 (L1) Ensure 'Configure SMB v1 client driver' is set to 'Enabled: Disable driver (recommended)' Not configured by Group Policy (expected 4)
  - CIS-18.4.3 (L1) Ensure 'Configure SMB v1 server' is set to 'Disabled' Not configured by Group Policy (expected 0)
  - CIS-18.6.5.1 (L2) Ensure 'Enable Font Providers' is set to 'Disabled' Not configured by Group Policy (expected 0)
  - CIS-18.6.8.1 (L1) Ensure 'Enable insecure guest logons' is set to 'Disabled' Not configured by Group Policy (expected 0)
  - CIS-18.6.8.2 (L1) Ensure 'Require Encryption' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CIS-18.9.19.4 (L1) Ensure 'Continue experiences on this device' is set to 'Disabled' Not configured by Group Policy (expected 0)
  - CIS-18.9.23.1 (L2) Ensure 'Support device authentication using certificate' is set to 'Enabled: Automatic' Not configured by Group Policy (expected 0)
  - CIS-18.9.23.1-2 (L2) Ensure 'Support device authentication using certificate' is set to 'Enabled: Automatic' Not configured by Group Policy (expected 1)
  - CIS-18.9.27.1 (L1) Ensure 'Allow Custom SSPs and APs to be loaded into LSASS' is set to 'Disabled' (DC only) Not configured by Group Policy (expected 0)
  - ... and 57 more settings are not configured; see the Baseline page
- moreDetails: 0
- risk: The CIS Benchmark describes recognised hardening requirements. Level 1 (L1) covers the basic protection, Level 2 (L2) goes further and partly costs functionality (rated as a warning). Gaps on domain controllers affect Tier 0. Weak settings for NTLM, SMB and LDAP signing, WDigest and LSA protection make it easier to intercept, relay and extract credentials.
- mitigation: Apply the listed values in a hardening GPO linked to the Domain Controllers OU, starting with the items of High impact (NTLM level, SMB and LDAP signing, WDigest, LSA protection). Audit first (NTLM audit, LDAP event 2889, SMB signing), pilot on one controller, then enforce.
- remediation: Review the listed authentication and protocol settings in the Default Domain Policy and the Default Domain Controllers Policy (or a dedicated hardening GPO linked to the Domain Controllers OU) and align them with the CIS Microsoft Windows Server 2022 Benchmark v5.1.0. Test the change on a pilot system first: several settings change the behaviour of legacy clients and applications.
- collectionNote:
  > The expected values come from the CIS Microsoft Windows Server 2022 Benchmark v5.1.0; recommendations of profile Level 2 (L2) trade some functionality for defense in depth and are rated as warnings, Level 1 (L1) deviations of high impact as failures. The assessment reads the configured Group Policy from SYSVOL and works out the value that wins for the domain controllers; it cannot see local policy, WMI filters, security filtering or the live registry. "Not configured" means that no GPO sets the value, which leaves the Windows default in place. The complete list with expected and actual values is on the Baseline page of the report.
  > Source: CIS Microsoft Windows Server 2022 Benchmark v5.1.0.
- references:
  - https://www.cisecurity.org/benchmark/microsoft_windows_server
- mitre:
  - T1562.001
  - T1484.001
- category: Group Policy
- postureWeight: 5.9

#### table

| ID | Setting | Expected | Found |
| --- | --- | --- | --- |
| CIS-18.9.5.6 | (NG) Ensure 'Turn On Virtualization Based Security: Credential Guard Configuration' is set to 'Disabled' (DC Only) | 0 | 1 via GPO 'Default Domain Policy' (DC=lab) |
| CIS-18.10.15.1 | (L1) Ensure 'Do not display the password reveal button' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CIS-18.10.6.1 | (L1) Ensure 'Allow Microsoft accounts to be optional' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CIS-18.10.77.2.1 | (L1) Ensure 'Configure Windows Defender SmartScreen' is set to 'Enabled: Warn and prevent bypass' | 1 | Not configured by Group Policy |
| CIS-18.10.77.2.1-2 | (L1) Ensure 'Configure Windows Defender SmartScreen' is set to 'Enabled: Warn and prevent bypass' | Block | Not configured by Group Policy |
| CIS-18.10.83.1 | (L1) Ensure 'Configure the transmission of the user's password in the content of MPR notifications sent by winlogon.' is set to 'Disabled' | 0 | Not configured by Group Policy |
| CIS-18.10.83.2 | (L1) Ensure 'Sign-in and lock last interactive user automatically after a restart' is set to 'Disabled' | 1 | Not configured by Group Policy |
| CIS-18.4.2 | (L1) Ensure 'Configure SMB v1 client driver' is set to 'Enabled: Disable driver (recommended)' | 4 | Not configured by Group Policy |
| CIS-18.4.3 | (L1) Ensure 'Configure SMB v1 server' is set to 'Disabled' | 0 | Not configured by Group Policy |
| CIS-18.6.5.1 | (L2) Ensure 'Enable Font Providers' is set to 'Disabled' | 0 | Not configured by Group Policy |
| CIS-18.6.8.1 | (L1) Ensure 'Enable insecure guest logons' is set to 'Disabled' | 0 | Not configured by Group Policy |
| CIS-18.6.8.2 | (L1) Ensure 'Require Encryption' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CIS-18.9.19.4 | (L1) Ensure 'Continue experiences on this device' is set to 'Disabled' | 0 | Not configured by Group Policy |
| CIS-18.9.23.1 | (L2) Ensure 'Support device authentication using certificate' is set to 'Enabled: Automatic' | 0 | Not configured by Group Policy |
| CIS-18.9.23.1-2 | (L2) Ensure 'Support device authentication using certificate' is set to 'Enabled: Automatic' | 1 | Not configured by Group Policy |
| CIS-18.9.27.1 | (L1) Ensure 'Allow Custom SSPs and APs to be loaded into LSASS' is set to 'Disabled' (DC only) | 0 | Not configured by Group Policy |
|  | ... and 57 more settings are not configured; see the Baseline page |  |  |

- more: 0

### AD-0922

- id: AD-0922
- title: CIS Server 2022 (DC): Windows Firewall Settings Are Not Configured by Group Policy
- area: PG09
- areas:
  - PG09
- status: fail
- raw: Warning
- label: Not met
- severity: medium
- severityRank: 2
- summary: Baseline comparison of the Windows Firewall settings: 23 assessed, 0 deviating, 23 not configured, 0 compliant.
- cvss: 5.9
- affected: 23
- details:
  - CIS-9.1.1 (L1) Ensure 'Windows Firewall: Domain: Firewall state' is set to 'On (recommended)' Not configured by Group Policy (expected 1)
  - CIS-9.1.2 (L1) Ensure 'Windows Firewall: Domain: Inbound connections' is set to 'Block (default)' Not configured by Group Policy (expected 1)
  - CIS-9.1.3 (L1) Ensure 'Windows Firewall: Domain: Settings: Display a notification' is set to 'No' Not configured by Group Policy (expected 1)
  - CIS-9.1.4 (L1) Ensure 'Windows Firewall: Domain: Logging: Name' is configured Not configured by Group Policy (expected any non-empty value)
  - CIS-9.1.5 (L1) Ensure 'Windows Firewall: Domain: Logging: Size limit (KB)' is set to '16,384 KB or greater' Not configured by Group Policy (expected at least 16384)
  - CIS-9.1.6 (L1) Ensure 'Windows Firewall: Domain: Logging: Log dropped packets' is set to 'Yes' Not configured by Group Policy (expected 1)
  - CIS-9.1.7 (L1) Ensure 'Windows Firewall: Domain: Logging: Log successful connections' is set to 'Yes' Not configured by Group Policy (expected 1)
  - CIS-9.2.1 (L1) Ensure 'Windows Firewall: Private: Firewall state' is set to 'On (recommended)' Not configured by Group Policy (expected 1)
  - CIS-9.2.2 (L1) Ensure 'Windows Firewall: Private: Inbound connections' is set to 'Block (default)' Not configured by Group Policy (expected 1)
  - CIS-9.2.3 (L1) Ensure 'Windows Firewall: Private: Settings: Display a notification' is set to 'No' Not configured by Group Policy (expected 1)
  - CIS-9.2.4 (L1) Ensure 'Windows Firewall: Private: Logging: Name' is configured Not configured by Group Policy (expected any non-empty value)
  - CIS-9.2.5 (L1) Ensure 'Windows Firewall: Private: Logging: Size limit (KB)' is set to '16,384 KB or greater' Not configured by Group Policy (expected at least 16384)
  - CIS-9.2.6 (L1) Ensure 'Windows Firewall: Private: Logging: Log dropped packets' is set to 'Yes' Not configured by Group Policy (expected 1)
  - CIS-9.2.7 (L1) Ensure 'Windows Firewall: Private: Logging: Log successful connections' is set to 'Yes' Not configured by Group Policy (expected 1)
  - CIS-9.3.1 (L1) Ensure 'Windows Firewall: Public: Firewall state' is set to 'On (recommended)' Not configured by Group Policy (expected 1)
  - ... and 8 more settings are not configured; see the Baseline page
- moreDetails: 0
- risk: The CIS Benchmark describes recognised hardening requirements. Level 1 (L1) covers the basic protection, Level 2 (L2) goes further and partly costs functionality (rated as a warning). Gaps on domain controllers affect Tier 0. Without central settings, firewall rules can be loosened locally. This makes lateral movement easier.
- mitigation: Turn the firewall on for the domain, private and public profile, block inbound connections by default, and enable logging with a log size of at least 16 MB for dropped packets and successful connections. Create explicit rules for the services the controller provides.
- remediation: Review the listed Windows Firewall settings in the Default Domain Policy and the Default Domain Controllers Policy (or a dedicated hardening GPO linked to the Domain Controllers OU) and align them with the CIS Microsoft Windows Server 2022 Benchmark v5.1.0. Test the change on a pilot system first: several settings change the behaviour of legacy clients and applications.
- collectionNote:
  > The expected values come from the CIS Microsoft Windows Server 2022 Benchmark v5.1.0; recommendations of profile Level 2 (L2) trade some functionality for defense in depth and are rated as warnings, Level 1 (L1) deviations of high impact as failures. The assessment reads the configured Group Policy from SYSVOL and works out the value that wins for the domain controllers; it cannot see local policy, WMI filters, security filtering or the live registry. "Not configured" means that no GPO sets the value, which leaves the Windows default in place. The complete list with expected and actual values is on the Baseline page of the report.
  > Source: CIS Microsoft Windows Server 2022 Benchmark v5.1.0.
- references:
  - https://www.cisecurity.org/benchmark/microsoft_windows_server
- mitre:
  - T1562.001
  - T1484.001
- category: Group Policy
- postureWeight: 5.9

#### table

| ID | Setting | Expected | Found |
| --- | --- | --- | --- |
| CIS-9.1.1 | (L1) Ensure 'Windows Firewall: Domain: Firewall state' is set to 'On (recommended)' | 1 | Not configured by Group Policy |
| CIS-9.1.2 | (L1) Ensure 'Windows Firewall: Domain: Inbound connections' is set to 'Block (default)' | 1 | Not configured by Group Policy |
| CIS-9.1.3 | (L1) Ensure 'Windows Firewall: Domain: Settings: Display a notification' is set to 'No' | 1 | Not configured by Group Policy |
| CIS-9.1.4 | (L1) Ensure 'Windows Firewall: Domain: Logging: Name' is configured | any non-empty value | Not configured by Group Policy |
| CIS-9.1.5 | (L1) Ensure 'Windows Firewall: Domain: Logging: Size limit (KB)' is set to '16,384 KB or greater' | at least 16384 | Not configured by Group Policy |
| CIS-9.1.6 | (L1) Ensure 'Windows Firewall: Domain: Logging: Log dropped packets' is set to 'Yes' | 1 | Not configured by Group Policy |
| CIS-9.1.7 | (L1) Ensure 'Windows Firewall: Domain: Logging: Log successful connections' is set to 'Yes' | 1 | Not configured by Group Policy |
| CIS-9.2.1 | (L1) Ensure 'Windows Firewall: Private: Firewall state' is set to 'On (recommended)' | 1 | Not configured by Group Policy |
| CIS-9.2.2 | (L1) Ensure 'Windows Firewall: Private: Inbound connections' is set to 'Block (default)' | 1 | Not configured by Group Policy |
| CIS-9.2.3 | (L1) Ensure 'Windows Firewall: Private: Settings: Display a notification' is set to 'No' | 1 | Not configured by Group Policy |
| CIS-9.2.4 | (L1) Ensure 'Windows Firewall: Private: Logging: Name' is configured | any non-empty value | Not configured by Group Policy |
| CIS-9.2.5 | (L1) Ensure 'Windows Firewall: Private: Logging: Size limit (KB)' is set to '16,384 KB or greater' | at least 16384 | Not configured by Group Policy |
| CIS-9.2.6 | (L1) Ensure 'Windows Firewall: Private: Logging: Log dropped packets' is set to 'Yes' | 1 | Not configured by Group Policy |
| CIS-9.2.7 | (L1) Ensure 'Windows Firewall: Private: Logging: Log successful connections' is set to 'Yes' | 1 | Not configured by Group Policy |
| CIS-9.3.1 | (L1) Ensure 'Windows Firewall: Public: Firewall state' is set to 'On (recommended)' | 1 | Not configured by Group Policy |
|  | ... and 8 more settings are not configured; see the Baseline page |  |  |

- more: 0

### AD-0923

- id: AD-0923
- title: CIS Server 2022 (DC): Remote Access, PowerShell and Event Log Settings Deviate
- area: PG09
- areas:
  - PG09
- status: fail
- raw: Warning
- label: Not met
- severity: medium
- severityRank: 2
- summary: Baseline comparison of the remote access and logging settings: 38 assessed, 1 deviating, 25 not configured, 12 compliant.
- cvss: 5.9
- affected: 26
- details:
  - CIS-18.10.90.2.2 (L2) Ensure 'Allow remote server management through WinRM' is set to 'Disabled' Expected 0, found 1 via GPO 'Default Domain Policy' (DC=lab)
  - CIS-18.10.57.2.2 (L1) Ensure 'Do not allow passwords to be saved' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CIS-18.10.57.3.10.1 (L1) Ensure 'Set time limit for active but idle Remote Desktop Services sessions' is set to 'Enabled: 15 minutes or less, but not Never (0)' Not configured by Group Policy (expected 1 to 900000)
  - CIS-18.10.57.3.11.1 (L1) Ensure 'Do not delete temp folders upon exit' is set to 'Disabled' Not configured by Group Policy (expected 1)
  - CIS-18.10.57.3.11.2 (L1) Ensure 'Do not use temporary folders per session' is set to 'Disabled' Not configured by Group Policy (expected 1)
  - CIS-18.10.57.3.2.1 (L2) Ensure 'Restrict Remote Desktop Services users to a single Remote Desktop Services session' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CIS-18.10.57.3.3.1 (L2) Ensure 'Allow UI Automation redirection' is set to 'Disabled' Not configured by Group Policy (expected 0)
  - CIS-18.10.57.3.3.2 (L2) Ensure 'Do not allow COM port redirection' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CIS-18.10.57.3.3.3 (L1) Ensure 'Do not allow drive redirection' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CIS-18.10.57.3.3.4 (L2) Ensure 'Do not allow location redirection' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CIS-18.10.57.3.3.5 (L2) Ensure 'Do not allow LPT port redirection' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CIS-18.10.57.3.3.6 (L2) Ensure 'Do not allow supported Plug and Play device redirection' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CIS-18.10.57.3.3.7 (L2) Ensure 'Do not allow WebAuthn redirection' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CIS-18.10.90.1.3 (L1) Ensure 'Disallow Digest authentication' is set to 'Enabled' Not configured by Group Policy (expected 0)
  - CIS-18.10.90.2.4 (L1) Ensure 'Disallow WinRM from storing RunAs credentials' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CIS-18.10.91.1 (L2) Ensure 'Allow Remote Shell Access' is set to 'Disabled' Not configured by Group Policy (expected 0)
  - ... and 10 more settings are not configured; see the Baseline page
- moreDetails: 0
- risk: The CIS Benchmark describes recognised hardening requirements. Level 1 (L1) covers the basic protection, Level 2 (L2) goes further and partly costs functionality (rated as a warning). Gaps on domain controllers affect Tier 0. Insecure remote settings and missing logging make remote access by attackers easier and harder to detect.
- mitigation: Require network level authentication and high encryption for Remote Desktop, disable WinRM basic authentication and unencrypted traffic, enable PowerShell script block and transcription logging, and size the event logs to at least 32 MB (Security 196 MB).
- remediation: Review the listed remote access and logging settings in the Default Domain Policy and the Default Domain Controllers Policy (or a dedicated hardening GPO linked to the Domain Controllers OU) and align them with the CIS Microsoft Windows Server 2022 Benchmark v5.1.0. Test the change on a pilot system first: several settings change the behaviour of legacy clients and applications.
- collectionNote:
  > The expected values come from the CIS Microsoft Windows Server 2022 Benchmark v5.1.0; recommendations of profile Level 2 (L2) trade some functionality for defense in depth and are rated as warnings, Level 1 (L1) deviations of high impact as failures. The assessment reads the configured Group Policy from SYSVOL and works out the value that wins for the domain controllers; it cannot see local policy, WMI filters, security filtering or the live registry. "Not configured" means that no GPO sets the value, which leaves the Windows default in place. The complete list with expected and actual values is on the Baseline page of the report.
  > Source: CIS Microsoft Windows Server 2022 Benchmark v5.1.0.
- references:
  - https://www.cisecurity.org/benchmark/microsoft_windows_server
- mitre:
  - T1562.001
  - T1484.001
- category: Group Policy
- postureWeight: 5.9

#### table

| ID | Setting | Expected | Found |
| --- | --- | --- | --- |
| CIS-18.10.90.2.2 | (L2) Ensure 'Allow remote server management through WinRM' is set to 'Disabled' | 0 | 1 via GPO 'Default Domain Policy' (DC=lab) |
| CIS-18.10.57.2.2 | (L1) Ensure 'Do not allow passwords to be saved' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CIS-18.10.57.3.10.1 | (L1) Ensure 'Set time limit for active but idle Remote Desktop Services sessions' is set to 'Enabled: 15 minutes or less, but not Never (0)' | 1 to 900000 | Not configured by Group Policy |
| CIS-18.10.57.3.11.1 | (L1) Ensure 'Do not delete temp folders upon exit' is set to 'Disabled' | 1 | Not configured by Group Policy |
| CIS-18.10.57.3.11.2 | (L1) Ensure 'Do not use temporary folders per session' is set to 'Disabled' | 1 | Not configured by Group Policy |
| CIS-18.10.57.3.2.1 | (L2) Ensure 'Restrict Remote Desktop Services users to a single Remote Desktop Services session' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CIS-18.10.57.3.3.1 | (L2) Ensure 'Allow UI Automation redirection' is set to 'Disabled' | 0 | Not configured by Group Policy |
| CIS-18.10.57.3.3.2 | (L2) Ensure 'Do not allow COM port redirection' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CIS-18.10.57.3.3.3 | (L1) Ensure 'Do not allow drive redirection' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CIS-18.10.57.3.3.4 | (L2) Ensure 'Do not allow location redirection' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CIS-18.10.57.3.3.5 | (L2) Ensure 'Do not allow LPT port redirection' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CIS-18.10.57.3.3.6 | (L2) Ensure 'Do not allow supported Plug and Play device redirection' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CIS-18.10.57.3.3.7 | (L2) Ensure 'Do not allow WebAuthn redirection' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CIS-18.10.90.1.3 | (L1) Ensure 'Disallow Digest authentication' is set to 'Enabled' | 0 | Not configured by Group Policy |
| CIS-18.10.90.2.4 | (L1) Ensure 'Disallow WinRM from storing RunAs credentials' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CIS-18.10.91.1 | (L2) Ensure 'Allow Remote Shell Access' is set to 'Disabled' | 0 | Not configured by Group Policy |
|  | ... and 10 more settings are not configured; see the Baseline page |  |  |

- more: 0

### AD-0926

- id: AD-0926
- title: CIS Server 2022 (DC): Account Policy and Security Options Deviate
- area: PG09
- areas:
  - PG09
- status: fail
- raw: Warning
- label: Not met
- severity: medium
- severityRank: 2
- summary: Baseline comparison of the account policy and security option settings: 12 assessed, 1 deviating, 7 not configured, 4 compliant.
- cvss: 5.9
- affected: 8
- details:
  - CIS-1.2.2 (L1) Ensure 'Account lockout threshold' is set to '5 or fewer invalid logon attempt(s), but not 0' Expected 1 to 5, found 10 via GPO 'Default Domain Policy' (DC=lab) (the Microsoft baseline expects 1 to 10 here; the two baselines cannot both be met)
  - CIS-2.3.10.1 (L1) Ensure 'Network access: Allow anonymous SID/Name translation' is set to 'Disabled' Not configured by Group Policy (expected 0)
  - CIS-1.1.2 (L1) Ensure 'Maximum password age' is set to '365 or fewer days, but not 0' Not configured by Group Policy (expected 1 to 365)
  - CIS-1.1.3 (L1) Ensure 'Minimum password age' is set to '1 or more day(s)' Not configured by Group Policy (expected at least 1)
  - CIS-1.2.1 (L1) Ensure 'Account lockout duration' is set to '15 or more minute(s)' Not configured by Group Policy (expected at least 15)
  - CIS-1.2.4 (L1) Ensure 'Reset account lockout counter after' is set to '15 or more minute(s)' Not configured by Group Policy (expected at least 15)
  - CIS-2.3.1.3 (L1) Configure 'Accounts: Rename administrator account' Not configured by Group Policy (expected not Administrator)
  - CIS-2.3.1.4 (L1) Configure 'Accounts: Rename guest account' Not configured by Group Policy (expected not Guest)
- moreDetails: 0
- risk: The CIS Benchmark describes recognised hardening requirements. Level 1 (L1) covers the basic protection, Level 2 (L2) goes further and partly costs functionality (rated as a warning). Gaps on domain controllers affect Tier 0. Weak password and lockout settings make password spraying and account takeover easier.
- mitigation: Set the CIS values in the Default Domain Policy: 24 passwords of history, a maximum age of at most 365 days, a minimum length of 14, complexity on, a lockout threshold of 5 or fewer attempts with a duration and reset of 15 minutes, and reversible encryption off. Use fine-grained password policies for accounts that need more.
- remediation:
  > Review the listed account policy and security option settings in the Default Domain Policy and the Default Domain Controllers Policy (or a dedicated hardening GPO linked to the Domain Controllers OU) and align them with the CIS Microsoft Windows Server 2022 Benchmark v5.1.0. Test the change on a pilot system first: several settings change the behaviour of legacy clients and applications.
  > See also AD-0624 (account policy and security options against the Microsoft baseline), AD-0202 (account lockout policy of the domain), AD-0201 (password policy of the domain).
- collectionNote:
  > The expected values come from the CIS Microsoft Windows Server 2022 Benchmark v5.1.0; recommendations of profile Level 2 (L2) trade some functionality for defense in depth and are rated as warnings, Level 1 (L1) deviations of high impact as failures. The assessment reads the configured Group Policy from SYSVOL and works out the value that wins for the domain controllers; it cannot see local policy, WMI filters, security filtering or the live registry. "Not configured" means that no GPO sets the value, which leaves the Windows default in place. The complete list with expected and actual values is on the Baseline page of the report.
  > Source: CIS Microsoft Windows Server 2022 Benchmark v5.1.0.
- references:
  - https://www.cisecurity.org/benchmark/microsoft_windows_server
- mitre:
  - T1562.001
  - T1484.001
- category: Group Policy
- postureWeight: 5.9

#### table

| ID | Setting | Expected | Found |
| --- | --- | --- | --- |
| CIS-1.2.2 | (L1) Ensure 'Account lockout threshold' is set to '5 or fewer invalid logon attempt(s), but not 0' | 1 to 5 | 10 via GPO 'Default Domain Policy' (DC=lab) (the Microsoft baseline expects 1 to 10 here; the two baselines cannot both be met) |
| CIS-2.3.10.1 | (L1) Ensure 'Network access: Allow anonymous SID/Name translation' is set to 'Disabled' | 0 | Not configured by Group Policy |
| CIS-1.1.2 | (L1) Ensure 'Maximum password age' is set to '365 or fewer days, but not 0' | 1 to 365 | Not configured by Group Policy |
| CIS-1.1.3 | (L1) Ensure 'Minimum password age' is set to '1 or more day(s)' | at least 1 | Not configured by Group Policy |
| CIS-1.2.1 | (L1) Ensure 'Account lockout duration' is set to '15 or more minute(s)' | at least 15 | Not configured by Group Policy |
| CIS-1.2.4 | (L1) Ensure 'Reset account lockout counter after' is set to '15 or more minute(s)' | at least 15 | Not configured by Group Policy |
| CIS-2.3.1.3 | (L1) Configure 'Accounts: Rename administrator account' | not Administrator | Not configured by Group Policy |
| CIS-2.3.1.4 | (L1) Configure 'Accounts: Rename guest account' | not Guest | Not configured by Group Policy |

- more: 0

### AD-0927

- id: AD-0927
- title: CIS Server 2022 (DC): User Rights Assignment Is Not Configured by Group Policy
- area: PG09
- areas:
  - PG09
- status: fail
- raw: Warning
- label: Not met
- severity: medium
- severityRank: 2
- summary: Baseline comparison of the user rights: 39 assessed, 0 deviating, 39 not configured, 0 compliant.
- cvss: 5.9
- affected: 39
- details:
  - CIS-2.2.11 (L1) Ensure 'Back up files and directories' is set to 'Administrators' Not configured by Group Policy (expected Administrators)
  - CIS-2.2.14 (L1) Ensure 'Create a token object' is set to 'No One' Not configured by Group Policy (expected no accounts)
  - CIS-2.2.19 (L1) Ensure 'Debug programs' is set to 'Administrators' Not configured by Group Policy (expected Administrators)
  - CIS-2.2.2 (L1) Ensure 'Access this computer from the network' is set to 'Administrators, Authenticated Users, ENTERPRISE DOMAIN CONTROLLERS' (DC only) Not configured by Group Policy (expected Administrators, S-1-5-11, S-1-5-9)
  - CIS-2.2.27 (L1) Ensure 'Enable computer and user accounts to be trusted for delegation' is set to 'Administrators' (DC only) Not configured by Group Policy (expected Administrators)
  - CIS-2.2.31 (L1) Ensure 'Impersonate a client after authentication' is set to 'Administrators, LOCAL SERVICE, NETWORK SERVICE, SERVICE' (DC only) Not configured by Group Policy (expected Administrators, S-1-5-19, S-1-5-20, S-1-5-6)
  - CIS-2.2.34 (L1) Ensure 'Load and unload device drivers' is set to 'Administrators' Not configured by Group Policy (expected Administrators)
  - CIS-2.2.4 (L1) Ensure 'Act as part of the operating system' is set to 'No One' Not configured by Group Policy (expected no accounts)
  - CIS-2.2.44 (L1) Ensure 'Replace a process level token' is set to 'LOCAL SERVICE, NETWORK SERVICE' Not configured by Group Policy (expected S-1-5-19, S-1-5-20)
  - CIS-2.2.45 (L1) Ensure 'Restore files and directories' is set to 'Administrators' Not configured by Group Policy (expected Administrators)
  - CIS-2.2.48 (L1) Ensure 'Take ownership of files or other objects' is set to 'Administrators' Not configured by Group Policy (expected Administrators)
  - CIS-2.2.9 (L1) Ensure 'Allow log on through Remote Desktop Services' is set to 'Administrators' (DC only) Not configured by Group Policy (expected Administrators)
  - CIS-2.2.1 (L1) Ensure 'Access Credential Manager as a trusted caller' is set to 'No One' Not configured by Group Policy (expected no accounts)
  - CIS-2.2.12 (L1) Ensure 'Change the system time' is set to 'Administrators, LOCAL SERVICE' Not configured by Group Policy (expected Administrators, S-1-5-19)
  - CIS-2.2.13 (L1) Ensure 'Create a pagefile' is set to 'Administrators' Not configured by Group Policy (expected Administrators)
  - ... and 24 more settings are not configured; see the Baseline page
- moreDetails: 0
- risk: The CIS Benchmark describes recognised hardening requirements. Level 1 (L1) covers the basic protection, Level 2 (L2) goes further and partly costs functionality (rated as a warning). Gaps on domain controllers affect Tier 0. Rights that are too broad (for example loading drivers, backing up files, logging on locally) allow privilege escalation up to the takeover of systems.
- mitigation: Remove the unexpected accounts from the user rights in the Default Domain Controllers Policy. Keep debug, backup, restore, driver and take-ownership rights with Administrators only, and keep operator groups off interactive and Remote Desktop logon.
- remediation:
  > Review the listed user rights in the Default Domain Policy and the Default Domain Controllers Policy (or a dedicated hardening GPO linked to the Domain Controllers OU) and align them with the CIS Microsoft Windows Server 2022 Benchmark v5.1.0. Test the change on a pilot system first: several settings change the behaviour of legacy clients and applications.
  > See also AD-0625 (user rights assignment against the Microsoft baseline).
- collectionNote:
  > The expected values come from the CIS Microsoft Windows Server 2022 Benchmark v5.1.0; recommendations of profile Level 2 (L2) trade some functionality for defense in depth and are rated as warnings, Level 1 (L1) deviations of high impact as failures. The assessment reads the configured Group Policy from SYSVOL and works out the value that wins for the domain controllers; it cannot see local policy, WMI filters, security filtering or the live registry. "Not configured" means that no GPO sets the value, which leaves the Windows default in place. The complete list with expected and actual values is on the Baseline page of the report.
  > Source: CIS Microsoft Windows Server 2022 Benchmark v5.1.0.
- references:
  - https://www.cisecurity.org/benchmark/microsoft_windows_server
- mitre:
  - T1562.001
  - T1484.001
- category: Group Policy
- postureWeight: 5.9

#### table

| ID | Setting | Expected | Found |
| --- | --- | --- | --- |
| CIS-2.2.11 | (L1) Ensure 'Back up files and directories' is set to 'Administrators' | Administrators | Not configured by Group Policy |
| CIS-2.2.14 | (L1) Ensure 'Create a token object' is set to 'No One' | no accounts | Not configured by Group Policy |
| CIS-2.2.19 | (L1) Ensure 'Debug programs' is set to 'Administrators' | Administrators | Not configured by Group Policy |
| CIS-2.2.2 | (L1) Ensure 'Access this computer from the network' is set to 'Administrators, Authenticated Users, ENTERPRISE DOMAIN CONTROLLERS' (DC only) | Administrators, S-1-5-11, S-1-5-9 | Not configured by Group Policy |
| CIS-2.2.27 | (L1) Ensure 'Enable computer and user accounts to be trusted for delegation' is set to 'Administrators' (DC only) | Administrators | Not configured by Group Policy |
| CIS-2.2.31 | (L1) Ensure 'Impersonate a client after authentication' is set to 'Administrators, LOCAL SERVICE, NETWORK SERVICE, SERVICE' (DC only) | Administrators, S-1-5-19, S-1-5-20, S-1-5-6 | Not configured by Group Policy |
| CIS-2.2.34 | (L1) Ensure 'Load and unload device drivers' is set to 'Administrators' | Administrators | Not configured by Group Policy |
| CIS-2.2.4 | (L1) Ensure 'Act as part of the operating system' is set to 'No One' | no accounts | Not configured by Group Policy |
| CIS-2.2.44 | (L1) Ensure 'Replace a process level token' is set to 'LOCAL SERVICE, NETWORK SERVICE' | S-1-5-19, S-1-5-20 | Not configured by Group Policy |
| CIS-2.2.45 | (L1) Ensure 'Restore files and directories' is set to 'Administrators' | Administrators | Not configured by Group Policy |
| CIS-2.2.48 | (L1) Ensure 'Take ownership of files or other objects' is set to 'Administrators' | Administrators | Not configured by Group Policy |
| CIS-2.2.9 | (L1) Ensure 'Allow log on through Remote Desktop Services' is set to 'Administrators' (DC only) | Administrators | Not configured by Group Policy |
| CIS-2.2.1 | (L1) Ensure 'Access Credential Manager as a trusted caller' is set to 'No One' | no accounts | Not configured by Group Policy |
| CIS-2.2.12 | (L1) Ensure 'Change the system time' is set to 'Administrators, LOCAL SERVICE' | Administrators, S-1-5-19 | Not configured by Group Policy |
| CIS-2.2.13 | (L1) Ensure 'Create a pagefile' is set to 'Administrators' | Administrators | Not configured by Group Policy |
|  | ... and 24 more settings are not configured; see the Baseline page |  |  |

- more: 0

### AD-0928

- id: AD-0928
- title: CIS Server 2022 (DC): Advanced Audit Policy Is Not Configured by Group Policy
- area: PG09
- areas:
  - PG09
- status: fail
- raw: Warning
- label: Not met
- severity: medium
- severityRank: 2
- summary: Baseline comparison of the audit subcategories: 34 assessed, 0 deviating, 24 not configured, 10 compliant.
- cvss: 5.9
- affected: 24
- details:
  - CIS-17.2.1 (L1) Ensure 'Audit Application Group Management' is set to 'Success and Failure' Not configured by Group Policy (expected success and failure)
  - CIS-17.2.3 (L1) Ensure 'Audit Distribution Group Management' is set to include 'Success' (DC only) Not configured by Group Policy (expected success)
  - CIS-17.2.4 (L1) Ensure 'Audit Other Account Management Events' is set to include 'Success' (DC only) Not configured by Group Policy (expected success)
  - CIS-17.3.1 (L1) Ensure 'Audit PNP Activity' is set to include 'Success' Not configured by Group Policy (expected success)
  - CIS-17.4.1 (L1) Ensure 'Audit Directory Service Access' is set to include 'Failure' (DC only) Not configured by Group Policy (expected failure)
  - CIS-17.5.1 (L1) Ensure 'Audit Account Lockout' is set to include 'Failure' Not configured by Group Policy (expected failure)
  - CIS-17.5.2 (L1) Ensure 'Audit Group Membership' is set to include 'Success' Not configured by Group Policy (expected success)
  - CIS-17.5.3 (L1) Ensure 'Audit Logoff' is set to include 'Success' Not configured by Group Policy (expected success)
  - CIS-17.5.5 (L1) Ensure 'Audit Other Logon/Logoff Events' is set to 'Success and Failure' Not configured by Group Policy (expected success and failure)
  - CIS-17.5.6 (L1) Ensure 'Audit Special Logon' is set to include 'Success' Not configured by Group Policy (expected success)
  - CIS-17.6.1 (L1) Ensure 'Audit Detailed File Share' is set to include 'Failure' Not configured by Group Policy (expected failure)
  - CIS-17.6.2 (L1) Ensure 'Audit File Share' is set to 'Success and Failure' Not configured by Group Policy (expected success and failure)
  - CIS-17.6.3 (L1) Ensure 'Audit Other Object Access Events' is set to 'Success and Failure' Not configured by Group Policy (expected success and failure)
  - CIS-17.6.4 (L1) Ensure 'Audit Removable Storage' is set to 'Success and Failure' Not configured by Group Policy (expected success and failure)
  - CIS-17.7.2 (L1) Ensure 'Audit Authentication Policy Change' is set to include 'Success' Not configured by Group Policy (expected success)
  - ... and 9 more settings are not configured; see the Baseline page
- moreDetails: 0
- risk: The CIS Benchmark describes recognised hardening requirements. Level 1 (L1) covers the basic protection, Level 2 (L2) goes further and partly costs functionality (rated as a warning). Gaps on domain controllers affect Tier 0. Missing audit subcategories mean that attacks are not logged and not detected.
- mitigation: Configure the subcategories of the benchmark in the Default Domain Controllers Policy, enable Force audit policy subcategory settings, size the Security log for the volume and forward the events to a central collector.
- remediation:
  > Review the listed audit subcategories in the Default Domain Policy and the Default Domain Controllers Policy (or a dedicated hardening GPO linked to the Domain Controllers OU) and align them with the CIS Microsoft Windows Server 2022 Benchmark v5.1.0. Test the change on a pilot system first: several settings change the behaviour of legacy clients and applications.
  > See also AD-0626 (advanced audit policy against the Microsoft baseline).
- collectionNote:
  > The expected values come from the CIS Microsoft Windows Server 2022 Benchmark v5.1.0; recommendations of profile Level 2 (L2) trade some functionality for defense in depth and are rated as warnings, Level 1 (L1) deviations of high impact as failures. The assessment reads the configured Group Policy from SYSVOL and works out the value that wins for the domain controllers; it cannot see local policy, WMI filters, security filtering or the live registry. "Not configured" means that no GPO sets the value, which leaves the Windows default in place. The complete list with expected and actual values is on the Baseline page of the report.
  > Source: CIS Microsoft Windows Server 2022 Benchmark v5.1.0.
- references:
  - https://www.cisecurity.org/benchmark/microsoft_windows_server
- mitre:
  - T1562.001
  - T1484.001
- category: Group Policy
- postureWeight: 5.9

#### table

| ID | Setting | Expected | Found |
| --- | --- | --- | --- |
| CIS-17.2.1 | (L1) Ensure 'Audit Application Group Management' is set to 'Success and Failure' | success and failure | Not configured by Group Policy |
| CIS-17.2.3 | (L1) Ensure 'Audit Distribution Group Management' is set to include 'Success' (DC only) | success | Not configured by Group Policy |
| CIS-17.2.4 | (L1) Ensure 'Audit Other Account Management Events' is set to include 'Success' (DC only) | success | Not configured by Group Policy |
| CIS-17.3.1 | (L1) Ensure 'Audit PNP Activity' is set to include 'Success' | success | Not configured by Group Policy |
| CIS-17.4.1 | (L1) Ensure 'Audit Directory Service Access' is set to include 'Failure' (DC only) | failure | Not configured by Group Policy |
| CIS-17.5.1 | (L1) Ensure 'Audit Account Lockout' is set to include 'Failure' | failure | Not configured by Group Policy |
| CIS-17.5.2 | (L1) Ensure 'Audit Group Membership' is set to include 'Success' | success | Not configured by Group Policy |
| CIS-17.5.3 | (L1) Ensure 'Audit Logoff' is set to include 'Success' | success | Not configured by Group Policy |
| CIS-17.5.5 | (L1) Ensure 'Audit Other Logon/Logoff Events' is set to 'Success and Failure' | success and failure | Not configured by Group Policy |
| CIS-17.5.6 | (L1) Ensure 'Audit Special Logon' is set to include 'Success' | success | Not configured by Group Policy |
| CIS-17.6.1 | (L1) Ensure 'Audit Detailed File Share' is set to include 'Failure' | failure | Not configured by Group Policy |
| CIS-17.6.2 | (L1) Ensure 'Audit File Share' is set to 'Success and Failure' | success and failure | Not configured by Group Policy |
| CIS-17.6.3 | (L1) Ensure 'Audit Other Object Access Events' is set to 'Success and Failure' | success and failure | Not configured by Group Policy |
| CIS-17.6.4 | (L1) Ensure 'Audit Removable Storage' is set to 'Success and Failure' | success and failure | Not configured by Group Policy |
| CIS-17.7.2 | (L1) Ensure 'Audit Authentication Policy Change' is set to include 'Success' | success | Not configured by Group Policy |
|  | ... and 9 more settings are not configured; see the Baseline page |  |  |

- more: 0

### AD-0929

- id: AD-0929
- title: CIS Windows 11: Authentication, Credential and Protocol Settings Are Not Configured by Group Policy
- area: PG09
- areas:
  - PG09
- status: fail
- raw: Warning
- label: Not met
- severity: medium
- severityRank: 2
- summary: Baseline comparison of the authentication and protocol settings: 111 assessed, 0 deviating, 83 not configured, 28 compliant.
- cvss: 5.4
- affected: 83
- details:
  - CISW11-18.10.15.1 (L1) Ensure 'Do not display the password reveal button' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CISW11-18.10.15.3 (L1) Ensure 'Prevent the use of security questions for local accounts' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CISW11-18.10.6.1 (L1) Ensure 'Allow Microsoft accounts to be optional' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CISW11-18.10.6.2 (L2) Ensure 'Block launching Universal Windows apps with Windows Runtime API access from hosted content.' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CISW11-18.10.77.2.1 (L1) Ensure 'Configure Windows Defender SmartScreen' is set to 'Enabled: Warn and prevent bypass' Not configured by Group Policy (expected 1)
  - CISW11-18.10.77.2.1-2 (L1) Ensure 'Configure Windows Defender SmartScreen' is set to 'Enabled: Warn and prevent bypass' Not configured by Group Policy (expected Block)
  - CISW11-18.10.83.1 (L1) Ensure 'Configure the transmission of the user's password in the content of MPR notifications sent by winlogon.' is set to 'Disabled' Not configured by Group Policy (expected 0)
  - CISW11-18.10.83.2 (L1) Ensure 'Sign-in and lock last interactive user automatically after a restart' is set to 'Disabled' Not configured by Group Policy (expected 1)
  - CISW11-18.4.2 (L1) Ensure 'Configure SMB v1 client driver' is set to 'Enabled: Disable driver (recommended)' Not configured by Group Policy (expected 4)
  - CISW11-18.4.3 (L1) Ensure 'Configure SMB v1 server' is set to 'Disabled' Not configured by Group Policy (expected 0)
  - CISW11-18.6.5.1 (L2) Ensure 'Enable Font Providers' is set to 'Disabled' Not configured by Group Policy (expected 0)
  - CISW11-18.6.8.1 (L1) Ensure 'Audit insecure guest logon' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CISW11-18.6.8.2 (L1) Ensure 'Audit server does not support encryption' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CISW11-18.6.8.3 (L1) Ensure 'Audit server does not support signing' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CISW11-18.6.8.4 (L1) Ensure 'Enable insecure guest logons' is set to 'Disabled' Not configured by Group Policy (expected 0)
  - ... and 68 more settings are not configured; see the Baseline page
- moreDetails: 0
- risk: The CIS Benchmark for Windows 11 hardens workstations. Gaps on clients are a typical entry point and a starting point for lateral movement (Tier 2). Weak settings for NTLM, SMB and LDAP signing, WDigest and LSA protection make it easier to intercept, relay and extract credentials.
- mitigation: Apply the listed values in a hardening GPO linked to the OUs of the Windows 11 computers, starting with the items of High impact (NTLM level, SMB signing, WDigest, LSA protection, UAC). Pilot on a small group, watch for legacy applications that depend on NTLM or SMB without signing, then roll out.
- remediation: Review the listed authentication and protocol settings in a hardening GPO linked to the OUs of the Windows 11 computers (or to the domain) and align them with the CIS Microsoft Windows 11 Enterprise Benchmark v5.1.1. Test the change on a pilot system first: several settings change the behaviour of legacy clients and applications.
- collectionNote:
  > The expected values come from the CIS Microsoft Windows 11 Enterprise Benchmark v5.1.1; recommendations of profile Level 2 (L2) trade some functionality for defense in depth and are rated as warnings, Level 1 (L1) deviations of high impact as failures. The assessment reads the configured Group Policy from SYSVOL and works out the value that wins for the Windows 11 computers; it cannot see local policy, WMI filters, security filtering or the live registry. "Not configured" means that no GPO sets the value, which leaves the Windows default in place. The complete list with expected and actual values is on the Baseline page of the report.
  > Source: CIS Microsoft Windows 11 Enterprise Benchmark v5.1.1.
- references:
  - https://www.cisecurity.org/benchmark/microsoft_windows_desktop
- mitre:
  - T1562.001
  - T1484.001
- category: Group Policy
- postureWeight: 5.4

#### table

| ID | Setting | Expected | Found |
| --- | --- | --- | --- |
| CISW11-18.10.15.1 | (L1) Ensure 'Do not display the password reveal button' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CISW11-18.10.15.3 | (L1) Ensure 'Prevent the use of security questions for local accounts' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CISW11-18.10.6.1 | (L1) Ensure 'Allow Microsoft accounts to be optional' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CISW11-18.10.6.2 | (L2) Ensure 'Block launching Universal Windows apps with Windows Runtime API access from hosted content.' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CISW11-18.10.77.2.1 | (L1) Ensure 'Configure Windows Defender SmartScreen' is set to 'Enabled: Warn and prevent bypass' | 1 | Not configured by Group Policy |
| CISW11-18.10.77.2.1-2 | (L1) Ensure 'Configure Windows Defender SmartScreen' is set to 'Enabled: Warn and prevent bypass' | Block | Not configured by Group Policy |
| CISW11-18.10.83.1 | (L1) Ensure 'Configure the transmission of the user's password in the content of MPR notifications sent by winlogon.' is set to 'Disabled' | 0 | Not configured by Group Policy |
| CISW11-18.10.83.2 | (L1) Ensure 'Sign-in and lock last interactive user automatically after a restart' is set to 'Disabled' | 1 | Not configured by Group Policy |
| CISW11-18.4.2 | (L1) Ensure 'Configure SMB v1 client driver' is set to 'Enabled: Disable driver (recommended)' | 4 | Not configured by Group Policy |
| CISW11-18.4.3 | (L1) Ensure 'Configure SMB v1 server' is set to 'Disabled' | 0 | Not configured by Group Policy |
| CISW11-18.6.5.1 | (L2) Ensure 'Enable Font Providers' is set to 'Disabled' | 0 | Not configured by Group Policy |
| CISW11-18.6.8.1 | (L1) Ensure 'Audit insecure guest logon' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CISW11-18.6.8.2 | (L1) Ensure 'Audit server does not support encryption' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CISW11-18.6.8.3 | (L1) Ensure 'Audit server does not support signing' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CISW11-18.6.8.4 | (L1) Ensure 'Enable insecure guest logons' is set to 'Disabled' | 0 | Not configured by Group Policy |
|  | ... and 68 more settings are not configured; see the Baseline page |  |  |

- more: 0

### AD-0930

- id: AD-0930
- title: CIS Windows 11: Windows Firewall Settings Are Not Configured by Group Policy
- area: PG09
- areas:
  - PG09
- status: fail
- raw: Warning
- label: Not met
- severity: medium
- severityRank: 2
- summary: Baseline comparison of the Windows Firewall settings: 23 assessed, 0 deviating, 23 not configured, 0 compliant.
- cvss: 5.4
- affected: 23
- details:
  - CISW11-9.1.1 (L1) Ensure 'Windows Firewall: Domain: Firewall state' is set to 'On (recommended)' Not configured by Group Policy (expected 1)
  - CISW11-9.1.2 (L1) Ensure 'Windows Firewall: Domain: Inbound connections' is set to 'Block (default)' Not configured by Group Policy (expected 1)
  - CISW11-9.1.3 (L1) Ensure 'Windows Firewall: Domain: Settings: Display a notification' is set to 'No' Not configured by Group Policy (expected 1)
  - CISW11-9.1.4 (L1) Ensure 'Windows Firewall: Domain: Logging: Name' is configured Not configured by Group Policy (expected any non-empty value)
  - CISW11-9.1.5 (L1) Ensure 'Windows Firewall: Domain: Logging: Size limit (KB)' is set to '16,384 KB or greater' Not configured by Group Policy (expected at least 16384)
  - CISW11-9.1.6 (L1) Ensure 'Windows Firewall: Domain: Logging: Log dropped packets' is set to 'Yes' Not configured by Group Policy (expected 1)
  - CISW11-9.1.7 (L1) Ensure 'Windows Firewall: Domain: Logging: Log successful connections' is set to 'Yes' Not configured by Group Policy (expected 1)
  - CISW11-9.2.1 (L1) Ensure 'Windows Firewall: Private: Firewall state' is set to 'On (recommended)' Not configured by Group Policy (expected 1)
  - CISW11-9.2.2 (L1) Ensure 'Windows Firewall: Private: Inbound connections' is set to 'Block (default)' Not configured by Group Policy (expected 1)
  - CISW11-9.2.3 (L1) Ensure 'Windows Firewall: Private: Settings: Display a notification' is set to 'No' Not configured by Group Policy (expected 1)
  - CISW11-9.2.4 (L1) Ensure 'Windows Firewall: Private: Logging: Name' is configured Not configured by Group Policy (expected any non-empty value)
  - CISW11-9.2.5 (L1) Ensure 'Windows Firewall: Private: Logging: Size limit (KB)' is set to '16,384 KB or greater' Not configured by Group Policy (expected at least 16384)
  - CISW11-9.2.6 (L1) Ensure 'Windows Firewall: Private: Logging: Log dropped packets' is set to 'Yes' Not configured by Group Policy (expected 1)
  - CISW11-9.2.7 (L1) Ensure 'Windows Firewall: Private: Logging: Log successful connections' is set to 'Yes' Not configured by Group Policy (expected 1)
  - CISW11-9.3.1 (L1) Ensure 'Windows Firewall: Public: Firewall state' is set to 'On (recommended)' Not configured by Group Policy (expected 1)
  - ... and 8 more settings are not configured; see the Baseline page
- moreDetails: 0
- risk: The CIS Benchmark for Windows 11 hardens workstations. Gaps on clients are a typical entry point and a starting point for lateral movement (Tier 2). Without central settings, firewall rules can be loosened locally. This makes lateral movement easier.
- mitigation: Turn the firewall on for the domain, private and public profile, block inbound connections by default, and enable logging of dropped packets and successful connections with a log size of at least 16 MB.
- remediation: Review the listed Windows Firewall settings in a hardening GPO linked to the OUs of the Windows 11 computers (or to the domain) and align them with the CIS Microsoft Windows 11 Enterprise Benchmark v5.1.1. Test the change on a pilot system first: several settings change the behaviour of legacy clients and applications.
- collectionNote:
  > The expected values come from the CIS Microsoft Windows 11 Enterprise Benchmark v5.1.1; recommendations of profile Level 2 (L2) trade some functionality for defense in depth and are rated as warnings, Level 1 (L1) deviations of high impact as failures. The assessment reads the configured Group Policy from SYSVOL and works out the value that wins for the Windows 11 computers; it cannot see local policy, WMI filters, security filtering or the live registry. "Not configured" means that no GPO sets the value, which leaves the Windows default in place. The complete list with expected and actual values is on the Baseline page of the report.
  > Source: CIS Microsoft Windows 11 Enterprise Benchmark v5.1.1.
- references:
  - https://www.cisecurity.org/benchmark/microsoft_windows_desktop
- mitre:
  - T1562.001
  - T1484.001
- category: Group Policy
- postureWeight: 5.4

#### table

| ID | Setting | Expected | Found |
| --- | --- | --- | --- |
| CISW11-9.1.1 | (L1) Ensure 'Windows Firewall: Domain: Firewall state' is set to 'On (recommended)' | 1 | Not configured by Group Policy |
| CISW11-9.1.2 | (L1) Ensure 'Windows Firewall: Domain: Inbound connections' is set to 'Block (default)' | 1 | Not configured by Group Policy |
| CISW11-9.1.3 | (L1) Ensure 'Windows Firewall: Domain: Settings: Display a notification' is set to 'No' | 1 | Not configured by Group Policy |
| CISW11-9.1.4 | (L1) Ensure 'Windows Firewall: Domain: Logging: Name' is configured | any non-empty value | Not configured by Group Policy |
| CISW11-9.1.5 | (L1) Ensure 'Windows Firewall: Domain: Logging: Size limit (KB)' is set to '16,384 KB or greater' | at least 16384 | Not configured by Group Policy |
| CISW11-9.1.6 | (L1) Ensure 'Windows Firewall: Domain: Logging: Log dropped packets' is set to 'Yes' | 1 | Not configured by Group Policy |
| CISW11-9.1.7 | (L1) Ensure 'Windows Firewall: Domain: Logging: Log successful connections' is set to 'Yes' | 1 | Not configured by Group Policy |
| CISW11-9.2.1 | (L1) Ensure 'Windows Firewall: Private: Firewall state' is set to 'On (recommended)' | 1 | Not configured by Group Policy |
| CISW11-9.2.2 | (L1) Ensure 'Windows Firewall: Private: Inbound connections' is set to 'Block (default)' | 1 | Not configured by Group Policy |
| CISW11-9.2.3 | (L1) Ensure 'Windows Firewall: Private: Settings: Display a notification' is set to 'No' | 1 | Not configured by Group Policy |
| CISW11-9.2.4 | (L1) Ensure 'Windows Firewall: Private: Logging: Name' is configured | any non-empty value | Not configured by Group Policy |
| CISW11-9.2.5 | (L1) Ensure 'Windows Firewall: Private: Logging: Size limit (KB)' is set to '16,384 KB or greater' | at least 16384 | Not configured by Group Policy |
| CISW11-9.2.6 | (L1) Ensure 'Windows Firewall: Private: Logging: Log dropped packets' is set to 'Yes' | 1 | Not configured by Group Policy |
| CISW11-9.2.7 | (L1) Ensure 'Windows Firewall: Private: Logging: Log successful connections' is set to 'Yes' | 1 | Not configured by Group Policy |
| CISW11-9.3.1 | (L1) Ensure 'Windows Firewall: Public: Firewall state' is set to 'On (recommended)' | 1 | Not configured by Group Policy |
|  | ... and 8 more settings are not configured; see the Baseline page |  |  |

- more: 0

### AD-0931

- id: AD-0931
- title: CIS Windows 11: Remote Access, PowerShell and Event Log Settings Deviate
- area: PG09
- areas:
  - PG09
- status: fail
- raw: Warning
- label: Not met
- severity: medium
- severityRank: 2
- summary: Baseline comparison of the remote access and logging settings: 39 assessed, 1 deviating, 26 not configured, 12 compliant.
- cvss: 5.4
- affected: 27
- details:
  - CISW11-18.10.90.2.2 (L2) Ensure 'Allow remote server management through WinRM' is set to 'Disabled' Expected 0, found 1 via GPO 'Default Domain Policy' (DC=lab)
  - CISW11-18.10.57.2.2 (L2) Ensure 'Disable Cloud Clipboard integration for server-to-client data transfer' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CISW11-18.10.57.2.3 (L1) Ensure 'Do not allow passwords to be saved' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CISW11-18.10.57.3.10.1 (L1) Ensure 'Set time limit for active but idle Remote Desktop Services sessions' is set to 'Enabled: 15 minutes or less, but not Never (0)' Not configured by Group Policy (expected 1 to 900000)
  - CISW11-18.10.57.3.11.1 (L1) Ensure 'Do not delete temp folders upon exit' is set to 'Disabled' Not configured by Group Policy (expected 1)
  - CISW11-18.10.57.3.3.1 (L2) Ensure 'Allow UI Automation redirection' is set to 'Disabled' Not configured by Group Policy (expected 0)
  - CISW11-18.10.57.3.3.2 (L2) Ensure 'Do not allow COM port redirection' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CISW11-18.10.57.3.3.3 (L1) Ensure 'Do not allow drive redirection' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CISW11-18.10.57.3.3.4 (L2) Ensure 'Do not allow location redirection' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CISW11-18.10.57.3.3.5 (L2) Ensure 'Do not allow LPT port redirection' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CISW11-18.10.57.3.3.6 (L2) Ensure 'Do not allow supported Plug and Play device redirection' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CISW11-18.10.57.3.3.7 (L2) Ensure 'Do not allow WebAuthn redirection' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CISW11-18.10.57.3.3.8 (L2) Ensure 'Restrict clipboard transfer from server to client' is set to 'Enabled: Disable clipboard transfers from server to client' Not configured by Group Policy (expected 0)
  - CISW11-18.10.90.1.3 (L1) Ensure 'Disallow Digest authentication' is set to 'Enabled' Not configured by Group Policy (expected 0)
  - CISW11-18.10.90.2.4 (L1) Ensure 'Disallow WinRM from storing RunAs credentials' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CISW11-18.10.91.1 (L2) Ensure 'Allow Remote Shell Access' is set to 'Disabled' Not configured by Group Policy (expected 0)
  - ... and 11 more settings are not configured; see the Baseline page
- moreDetails: 0
- risk: The CIS Benchmark for Windows 11 hardens workstations. Gaps on clients are a typical entry point and a starting point for lateral movement (Tier 2). Insecure remote settings and missing logging make remote access by attackers easier and harder to detect.
- mitigation: Require network level authentication and high encryption for Remote Desktop, disable WinRM basic authentication and unencrypted traffic, enable PowerShell script block logging and size the event logs to at least 32 MB (Security 196 MB).
- remediation: Review the listed remote access and logging settings in a hardening GPO linked to the OUs of the Windows 11 computers (or to the domain) and align them with the CIS Microsoft Windows 11 Enterprise Benchmark v5.1.1. Test the change on a pilot system first: several settings change the behaviour of legacy clients and applications.
- collectionNote:
  > The expected values come from the CIS Microsoft Windows 11 Enterprise Benchmark v5.1.1; recommendations of profile Level 2 (L2) trade some functionality for defense in depth and are rated as warnings, Level 1 (L1) deviations of high impact as failures. The assessment reads the configured Group Policy from SYSVOL and works out the value that wins for the Windows 11 computers; it cannot see local policy, WMI filters, security filtering or the live registry. "Not configured" means that no GPO sets the value, which leaves the Windows default in place. The complete list with expected and actual values is on the Baseline page of the report.
  > Source: CIS Microsoft Windows 11 Enterprise Benchmark v5.1.1.
- references:
  - https://www.cisecurity.org/benchmark/microsoft_windows_desktop
- mitre:
  - T1562.001
  - T1484.001
- category: Group Policy
- postureWeight: 5.4

#### table

| ID | Setting | Expected | Found |
| --- | --- | --- | --- |
| CISW11-18.10.90.2.2 | (L2) Ensure 'Allow remote server management through WinRM' is set to 'Disabled' | 0 | 1 via GPO 'Default Domain Policy' (DC=lab) |
| CISW11-18.10.57.2.2 | (L2) Ensure 'Disable Cloud Clipboard integration for server-to-client data transfer' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CISW11-18.10.57.2.3 | (L1) Ensure 'Do not allow passwords to be saved' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CISW11-18.10.57.3.10.1 | (L1) Ensure 'Set time limit for active but idle Remote Desktop Services sessions' is set to 'Enabled: 15 minutes or less, but not Never (0)' | 1 to 900000 | Not configured by Group Policy |
| CISW11-18.10.57.3.11.1 | (L1) Ensure 'Do not delete temp folders upon exit' is set to 'Disabled' | 1 | Not configured by Group Policy |
| CISW11-18.10.57.3.3.1 | (L2) Ensure 'Allow UI Automation redirection' is set to 'Disabled' | 0 | Not configured by Group Policy |
| CISW11-18.10.57.3.3.2 | (L2) Ensure 'Do not allow COM port redirection' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CISW11-18.10.57.3.3.3 | (L1) Ensure 'Do not allow drive redirection' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CISW11-18.10.57.3.3.4 | (L2) Ensure 'Do not allow location redirection' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CISW11-18.10.57.3.3.5 | (L2) Ensure 'Do not allow LPT port redirection' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CISW11-18.10.57.3.3.6 | (L2) Ensure 'Do not allow supported Plug and Play device redirection' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CISW11-18.10.57.3.3.7 | (L2) Ensure 'Do not allow WebAuthn redirection' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CISW11-18.10.57.3.3.8 | (L2) Ensure 'Restrict clipboard transfer from server to client' is set to 'Enabled: Disable clipboard transfers from server to client' | 0 | Not configured by Group Policy |
| CISW11-18.10.90.1.3 | (L1) Ensure 'Disallow Digest authentication' is set to 'Enabled' | 0 | Not configured by Group Policy |
| CISW11-18.10.90.2.4 | (L1) Ensure 'Disallow WinRM from storing RunAs credentials' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CISW11-18.10.91.1 | (L2) Ensure 'Allow Remote Shell Access' is set to 'Disabled' | 0 | Not configured by Group Policy |
|  | ... and 11 more settings are not configured; see the Baseline page |  |  |

- more: 0

### AD-0934

- id: AD-0934
- title: CIS Windows 11: Account Policy and Security Options Deviate
- area: PG09
- areas:
  - PG09
- status: fail
- raw: Warning
- label: Not met
- severity: medium
- severityRank: 2
- summary: Baseline comparison of the account policy and security option settings: 13 assessed, 1 deviating, 8 not configured, 4 compliant.
- cvss: 5.4
- affected: 9
- details:
  - CISW11-1.2.2 (L1) Ensure 'Account lockout threshold' is set to '5 or fewer invalid logon attempt(s), but not 0' Expected 1 to 5, found 10 via GPO 'Default Domain Policy' (DC=lab)
  - CISW11-2.3.10.1 (L1) Ensure 'Network access: Allow anonymous SID/Name translation' is set to 'Disabled' Not configured by Group Policy (expected 0)
  - CISW11-1.1.2 (L1) Ensure 'Maximum password age' is set to '365 or fewer days, but not 0' Not configured by Group Policy (expected 1 to 365)
  - CISW11-1.1.3 (L1) Ensure 'Minimum password age' is set to '1 or more day(s)' Not configured by Group Policy (expected at least 1)
  - CISW11-1.2.1 (L1) Ensure 'Account lockout duration' is set to '15 or more minute(s)' Not configured by Group Policy (expected at least 15)
  - CISW11-1.2.4 (L1) Ensure 'Reset account lockout counter after' is set to '15 or more minute(s)' Not configured by Group Policy (expected at least 15)
  - CISW11-2.3.1.1 (L1) Ensure 'Accounts: Guest account status' is set to 'Disabled' Not configured by Group Policy (expected 0)
  - CISW11-2.3.1.3 (L1) Configure 'Accounts: Rename administrator account' Not configured by Group Policy (expected not Administrator)
  - CISW11-2.3.1.4 (L1) Configure 'Accounts: Rename guest account' Not configured by Group Policy (expected not Guest)
- moreDetails: 0
- risk: The CIS Benchmark for Windows 11 hardens workstations. Gaps on clients are a typical entry point and a starting point for lateral movement (Tier 2). Weak password and lockout settings make password spraying and account takeover easier.
- mitigation: Set the CIS values in the Default Domain Policy: 24 passwords of history, a maximum age of at most 365 days, a minimum length of 14, complexity on, and lockout after 5 or fewer attempts for 15 minutes with a reset of 15 minutes.
- remediation: Review the listed account policy and security option settings in a hardening GPO linked to the OUs of the Windows 11 computers (or to the domain) and align them with the CIS Microsoft Windows 11 Enterprise Benchmark v5.1.1. Test the change on a pilot system first: several settings change the behaviour of legacy clients and applications.
- collectionNote:
  > The expected values come from the CIS Microsoft Windows 11 Enterprise Benchmark v5.1.1; recommendations of profile Level 2 (L2) trade some functionality for defense in depth and are rated as warnings, Level 1 (L1) deviations of high impact as failures. The assessment reads the configured Group Policy from SYSVOL and works out the value that wins for the Windows 11 computers; it cannot see local policy, WMI filters, security filtering or the live registry. "Not configured" means that no GPO sets the value, which leaves the Windows default in place. The complete list with expected and actual values is on the Baseline page of the report.
  > Source: CIS Microsoft Windows 11 Enterprise Benchmark v5.1.1.
- references:
  - https://www.cisecurity.org/benchmark/microsoft_windows_desktop
- mitre:
  - T1562.001
  - T1484.001
- category: Group Policy
- postureWeight: 5.4

#### table

| ID | Setting | Expected | Found |
| --- | --- | --- | --- |
| CISW11-1.2.2 | (L1) Ensure 'Account lockout threshold' is set to '5 or fewer invalid logon attempt(s), but not 0' | 1 to 5 | 10 via GPO 'Default Domain Policy' (DC=lab) |
| CISW11-2.3.10.1 | (L1) Ensure 'Network access: Allow anonymous SID/Name translation' is set to 'Disabled' | 0 | Not configured by Group Policy |
| CISW11-1.1.2 | (L1) Ensure 'Maximum password age' is set to '365 or fewer days, but not 0' | 1 to 365 | Not configured by Group Policy |
| CISW11-1.1.3 | (L1) Ensure 'Minimum password age' is set to '1 or more day(s)' | at least 1 | Not configured by Group Policy |
| CISW11-1.2.1 | (L1) Ensure 'Account lockout duration' is set to '15 or more minute(s)' | at least 15 | Not configured by Group Policy |
| CISW11-1.2.4 | (L1) Ensure 'Reset account lockout counter after' is set to '15 or more minute(s)' | at least 15 | Not configured by Group Policy |
| CISW11-2.3.1.1 | (L1) Ensure 'Accounts: Guest account status' is set to 'Disabled' | 0 | Not configured by Group Policy |
| CISW11-2.3.1.3 | (L1) Configure 'Accounts: Rename administrator account' | not Administrator | Not configured by Group Policy |
| CISW11-2.3.1.4 | (L1) Configure 'Accounts: Rename guest account' | not Guest | Not configured by Group Policy |

- more: 0

### AD-0935

- id: AD-0935
- title: CIS Windows 11: User Rights Assignment Is Not Configured by Group Policy
- area: PG09
- areas:
  - PG09
- status: fail
- raw: Warning
- label: Not met
- severity: medium
- severityRank: 2
- summary: Baseline comparison of the user rights: 38 assessed, 0 deviating, 38 not configured, 0 compliant.
- cvss: 5.4
- affected: 38
- details:
  - CISW11-2.2.10 (L1) Ensure 'Create a token object' is set to 'No One' Not configured by Group Policy (expected no accounts)
  - CISW11-2.2.14 (L1) Ensure 'Debug programs' is set to 'Administrators' Not configured by Group Policy (expected Administrators)
  - CISW11-2.2.2 (L1) Ensure 'Access this computer from the network' is set to 'Administrators, Remote Desktop Users' Not configured by Group Policy (expected Administrators, S-1-5-32-555)
  - CISW11-2.2.20 (L1) Ensure 'Enable computer and user accounts to be trusted for delegation' is set to 'No One' Not configured by Group Policy (expected no accounts)
  - CISW11-2.2.23 (L1) Ensure 'Impersonate a client after authentication' is set to 'Administrators, LOCAL SERVICE, NETWORK SERVICE, SERVICE, RESTRICTED SERVICES\PrintSpoolerService' Not configured by Group Policy (expected Administrators, S-1-5-19, S-1-5-20, S-1-5-6, S-1-5-99-216390572-1995538116-3857911515-2404958512-2623887229)
  - CISW11-2.2.25 (L1) Ensure 'Load and unload device drivers' is set to 'Administrators' Not configured by Group Policy (expected Administrators)
  - CISW11-2.2.3 (L1) Ensure 'Act as part of the operating system' is set to 'No One' Not configured by Group Policy (expected no accounts)
  - CISW11-2.2.35 (L1) Ensure 'Replace a process level token' is set to 'LOCAL SERVICE, NETWORK SERVICE' Not configured by Group Policy (expected S-1-5-19, S-1-5-20)
  - CISW11-2.2.36 (L1) Ensure 'Restore files and directories' is set to 'Administrators' Not configured by Group Policy (expected Administrators)
  - CISW11-2.2.38 (L1) Ensure 'Take ownership of files or other objects' is set to 'Administrators' Not configured by Group Policy (expected Administrators)
  - CISW11-2.2.6 (L1) Ensure 'Allow log on through Remote Desktop Services' is set to 'Administrators, Remote Desktop Users' Not configured by Group Policy (expected Administrators, S-1-5-32-555)
  - CISW11-2.2.7 (L1) Ensure 'Back up files and directories' is set to 'Administrators' Not configured by Group Policy (expected Administrators)
  - CISW11-2.2.1 (L1) Ensure 'Access Credential Manager as a trusted caller' is set to 'No One' Not configured by Group Policy (expected no accounts)
  - CISW11-2.2.11 (L1) Ensure 'Create global objects' is set to 'Administrators, LOCAL SERVICE, NETWORK SERVICE, SERVICE' Not configured by Group Policy (expected Administrators, S-1-5-19, S-1-5-20, S-1-5-6)
  - CISW11-2.2.12 (L1) Ensure 'Create permanent shared objects' is set to 'No One' Not configured by Group Policy (expected no accounts)
  - ... and 23 more settings are not configured; see the Baseline page
- moreDetails: 0
- risk: The CIS Benchmark for Windows 11 hardens workstations. Gaps on clients are a typical entry point and a starting point for lateral movement (Tier 2). Rights that are too broad (for example loading drivers, backing up files, logging on locally) allow privilege escalation up to the takeover of systems.
- mitigation: Remove the unexpected accounts from the user rights in a GPO linked to the workstation OUs; deny network and Remote Desktop logon to local accounts, keep debug, backup and driver rights with Administrators only.
- remediation: Review the listed user rights in a hardening GPO linked to the OUs of the Windows 11 computers (or to the domain) and align them with the CIS Microsoft Windows 11 Enterprise Benchmark v5.1.1. Test the change on a pilot system first: several settings change the behaviour of legacy clients and applications.
- collectionNote:
  > The expected values come from the CIS Microsoft Windows 11 Enterprise Benchmark v5.1.1; recommendations of profile Level 2 (L2) trade some functionality for defense in depth and are rated as warnings, Level 1 (L1) deviations of high impact as failures. The assessment reads the configured Group Policy from SYSVOL and works out the value that wins for the Windows 11 computers; it cannot see local policy, WMI filters, security filtering or the live registry. "Not configured" means that no GPO sets the value, which leaves the Windows default in place. The complete list with expected and actual values is on the Baseline page of the report.
  > Source: CIS Microsoft Windows 11 Enterprise Benchmark v5.1.1.
- references:
  - https://www.cisecurity.org/benchmark/microsoft_windows_desktop
- mitre:
  - T1562.001
  - T1484.001
- category: Group Policy
- postureWeight: 5.4

#### table

| ID | Setting | Expected | Found |
| --- | --- | --- | --- |
| CISW11-2.2.10 | (L1) Ensure 'Create a token object' is set to 'No One' | no accounts | Not configured by Group Policy |
| CISW11-2.2.14 | (L1) Ensure 'Debug programs' is set to 'Administrators' | Administrators | Not configured by Group Policy |
| CISW11-2.2.2 | (L1) Ensure 'Access this computer from the network' is set to 'Administrators, Remote Desktop Users' | Administrators, S-1-5-32-555 | Not configured by Group Policy |
| CISW11-2.2.20 | (L1) Ensure 'Enable computer and user accounts to be trusted for delegation' is set to 'No One' | no accounts | Not configured by Group Policy |
| CISW11-2.2.23 | (L1) Ensure 'Impersonate a client after authentication' is set to 'Administrators, LOCAL SERVICE, NETWORK SERVICE, SERVICE, RESTRICTED SERVICES\\PrintSpoolerService' | Administrators, S-1-5-19, S-1-5-20, S-1-5-6, S-1-5-99-216390572-1995538116-3857911515-2404958512-2623887229 | Not configured by Group Policy |
| CISW11-2.2.25 | (L1) Ensure 'Load and unload device drivers' is set to 'Administrators' | Administrators | Not configured by Group Policy |
| CISW11-2.2.3 | (L1) Ensure 'Act as part of the operating system' is set to 'No One' | no accounts | Not configured by Group Policy |
| CISW11-2.2.35 | (L1) Ensure 'Replace a process level token' is set to 'LOCAL SERVICE, NETWORK SERVICE' | S-1-5-19, S-1-5-20 | Not configured by Group Policy |
| CISW11-2.2.36 | (L1) Ensure 'Restore files and directories' is set to 'Administrators' | Administrators | Not configured by Group Policy |
| CISW11-2.2.38 | (L1) Ensure 'Take ownership of files or other objects' is set to 'Administrators' | Administrators | Not configured by Group Policy |
| CISW11-2.2.6 | (L1) Ensure 'Allow log on through Remote Desktop Services' is set to 'Administrators, Remote Desktop Users' | Administrators, S-1-5-32-555 | Not configured by Group Policy |
| CISW11-2.2.7 | (L1) Ensure 'Back up files and directories' is set to 'Administrators' | Administrators | Not configured by Group Policy |
| CISW11-2.2.1 | (L1) Ensure 'Access Credential Manager as a trusted caller' is set to 'No One' | no accounts | Not configured by Group Policy |
| CISW11-2.2.11 | (L1) Ensure 'Create global objects' is set to 'Administrators, LOCAL SERVICE, NETWORK SERVICE, SERVICE' | Administrators, S-1-5-19, S-1-5-20, S-1-5-6 | Not configured by Group Policy |
| CISW11-2.2.12 | (L1) Ensure 'Create permanent shared objects' is set to 'No One' | no accounts | Not configured by Group Policy |
|  | ... and 23 more settings are not configured; see the Baseline page |  |  |

- more: 0

### AD-0936

- id: AD-0936
- title: CIS Windows 11: Advanced Audit Policy Is Not Configured by Group Policy
- area: PG09
- areas:
  - PG09
- status: fail
- raw: Warning
- label: Not met
- severity: medium
- severityRank: 2
- summary: Baseline comparison of the audit subcategories: 27 assessed, 0 deviating, 27 not configured, 0 compliant.
- cvss: 5.4
- affected: 27
- details:
  - CISW11-17.1.1 (L1) Ensure 'Audit Credential Validation' is set to 'Success and Failure' Not configured by Group Policy (expected success and failure)
  - CISW11-17.2.1 (L1) Ensure 'Audit Application Group Management' is set to 'Success and Failure' Not configured by Group Policy (expected success and failure)
  - CISW11-17.2.2 (L1) Ensure 'Audit Security Group Management' is set to include 'Success' Not configured by Group Policy (expected success)
  - CISW11-17.2.3 (L1) Ensure 'Audit User Account Management' is set to 'Success and Failure' Not configured by Group Policy (expected success and failure)
  - CISW11-17.3.1 (L1) Ensure 'Audit PNP Activity' is set to include 'Success' Not configured by Group Policy (expected success)
  - CISW11-17.3.2 (L1) Ensure 'Audit Process Creation' is set to include 'Success' Not configured by Group Policy (expected success)
  - CISW11-17.5.1 (L1) Ensure 'Audit Account Lockout' is set to include 'Failure' Not configured by Group Policy (expected failure)
  - CISW11-17.5.2 (L1) Ensure 'Audit Group Membership' is set to include 'Success' Not configured by Group Policy (expected success)
  - CISW11-17.5.3 (L1) Ensure 'Audit Logoff' is set to include 'Success' Not configured by Group Policy (expected success)
  - CISW11-17.5.4 (L1) Ensure 'Audit Logon' is set to 'Success and Failure' Not configured by Group Policy (expected success and failure)
  - CISW11-17.5.5 (L1) Ensure 'Audit Other Logon/Logoff Events' is set to 'Success and Failure' Not configured by Group Policy (expected success and failure)
  - CISW11-17.5.6 (L1) Ensure 'Audit Special Logon' is set to include 'Success' Not configured by Group Policy (expected success)
  - CISW11-17.6.1 (L1) Ensure 'Audit Detailed File Share' is set to include 'Failure' Not configured by Group Policy (expected failure)
  - CISW11-17.6.2 (L1) Ensure 'Audit File Share' is set to 'Success and Failure' Not configured by Group Policy (expected success and failure)
  - CISW11-17.6.3 (L1) Ensure 'Audit Other Object Access Events' is set to 'Success and Failure' Not configured by Group Policy (expected success and failure)
  - ... and 12 more settings are not configured; see the Baseline page
- moreDetails: 0
- risk: The CIS Benchmark for Windows 11 hardens workstations. Gaps on clients are a typical entry point and a starting point for lateral movement (Tier 2). Missing audit subcategories mean that attacks are not logged and not detected.
- mitigation: Configure the subcategories of the benchmark in a GPO linked to the workstation OUs, enable Force audit policy subcategory settings, size the Security log and forward the events to a central collector.
- remediation: Review the listed audit subcategories in a hardening GPO linked to the OUs of the Windows 11 computers (or to the domain) and align them with the CIS Microsoft Windows 11 Enterprise Benchmark v5.1.1. Test the change on a pilot system first: several settings change the behaviour of legacy clients and applications.
- collectionNote:
  > The expected values come from the CIS Microsoft Windows 11 Enterprise Benchmark v5.1.1; recommendations of profile Level 2 (L2) trade some functionality for defense in depth and are rated as warnings, Level 1 (L1) deviations of high impact as failures. The assessment reads the configured Group Policy from SYSVOL and works out the value that wins for the Windows 11 computers; it cannot see local policy, WMI filters, security filtering or the live registry. "Not configured" means that no GPO sets the value, which leaves the Windows default in place. The complete list with expected and actual values is on the Baseline page of the report.
  > Source: CIS Microsoft Windows 11 Enterprise Benchmark v5.1.1.
- references:
  - https://www.cisecurity.org/benchmark/microsoft_windows_desktop
- mitre:
  - T1562.001
  - T1484.001
- category: Group Policy
- postureWeight: 5.4

#### table

| ID | Setting | Expected | Found |
| --- | --- | --- | --- |
| CISW11-17.1.1 | (L1) Ensure 'Audit Credential Validation' is set to 'Success and Failure' | success and failure | Not configured by Group Policy |
| CISW11-17.2.1 | (L1) Ensure 'Audit Application Group Management' is set to 'Success and Failure' | success and failure | Not configured by Group Policy |
| CISW11-17.2.2 | (L1) Ensure 'Audit Security Group Management' is set to include 'Success' | success | Not configured by Group Policy |
| CISW11-17.2.3 | (L1) Ensure 'Audit User Account Management' is set to 'Success and Failure' | success and failure | Not configured by Group Policy |
| CISW11-17.3.1 | (L1) Ensure 'Audit PNP Activity' is set to include 'Success' | success | Not configured by Group Policy |
| CISW11-17.3.2 | (L1) Ensure 'Audit Process Creation' is set to include 'Success' | success | Not configured by Group Policy |
| CISW11-17.5.1 | (L1) Ensure 'Audit Account Lockout' is set to include 'Failure' | failure | Not configured by Group Policy |
| CISW11-17.5.2 | (L1) Ensure 'Audit Group Membership' is set to include 'Success' | success | Not configured by Group Policy |
| CISW11-17.5.3 | (L1) Ensure 'Audit Logoff' is set to include 'Success' | success | Not configured by Group Policy |
| CISW11-17.5.4 | (L1) Ensure 'Audit Logon' is set to 'Success and Failure' | success and failure | Not configured by Group Policy |
| CISW11-17.5.5 | (L1) Ensure 'Audit Other Logon/Logoff Events' is set to 'Success and Failure' | success and failure | Not configured by Group Policy |
| CISW11-17.5.6 | (L1) Ensure 'Audit Special Logon' is set to include 'Success' | success | Not configured by Group Policy |
| CISW11-17.6.1 | (L1) Ensure 'Audit Detailed File Share' is set to include 'Failure' | failure | Not configured by Group Policy |
| CISW11-17.6.2 | (L1) Ensure 'Audit File Share' is set to 'Success and Failure' | success and failure | Not configured by Group Policy |
| CISW11-17.6.3 | (L1) Ensure 'Audit Other Object Access Events' is set to 'Success and Failure' | success and failure | Not configured by Group Policy |
|  | ... and 12 more settings are not configured; see the Baseline page |  |  |

- more: 0

### AD-1102

- id: AD-1102
- title: Tier 0 Accounts Not Covered by an Enforced Authentication Silo
- area: PG11
- areas:
  - PG11
- status: fail
- raw: Warning
- label: Not met
- severity: medium
- severityRank: 2
- summary: Silos in audit mode or privileged accounts outside an enforced silo: 4.
- cvss: 5.5
- affected: 4
- details:
  - adm.weber: privileged account that is not a member of any authentication silo
  - Administrator: privileged account that is not a member of any authentication silo
  - e.schulz: privileged account that is not a member of any authentication silo
  - svc_backup: privileged account that is not a member of any authentication silo
- moreDetails: 0
- risk: Authentication policy silos technically restrict on which systems accounts may sign in. Without a silo for Tier 0 accounts it cannot be prevented that they sign in on lower tiers and leave credentials there that can be harvested.
- mitigation: Create an authentication policy and silo for Tier 0 (domain controllers and PAWs), add the privileged accounts and the Tier 0 computers, run it in audit mode and review event IDs 305 and 306, then switch to enforcement. Combine it with the Protected Users group and a shortened TGT lifetime.
- remediation: Define an enforced authentication silo for Tier 0 and add all privileged accounts and their jump hosts to it.
- collectionNote: Silos and policies are read from CN=AuthN Policy Configuration in the configuration partition. Defining silos requires the domain functional level Windows Server 2012 R2 or higher.
- references:
  - https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/authentication-policies-and-authentication-policy-silos
- mitre:
  - T1078.002
  - T1550
- category: Privileged Access
- postureWeight: 5.5

#### table

| Object | Finding |
| --- | --- |
| adm.weber | privileged account that is not a member of any authentication silo |
| Administrator | privileged account that is not a member of any authentication silo |
| e.schulz | privileged account that is not a member of any authentication silo |
| svc_backup | privileged account that is not a member of any authentication silo |

- more: 0

### AD-1103

- id: AD-1103
- title: Standing Privileged Accounts (No JIT / PAW Enforcement)
- area: PG11
- areas:
  - PG11
- status: fail
- raw: Warning
- label: Not met
- severity: medium
- severityRank: 2
- summary: 2 enabled Tier 0 accounts are permanently privileged and not protected by just-in-time elevation, Protected Users or PAW enforcement (service accounts excluded).
- cvss: 6.4
- affected: 2
- details:
  - adm.weber (groups: Domain Admins; last logon 2026-12-30 15:24:44Z)
  - e.schulz (groups: Backup Operators; last logon 2026-12-30 15:24:44Z)
- moreDetails: 0
- risk:
  > - Tier 0 impact: Permanent Tier 0 membership turns any credential compromise into forest compromise potential.
  > - Tier 1 impact: Persistent server admin rights are a common stepping stone to Tier 0 via lateral movement, credential dumping on servers, and abuse of delegated rights.
  > - Business impact: Increased likelihood of ransomware blast radius, extended dwell time, and inability to confidently evict an adversary because privilege pathways remain open.
- mitigation:
  > Implementing governed “temporary admin” requires both technical controls and an operating model. The steps below are written in a realistic order that reduces outage risk.
  > Step 1 — Define and formalize tiers and admin personas
  > - Define Tier 0 / Tier 1 / Tier 2 asset scope and administration boundaries.
  > - Create separate admin accounts per tier (at minimum: Tier 0 admin accounts are distinct from daily user accounts).
  > - Enforce that Tier 0 accounts never authenticate to Tier 1/2 devices (including file servers, user endpoints, and internet-facing systems).
  > Step 2 — Establish privileged workstations (PAW) and enforce admin sign-in locations
  > - Deploy dedicated admin workstations or hardened admin jump hosts.
  > - Apply a dedicated “PAW baseline”:
  > - Remove local admin sprawl.
  > - Enforce strong authentication (MFA where available, phishing-resistant methods where feasible).
  > - Block internet browsing, email, and general productivity workloads.
  > - Restrict logon rights for Tier 0 accounts:
  > - Use User Rights Assignment (GPO) to allow Tier 0 logon only on PAWs and Tier 0 management hosts.
  > - Deny interactive and network logon for Tier 0 accounts on non-Tier 0 assets.
  > Step 3 — Replace permanent group membership with time-bound elevation (JIT)
  > Choose the governance mechanism that fits your environment:
  > - On-prem AD DS: Deploy Microsoft Identity Manager (MIM) PAM for Active Directory Domain Services to support request/approval-based, time-bound membership in privileged groups.
  > - Hybrid/cloud roles: Use Microsoft Entra Privileged Identity Management (PIM) for eligible and time-bound role assignments.
  > Operational steps:
  > - Identify all Tier 0 / Tier 1 groups that currently contain standing members.
  > - For each group:
  > - Define eligibility criteria (who may request).
  > - Define approval workflow (two-person rule for Tier 0 where feasible).
  > - Define maximum activation duration (for example, 1–4 hours for Tier 0 tasks).
  > - Define justification and ticket/incident linkage requirements.
  > - Migrate users from “permanent member” to “eligible”:
  > - Start with Tier 1 to validate process and reduce friction.
  > - Then migrate Tier 0 with stricter rules and more controlled pilot.
  > - Establish break-glass exceptions:
  > - Store credentials in a secure vault.
  > - Require PAW-only use.
  > - Monitor and alert on *any* use, including failed logons.
  > Step 4 — Implement auditable change control for privileged groups
  > - Enable auditing for group management and directory service changes on DCs.
  > - Configure alerting for:
  > - Any add/remove to Tier 0 and Tier 1 groups.
  > - Privileged group changes performed outside approved tooling/workflow.
  > - Require change tickets for privileged group membership modifications that are not JIT activations.
  > Step 5 — Reduce the need for full admin by using least privilege alternatives
  > - Replace “Domain Admin for everything” with delegated administration:
  > - OU-scoped admin groups for Tier 1/2.
  > - Just Enough Administration (JEA) for server operations where feasible.
  > - Remove legacy operator groups from use (Account/Server/Backup Operators) unless strictly required and controlled; these groups carry high privilege risk.
  > Step 6 — Validate and enforce continuously
  > - Define “secure state” thresholds:
  > - No permanent members in Tier 0 groups except tightly controlled service identities (rare).
  > - Tier 0 accounts only log on to PAWs/Tier 0 management hosts.
  > - Run daily/weekly compliance snapshots and compare to baseline.
  > - Treat any drift as an incident until explained.
  > Rollback considerations
  > - JIT rollouts can fail if operators lose access to essential workflows. Maintain a documented emergency access process (break-glass) with immediate auditing/alerting. Do not revert to broad permanent membership as an operational workaround.
- remediation:
  > Adopt a just-in-time privileged access model (e.g., Microsoft Entra Privileged Identity Management (PIM) or custom workflows), move Tier 0 accounts to Protected Users, enforce smart-card sign-in, and require Privileged Access Workstations (PAWs) for all admin sessions.
  > See also AD-0301 (members of the group Domain Admins), AD-0313 (number of accounts with Tier 0 membership), AD-0312 (built-in administrator account (RID 500)).
- references:
  - https://learn.microsoft.com/azure/active-directory/privileged-identity-management/pim-configure
  - https://learn.microsoft.com/en-us/microsoft-identity-manager/pam/privileged-identity-management-for-active-directory-domain-services.experimental
  - https://learn.microsoft.com/en-us/microsoft-identity-manager/pam/configuring-mim-environment-for-pam
  - https://learn.microsoft.com/en-us/security/privileged-access-workstations/overview
  - https://learn.microsoft.com/en-us/security/privileged-access-workstations/privileged-access-deployment
  - https://learn.microsoft.com/en-us/azure/role-based-access-control/pim-integration
  - https://attack.mitre.org/techniques/T1098/
- category: Privileged Access
- postureWeight: 6.4

#### table

| Object | Finding |
| --- | --- |
| adm.weber | groups: Domain Admins; last logon 2026-12-30 15:24:44Z |
| e.schulz | groups: Backup Operators; last logon 2026-12-30 15:24:44Z |

- more: 0

### AD-1201

- id: AD-1201
- title: Domain Controller Backups Missing or Outdated
- area: PG12
- areas:
  - PG12
- status: fail
- raw: Fail
- label: Not met
- severity: medium
- severityRank: 2
- summary: Domain controllers without a current backup: 1.
- cvss: 5.9
- affected: 1
- details:
  - DC02: 45 days old (site: HQ)
- moreDetails: 0
- risk: After ransomware, a compromise or a deletion by mistake, the domain can be restored only from a usable backup. Without one, a long outage and a complete rebuild of the directory are to be expected.
- mitigation:
  > - Define the recovery objective and minimum backup baseline
  > - Establish RPO/RTO for AD DS and authentication services.
  > - Define minimum: at least one recent system state backup per writable DC (or per domain) plus a validated restore workflow.
  > - Implement scheduled system state backups
  > - Use Windows Server Backup (or equivalent) to schedule backups including System State.
  > - Store backups on media not directly writable by DC computer accounts.
  > - Avoid storing backups on the DC’s local volumes except as an intermediate step.
  > - Harden backup security (separation of duties)
  > - Use dedicated backup accounts that are not Domain Admins for routine operations.
  > - Restrict interactive logon for backup operators; enforce MFA where possible.
  > - Ensure backup repositories are protected with:
  > - Strong access control (least privilege).
  > - Immutable or offline copies (e.g., offline rotation).
  > - Network segmentation from the production domain.
  > - Establish AD forest recovery procedures
  > - Document forest recovery steps, including:
  > - Clean DC rebuild sequence.
  > - Authoritative vs non-authoritative restore decision points.
  > - SYSVOL recovery considerations.
  > - Verification steps for replication, DNS, and time sync after recovery.
  > - Ensure procedures include an “assume breach” posture: restore into isolated recovery environment if needed.
  > - Test restores regularly
  > - Perform periodic restore tests (lab or isolated environment).
  > - Validate:
  > - Backup integrity.
  > - Restore time.
  > - Post-restore authentication functionality.
  > - Replication stability.
  > - Operationalize monitoring
  > - Alert on:
  > - Backup job failures.
  > - Backups older than defined threshold (e.g., >7 days for Tier 0).
  > - Missing backups for newly promoted DCs.
- remediation:
  > Ensure every writable DC has a recent system state backup stored off-host and test the restore regularly.
  > See also AD-1208 (redundancy and site coverage).
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/manage/ad-forest-recovery
  - https://learn.microsoft.com/windows-server/administration/windows-commands/wbadmin-start-systemstatebackup
- category: Operations
- postureWeight: 5.9

#### table

| Object | Finding |
| --- | --- |
| DC02 | 45 days old (site: HQ) |

- more: 0

### AD-0924

- id: AD-0924
- title: CIS Server 2022 (DC): Defender and Attack Surface Reduction Settings Are Not Configured by Group Policy
- area: PG09
- areas:
  - PG09
- status: fail
- raw: Warning
- label: Not met
- severity: low
- severityRank: 1
- summary: Baseline comparison of the Defender and attack surface reduction settings: 59 assessed, 0 deviating, 56 not configured, 3 compliant.
- cvss: 3.7
- affected: 56
- details:
  - CISDEF-1.10.1 (L1) Ensure 'Configure monitoring for incoming and outgoing file and program activity' is set to 'Enabled: bi-directional (full on access)' Not configured by Group Policy (expected 0)
  - CISDEF-1.10.2 (L1) Ensure 'Configure real-time protection and Security Intelligence Updates during OOBE' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CISDEF-1.10.3 (L1) Ensure 'Monitor file and program activity on your computer' is set to 'Enabled' Not configured by Group Policy (expected 0)
  - CISDEF-1.10.4 (L1) Ensure 'Scan all downloaded files and attachments' is set to 'Enabled' Not configured by Group Policy (expected 0)
  - CISDEF-1.10.5 (L1) Ensure 'Turn off real-time protection' is set to 'Disabled' Not configured by Group Policy (expected 0)
  - CISDEF-1.10.6 (L1) Ensure 'Turn on behavior monitoring' is set to 'Enabled' Not configured by Group Policy (expected 0)
  - CISDEF-1.10.7 (L1) Ensure 'Turn on process scanning whenever real-time protection is enabled' is set to 'Enabled' Not configured by Group Policy (expected 0)
  - CISDEF-1.10.8 (L1) Ensure 'Turn on script scanning' is set to 'Enabled' Not configured by Group Policy (expected 0)
  - CISDEF-1.11.1.1.1 (L2) Ensure 'Configure Brute-Force Protection aggressiveness' is set to 'Enabled: Medium' or higher Not configured by Group Policy (expected 1 or 2)
  - CISDEF-1.11.1.1.2 (L1) Ensure 'Configure Remote Encryption Protection Mode' is set to 'Enabled: Audit' or higher Not configured by Group Policy (expected 1 or 2)
  - CISDEF-1.11.1.2.1 (L2) Ensure 'Configure how aggressively Remote Encryption Protection blocks threats' is set to 'Enabled: Medium' or higher Not configured by Group Policy (expected 1 or 2)
  - CISDEF-1.11.1.2.2 (L1) Ensure 'Configure Remote Encryption Protection Mode' is set to 'Enabled: Audit' or higher Not configured by Group Policy (expected 1 or 2)
  - CISDEF-1.12.1 (L2) Ensure 'Configure Watson events' is set to 'Disabled' Not configured by Group Policy (expected 1)
  - CISDEF-1.12.2 (L1) Ensure 'Configure whether to report Dynamic Signature dropped events' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CISDEF-1.13.1 (L1) Ensure 'Check for the latest virus and spyware security intelligence before running a scheduled scan' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - ... and 41 more settings are not configured; see the Baseline page
- moreDetails: 0
- risk: The CIS Benchmark describes recognised hardening requirements. Level 1 (L1) covers the basic protection, Level 2 (L2) goes further and partly costs functionality (rated as a warning). Gaps on domain controllers affect Tier 0. Without these settings, typical attack techniques (for example macros or access to LSASS) are not blocked.
- mitigation: Enable real-time protection and behaviour monitoring, turn on the attack surface reduction rules in block mode (test in audit mode first) and configure Defender through a GPO linked to the Domain Controllers OU.
- remediation: Review the listed Defender and attack surface reduction settings in the Default Domain Policy and the Default Domain Controllers Policy (or a dedicated hardening GPO linked to the Domain Controllers OU) and align them with the CIS Microsoft Defender Antivirus Benchmark v1.0.1. Test the change on a pilot system first: several settings change the behaviour of legacy clients and applications.
- collectionNote:
  > The expected values come from the CIS Microsoft Defender Antivirus Benchmark v1.0.1; recommendations of profile Level 2 (L2) trade some functionality for defense in depth and are rated as warnings, Level 1 (L1) deviations of high impact as failures. The assessment reads the configured Group Policy from SYSVOL and works out the value that wins for the domain controllers; it cannot see local policy, WMI filters, security filtering or the live registry. "Not configured" means that no GPO sets the value, which leaves the Windows default in place. The complete list with expected and actual values is on the Baseline page of the report.
  > Source: CIS Microsoft Defender Antivirus Benchmark v1.0.1.
- references:
  - https://www.cisecurity.org/cis-benchmarks
- mitre:
  - T1562.001
  - T1484.001
- category: Group Policy
- postureWeight: 3.7

#### table

| ID | Setting | Expected | Found |
| --- | --- | --- | --- |
| CISDEF-1.10.1 | (L1) Ensure 'Configure monitoring for incoming and outgoing file and program activity' is set to 'Enabled: bi-directional (full on access)' | 0 | Not configured by Group Policy |
| CISDEF-1.10.2 | (L1) Ensure 'Configure real-time protection and Security Intelligence Updates during OOBE' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CISDEF-1.10.3 | (L1) Ensure 'Monitor file and program activity on your computer' is set to 'Enabled' | 0 | Not configured by Group Policy |
| CISDEF-1.10.4 | (L1) Ensure 'Scan all downloaded files and attachments' is set to 'Enabled' | 0 | Not configured by Group Policy |
| CISDEF-1.10.5 | (L1) Ensure 'Turn off real-time protection' is set to 'Disabled' | 0 | Not configured by Group Policy |
| CISDEF-1.10.6 | (L1) Ensure 'Turn on behavior monitoring' is set to 'Enabled' | 0 | Not configured by Group Policy |
| CISDEF-1.10.7 | (L1) Ensure 'Turn on process scanning whenever real-time protection is enabled' is set to 'Enabled' | 0 | Not configured by Group Policy |
| CISDEF-1.10.8 | (L1) Ensure 'Turn on script scanning' is set to 'Enabled' | 0 | Not configured by Group Policy |
| CISDEF-1.11.1.1.1 | (L2) Ensure 'Configure Brute-Force Protection aggressiveness' is set to 'Enabled: Medium' or higher | 1 or 2 | Not configured by Group Policy |
| CISDEF-1.11.1.1.2 | (L1) Ensure 'Configure Remote Encryption Protection Mode' is set to 'Enabled: Audit' or higher | 1 or 2 | Not configured by Group Policy |
| CISDEF-1.11.1.2.1 | (L2) Ensure 'Configure how aggressively Remote Encryption Protection blocks threats' is set to 'Enabled: Medium' or higher | 1 or 2 | Not configured by Group Policy |
| CISDEF-1.11.1.2.2 | (L1) Ensure 'Configure Remote Encryption Protection Mode' is set to 'Enabled: Audit' or higher | 1 or 2 | Not configured by Group Policy |
| CISDEF-1.12.1 | (L2) Ensure 'Configure Watson events' is set to 'Disabled' | 1 | Not configured by Group Policy |
| CISDEF-1.12.2 | (L1) Ensure 'Configure whether to report Dynamic Signature dropped events' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CISDEF-1.13.1 | (L1) Ensure 'Check for the latest virus and spyware security intelligence before running a scheduled scan' is set to 'Enabled' | 1 | Not configured by Group Policy |
|  | ... and 41 more settings are not configured; see the Baseline page |  |  |

- more: 0

### AD-0925

- id: AD-0925
- title: CIS Server 2022 (DC): Other Windows Component Settings Are Not Configured by Group Policy
- area: PG09
- areas:
  - PG09
- status: fail
- raw: Warning
- label: Not met
- severity: low
- severityRank: 1
- summary: Baseline comparison of the Windows component settings: 131 assessed, 0 deviating, 129 not configured, 2 compliant.
- cvss: 3.7
- affected: 129
- details:
  - CIS-18.10.93.2.1 (L1) Ensure 'Prevent users from modifying settings' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CIS-18.7.1 (L1) Ensure 'Allow Print Spooler to accept client connections' is set to 'Disabled' Not configured by Group Policy (expected 2)
  - CIS-18.7.10 (L1) Ensure 'Manage processing of Queue-specific files' is set to 'Enabled: Limit Queue-specific files to Color profiles' Not configured by Group Policy (expected 1)
  - CIS-18.7.11 (L1) Ensure 'Point and Print Restrictions: When installing drivers for a new connection' is set to 'Enabled: Show warning and elevation prompt' Not configured by Group Policy (expected 0)
  - CIS-18.7.12 (L1) Ensure 'Point and Print Restrictions: When updating drivers for an existing connection' is set to 'Enabled: Show warning and elevation prompt' Not configured by Group Policy (expected 0)
  - CIS-18.7.2 (L1) Ensure 'Configure Redirection Guard' is set to 'Enabled: Redirection Guard Enabled' Not configured by Group Policy (expected 1)
  - CIS-18.7.3 (L1) Ensure 'Configure RPC connection settings: Protocol to use for outgoing RPC connections' is set to 'Enabled: RPC over TCP' Not configured by Group Policy (expected 0)
  - CIS-18.7.4 (L1) Ensure 'Configure RPC connection settings: Use authentication for outgoing RPC connections' is set to 'Enabled: Default' Not configured by Group Policy (expected 0)
  - CIS-18.7.5 (L1) Ensure 'Configure RPC listener settings: Protocols to allow for incoming RPC connections' is set to 'Enabled: RPC over TCP' Not configured by Group Policy (expected 5)
  - CIS-18.7.6 (L1) Ensure 'Configure RPC listener settings: Authentication protocol to use for incoming RPC connections:' is set to 'Enabled: Negotiate' or higher Not configured by Group Policy (expected 0 or 1)
  - CIS-18.7.7 (L1) Ensure 'Configure RPC over TCP port' is set to 'Enabled: 0' Not configured by Group Policy (expected 0)
  - CIS-18.7.9 (L1) Ensure 'Limits print driver installation to Administrators' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CIS-18.9.20.1.1 (L1) Ensure 'Turn off downloading of print drivers over HTTP' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CIS-18.9.20.1.6 (L2) Ensure 'Turn off printing over HTTP' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CIS-18.1.1.1 (L1) Ensure 'Prevent enabling lock screen camera' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - ... and 114 more settings are not configured; see the Baseline page
- moreDetails: 0
- risk: The CIS Benchmark describes recognised hardening requirements. Level 1 (L1) covers the basic protection, Level 2 (L2) goes further and partly costs functionality (rated as a warning). Gaps on domain controllers affect Tier 0. Components that are not hardened, such as the print spooler or Point and Print, offer known attack surfaces.
- mitigation: Apply the listed values in a hardening GPO. Many of these settings are Level 2 recommendations that trade functionality for safety; decide them per role and document accepted deviations.
- remediation: Review the listed Windows component settings in the Default Domain Policy and the Default Domain Controllers Policy (or a dedicated hardening GPO linked to the Domain Controllers OU) and align them with the CIS Microsoft Windows Server 2022 Benchmark v5.1.0. Test the change on a pilot system first: several settings change the behaviour of legacy clients and applications.
- collectionNote:
  > The expected values come from the CIS Microsoft Windows Server 2022 Benchmark v5.1.0; recommendations of profile Level 2 (L2) trade some functionality for defense in depth and are rated as warnings, Level 1 (L1) deviations of high impact as failures. The assessment reads the configured Group Policy from SYSVOL and works out the value that wins for the domain controllers; it cannot see local policy, WMI filters, security filtering or the live registry. "Not configured" means that no GPO sets the value, which leaves the Windows default in place. The complete list with expected and actual values is on the Baseline page of the report.
  > Source: CIS Microsoft Windows Server 2022 Benchmark v5.1.0.
- references:
  - https://www.cisecurity.org/benchmark/microsoft_windows_server
- mitre:
  - T1562.001
  - T1484.001
- category: Group Policy
- postureWeight: 3.7

#### table

| ID | Setting | Expected | Found |
| --- | --- | --- | --- |
| CIS-18.10.93.2.1 | (L1) Ensure 'Prevent users from modifying settings' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CIS-18.7.1 | (L1) Ensure 'Allow Print Spooler to accept client connections' is set to 'Disabled' | 2 | Not configured by Group Policy |
| CIS-18.7.10 | (L1) Ensure 'Manage processing of Queue-specific files' is set to 'Enabled: Limit Queue-specific files to Color profiles' | 1 | Not configured by Group Policy |
| CIS-18.7.11 | (L1) Ensure 'Point and Print Restrictions: When installing drivers for a new connection' is set to 'Enabled: Show warning and elevation prompt' | 0 | Not configured by Group Policy |
| CIS-18.7.12 | (L1) Ensure 'Point and Print Restrictions: When updating drivers for an existing connection' is set to 'Enabled: Show warning and elevation prompt' | 0 | Not configured by Group Policy |
| CIS-18.7.2 | (L1) Ensure 'Configure Redirection Guard' is set to 'Enabled: Redirection Guard Enabled' | 1 | Not configured by Group Policy |
| CIS-18.7.3 | (L1) Ensure 'Configure RPC connection settings: Protocol to use for outgoing RPC connections' is set to 'Enabled: RPC over TCP' | 0 | Not configured by Group Policy |
| CIS-18.7.4 | (L1) Ensure 'Configure RPC connection settings: Use authentication for outgoing RPC connections' is set to 'Enabled: Default' | 0 | Not configured by Group Policy |
| CIS-18.7.5 | (L1) Ensure 'Configure RPC listener settings: Protocols to allow for incoming RPC connections' is set to 'Enabled: RPC over TCP' | 5 | Not configured by Group Policy |
| CIS-18.7.6 | (L1) Ensure 'Configure RPC listener settings: Authentication protocol to use for incoming RPC connections:' is set to 'Enabled: Negotiate' or higher | 0 or 1 | Not configured by Group Policy |
| CIS-18.7.7 | (L1) Ensure 'Configure RPC over TCP port' is set to 'Enabled: 0' | 0 | Not configured by Group Policy |
| CIS-18.7.9 | (L1) Ensure 'Limits print driver installation to Administrators' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CIS-18.9.20.1.1 | (L1) Ensure 'Turn off downloading of print drivers over HTTP' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CIS-18.9.20.1.6 | (L2) Ensure 'Turn off printing over HTTP' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CIS-18.1.1.1 | (L1) Ensure 'Prevent enabling lock screen camera' is set to 'Enabled' | 1 | Not configured by Group Policy |
|  | ... and 114 more settings are not configured; see the Baseline page |  |  |

- more: 0

### AD-0932

- id: AD-0932
- title: CIS Windows 11: Defender and Attack Surface Reduction Settings Are Not Configured by Group Policy
- area: PG09
- areas:
  - PG09
- status: fail
- raw: Warning
- label: Not met
- severity: low
- severityRank: 1
- summary: Baseline comparison of the Defender and attack surface reduction settings: 59 assessed, 0 deviating, 56 not configured, 3 compliant.
- cvss: 3.4
- affected: 56
- details:
  - CISDEF-1.10.1 (L1) Ensure 'Configure monitoring for incoming and outgoing file and program activity' is set to 'Enabled: bi-directional (full on access)' Not configured by Group Policy (expected 0)
  - CISDEF-1.10.2 (L1) Ensure 'Configure real-time protection and Security Intelligence Updates during OOBE' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CISDEF-1.10.3 (L1) Ensure 'Monitor file and program activity on your computer' is set to 'Enabled' Not configured by Group Policy (expected 0)
  - CISDEF-1.10.4 (L1) Ensure 'Scan all downloaded files and attachments' is set to 'Enabled' Not configured by Group Policy (expected 0)
  - CISDEF-1.10.5 (L1) Ensure 'Turn off real-time protection' is set to 'Disabled' Not configured by Group Policy (expected 0)
  - CISDEF-1.10.6 (L1) Ensure 'Turn on behavior monitoring' is set to 'Enabled' Not configured by Group Policy (expected 0)
  - CISDEF-1.10.7 (L1) Ensure 'Turn on process scanning whenever real-time protection is enabled' is set to 'Enabled' Not configured by Group Policy (expected 0)
  - CISDEF-1.10.8 (L1) Ensure 'Turn on script scanning' is set to 'Enabled' Not configured by Group Policy (expected 0)
  - CISDEF-1.11.1.1.1 (L2) Ensure 'Configure Brute-Force Protection aggressiveness' is set to 'Enabled: Medium' or higher Not configured by Group Policy (expected 1 or 2)
  - CISDEF-1.11.1.1.2 (L1) Ensure 'Configure Remote Encryption Protection Mode' is set to 'Enabled: Audit' or higher Not configured by Group Policy (expected 1 or 2)
  - CISDEF-1.11.1.2.1 (L2) Ensure 'Configure how aggressively Remote Encryption Protection blocks threats' is set to 'Enabled: Medium' or higher Not configured by Group Policy (expected 1 or 2)
  - CISDEF-1.11.1.2.2 (L1) Ensure 'Configure Remote Encryption Protection Mode' is set to 'Enabled: Audit' or higher Not configured by Group Policy (expected 1 or 2)
  - CISDEF-1.12.1 (L2) Ensure 'Configure Watson events' is set to 'Disabled' Not configured by Group Policy (expected 1)
  - CISDEF-1.12.2 (L1) Ensure 'Configure whether to report Dynamic Signature dropped events' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CISDEF-1.13.1 (L1) Ensure 'Check for the latest virus and spyware security intelligence before running a scheduled scan' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - ... and 41 more settings are not configured; see the Baseline page
- moreDetails: 0
- risk: The CIS Benchmark for Windows 11 hardens workstations. Gaps on clients are a typical entry point and a starting point for lateral movement (Tier 2). Without these settings, typical attack techniques (for example macros or access to LSASS) are not blocked.
- mitigation: Enable real-time protection and behaviour monitoring, turn on the attack surface reduction rules in block mode (audit mode first) and configure Defender with a GPO linked to the OUs of the Windows 11 computers.
- remediation: Review the listed Defender and attack surface reduction settings in a hardening GPO linked to the OUs of the Windows 11 computers (or to the domain) and align them with the CIS Microsoft Defender Antivirus Benchmark v1.0.1. Test the change on a pilot system first: several settings change the behaviour of legacy clients and applications.
- collectionNote:
  > The expected values come from the CIS Microsoft Defender Antivirus Benchmark v1.0.1; recommendations of profile Level 2 (L2) trade some functionality for defense in depth and are rated as warnings, Level 1 (L1) deviations of high impact as failures. The assessment reads the configured Group Policy from SYSVOL and works out the value that wins for the Windows 11 computers; it cannot see local policy, WMI filters, security filtering or the live registry. "Not configured" means that no GPO sets the value, which leaves the Windows default in place. The complete list with expected and actual values is on the Baseline page of the report.
  > Source: CIS Microsoft Defender Antivirus Benchmark v1.0.1.
- references:
  - https://www.cisecurity.org/cis-benchmarks
- mitre:
  - T1562.001
  - T1484.001
- category: Group Policy
- postureWeight: 3.4

#### table

| ID | Setting | Expected | Found |
| --- | --- | --- | --- |
| CISDEF-1.10.1 | (L1) Ensure 'Configure monitoring for incoming and outgoing file and program activity' is set to 'Enabled: bi-directional (full on access)' | 0 | Not configured by Group Policy |
| CISDEF-1.10.2 | (L1) Ensure 'Configure real-time protection and Security Intelligence Updates during OOBE' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CISDEF-1.10.3 | (L1) Ensure 'Monitor file and program activity on your computer' is set to 'Enabled' | 0 | Not configured by Group Policy |
| CISDEF-1.10.4 | (L1) Ensure 'Scan all downloaded files and attachments' is set to 'Enabled' | 0 | Not configured by Group Policy |
| CISDEF-1.10.5 | (L1) Ensure 'Turn off real-time protection' is set to 'Disabled' | 0 | Not configured by Group Policy |
| CISDEF-1.10.6 | (L1) Ensure 'Turn on behavior monitoring' is set to 'Enabled' | 0 | Not configured by Group Policy |
| CISDEF-1.10.7 | (L1) Ensure 'Turn on process scanning whenever real-time protection is enabled' is set to 'Enabled' | 0 | Not configured by Group Policy |
| CISDEF-1.10.8 | (L1) Ensure 'Turn on script scanning' is set to 'Enabled' | 0 | Not configured by Group Policy |
| CISDEF-1.11.1.1.1 | (L2) Ensure 'Configure Brute-Force Protection aggressiveness' is set to 'Enabled: Medium' or higher | 1 or 2 | Not configured by Group Policy |
| CISDEF-1.11.1.1.2 | (L1) Ensure 'Configure Remote Encryption Protection Mode' is set to 'Enabled: Audit' or higher | 1 or 2 | Not configured by Group Policy |
| CISDEF-1.11.1.2.1 | (L2) Ensure 'Configure how aggressively Remote Encryption Protection blocks threats' is set to 'Enabled: Medium' or higher | 1 or 2 | Not configured by Group Policy |
| CISDEF-1.11.1.2.2 | (L1) Ensure 'Configure Remote Encryption Protection Mode' is set to 'Enabled: Audit' or higher | 1 or 2 | Not configured by Group Policy |
| CISDEF-1.12.1 | (L2) Ensure 'Configure Watson events' is set to 'Disabled' | 1 | Not configured by Group Policy |
| CISDEF-1.12.2 | (L1) Ensure 'Configure whether to report Dynamic Signature dropped events' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CISDEF-1.13.1 | (L1) Ensure 'Check for the latest virus and spyware security intelligence before running a scheduled scan' is set to 'Enabled' | 1 | Not configured by Group Policy |
|  | ... and 41 more settings are not configured; see the Baseline page |  |  |

- more: 0

### AD-0933

- id: AD-0933
- title: CIS Windows 11: Other Windows Component Settings Are Not Configured by Group Policy
- area: PG09
- areas:
  - PG09
- status: fail
- raw: Warning
- label: Not met
- severity: low
- severityRank: 1
- summary: Baseline comparison of the Windows component settings: 290 assessed, 0 deviating, 288 not configured, 2 compliant.
- cvss: 3.4
- affected: 288
- details:
  - CISW11-18.10.93.2.1 (L1) Ensure 'Prevent users from modifying settings' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CISW11-18.7.1 (L1) Ensure 'Allow Print Spooler to accept client connections' is set to 'Disabled' Not configured by Group Policy (expected 2)
  - CISW11-18.7.10 (L1) Ensure 'Limits print driver installation to Administrators' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CISW11-18.7.11 (L1) Ensure 'Manage processing of Queue-specific files' is set to 'Enabled: Limit Queue-specific files to Color profiles' Not configured by Group Policy (expected 1)
  - CISW11-18.7.12 (L1) Ensure 'Point and Print Restrictions: When installing drivers for a new connection' is set to 'Enabled: Show warning and elevation prompt' Not configured by Group Policy (expected 0)
  - CISW11-18.7.13 (L1) Ensure 'Point and Print Restrictions: When updating drivers for an existing connection' is set to 'Enabled: Show warning and elevation prompt' Not configured by Group Policy (expected 0)
  - CISW11-18.7.14 (L2) Ensure 'Require IPPS for IPP printers' is set to 'Enabled' Not configured by Group Policy (expected 1)
  - CISW11-18.7.15 (L2) Ensure 'Set TLS/SSL security policy for IPP printers: Disallow invalid certificate authority' is set to 'Enabled: Checked' Not configured by Group Policy (expected 1)
  - CISW11-18.7.16 (L2) Ensure 'Set TLS/SSL security policy for IPP printers: Disallow non-server certificates' is set to 'Enabled: Checked' Not configured by Group Policy (expected 1)
  - CISW11-18.7.17 (L2) Ensure 'Set TLS/SSL security policy for IPP printers: Disallow invalid certificate common name' is set to 'Enabled: Checked' Not configured by Group Policy (expected 1)
  - CISW11-18.7.18 (L2) Ensure 'Set TLS/SSL security policy for IPP printers: Disallow invalid certificate date' is set to 'Enabled: Checked' Not configured by Group Policy (expected 1)
  - CISW11-18.7.2 (L1) Ensure 'Configure Redirection Guard' is set to 'Enabled: Redirection Guard Enabled' Not configured by Group Policy (expected 1)
  - CISW11-18.7.3 (L1) Ensure 'Configure RPC connection settings: Protocol to use for outgoing RPC connections' is set to 'Enabled: RPC over TCP' Not configured by Group Policy (expected 0)
  - CISW11-18.7.4 (L1) Ensure 'Configure RPC connection settings: Use authentication for outgoing RPC connections' is set to 'Enabled: Default' Not configured by Group Policy (expected 0)
  - CISW11-18.7.5 (L1) Ensure 'Configure RPC listener settings: Protocols to allow for incoming RPC connections' is set to 'Enabled: RPC over TCP' Not configured by Group Policy (expected 5)
  - ... and 273 more settings are not configured; see the Baseline page
- moreDetails: 0
- risk: The CIS Benchmark for Windows 11 hardens workstations. Gaps on clients are a typical entry point and a starting point for lateral movement (Tier 2). Components that are not hardened, such as the print spooler or Point and Print, offer known attack surfaces.
- mitigation: Apply the listed values in a hardening GPO. Many of these settings are Level 2 recommendations that trade functionality for safety; decide them per user group and document accepted deviations.
- remediation: Review the listed Windows component settings in a hardening GPO linked to the OUs of the Windows 11 computers (or to the domain) and align them with the CIS Microsoft Windows 11 Enterprise Benchmark v5.1.1. Test the change on a pilot system first: several settings change the behaviour of legacy clients and applications.
- collectionNote:
  > The expected values come from the CIS Microsoft Windows 11 Enterprise Benchmark v5.1.1; recommendations of profile Level 2 (L2) trade some functionality for defense in depth and are rated as warnings, Level 1 (L1) deviations of high impact as failures. The assessment reads the configured Group Policy from SYSVOL and works out the value that wins for the Windows 11 computers; it cannot see local policy, WMI filters, security filtering or the live registry. "Not configured" means that no GPO sets the value, which leaves the Windows default in place. The complete list with expected and actual values is on the Baseline page of the report.
  > Source: CIS Microsoft Windows 11 Enterprise Benchmark v5.1.1.
- references:
  - https://www.cisecurity.org/benchmark/microsoft_windows_desktop
- mitre:
  - T1562.001
  - T1484.001
- category: Group Policy
- postureWeight: 3.4

#### table

| ID | Setting | Expected | Found |
| --- | --- | --- | --- |
| CISW11-18.10.93.2.1 | (L1) Ensure 'Prevent users from modifying settings' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CISW11-18.7.1 | (L1) Ensure 'Allow Print Spooler to accept client connections' is set to 'Disabled' | 2 | Not configured by Group Policy |
| CISW11-18.7.10 | (L1) Ensure 'Limits print driver installation to Administrators' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CISW11-18.7.11 | (L1) Ensure 'Manage processing of Queue-specific files' is set to 'Enabled: Limit Queue-specific files to Color profiles' | 1 | Not configured by Group Policy |
| CISW11-18.7.12 | (L1) Ensure 'Point and Print Restrictions: When installing drivers for a new connection' is set to 'Enabled: Show warning and elevation prompt' | 0 | Not configured by Group Policy |
| CISW11-18.7.13 | (L1) Ensure 'Point and Print Restrictions: When updating drivers for an existing connection' is set to 'Enabled: Show warning and elevation prompt' | 0 | Not configured by Group Policy |
| CISW11-18.7.14 | (L2) Ensure 'Require IPPS for IPP printers' is set to 'Enabled' | 1 | Not configured by Group Policy |
| CISW11-18.7.15 | (L2) Ensure 'Set TLS/SSL security policy for IPP printers: Disallow invalid certificate authority' is set to 'Enabled: Checked' | 1 | Not configured by Group Policy |
| CISW11-18.7.16 | (L2) Ensure 'Set TLS/SSL security policy for IPP printers: Disallow non-server certificates' is set to 'Enabled: Checked' | 1 | Not configured by Group Policy |
| CISW11-18.7.17 | (L2) Ensure 'Set TLS/SSL security policy for IPP printers: Disallow invalid certificate common name' is set to 'Enabled: Checked' | 1 | Not configured by Group Policy |
| CISW11-18.7.18 | (L2) Ensure 'Set TLS/SSL security policy for IPP printers: Disallow invalid certificate date' is set to 'Enabled: Checked' | 1 | Not configured by Group Policy |
| CISW11-18.7.2 | (L1) Ensure 'Configure Redirection Guard' is set to 'Enabled: Redirection Guard Enabled' | 1 | Not configured by Group Policy |
| CISW11-18.7.3 | (L1) Ensure 'Configure RPC connection settings: Protocol to use for outgoing RPC connections' is set to 'Enabled: RPC over TCP' | 0 | Not configured by Group Policy |
| CISW11-18.7.4 | (L1) Ensure 'Configure RPC connection settings: Use authentication for outgoing RPC connections' is set to 'Enabled: Default' | 0 | Not configured by Group Policy |
| CISW11-18.7.5 | (L1) Ensure 'Configure RPC listener settings: Protocols to allow for incoming RPC connections' is set to 'Enabled: RPC over TCP' | 5 | Not configured by Group Policy |
|  | ... and 273 more settings are not configured; see the Baseline page |  |  |

- more: 0

### AD-1207

- id: AD-1207
- title: Computers Without BitLocker Recovery Key in Active Directory
- area: PG12
- areas:
  - PG12
- status: fail
- raw: Warning
- label: Not met
- severity: low
- severityRank: 1
- summary: Active Windows client computers without a BitLocker recovery key in AD: 21; with a key: 2. 1 computer not seen for 180 days was left out.
- cvss: 3.3
- affected: 21
- details:
  - WKS-003 (Windows 11 Enterprise): no BitLocker recovery key stored
  - WKS-004 (Windows 11 Enterprise): no BitLocker recovery key stored
  - WKS-005 (Windows 11 Enterprise): no BitLocker recovery key stored
  - WKS-006 (Windows 11 Enterprise): no BitLocker recovery key stored
  - WKS-007 (Windows 11 Enterprise): no BitLocker recovery key stored
  - WKS-008 (Windows 11 Enterprise): no BitLocker recovery key stored
  - WKS-009 (Windows 11 Enterprise): no BitLocker recovery key stored
  - WKS-010 (Windows 11 Enterprise): no BitLocker recovery key stored
  - WKS-011 (Windows 11 Enterprise): no BitLocker recovery key stored
  - WKS-012 (Windows 11 Enterprise): no BitLocker recovery key stored
  - WKS-013 (Windows 11 Enterprise): no BitLocker recovery key stored
  - WKS-014 (Windows 11 Enterprise): no BitLocker recovery key stored
  - WKS-015 (Windows 11 Enterprise): no BitLocker recovery key stored
  - WKS-016 (Windows 11 Enterprise): no BitLocker recovery key stored
  - WKS-017 (Windows 11 Enterprise): no BitLocker recovery key stored
  - WKS-018 (Windows 11 Enterprise): no BitLocker recovery key stored
  - WKS-019 (Windows 11 Enterprise): no BitLocker recovery key stored
  - WKS-020 (Windows 11 Enterprise): no BitLocker recovery key stored
  - WKS-021 (Windows 11 Enterprise): no BitLocker recovery key stored
  - WKS-022 (Windows 11 Enterprise): no BitLocker recovery key stored
  - ... 1 additional entries truncated
- moreDetails: 0
- risk: BitLocker recovery keys backed up in the directory allow unlocking encrypted computers again after a hardware change, start-up errors or a forgotten PIN. If they are missing, the data on affected computers is no longer accessible: data loss and downtime.
- mitigation: Enable the policy "Store BitLocker recovery information in Active Directory Domain Services" with the requirement to back up before encryption starts, back up keys of existing encrypted computers with manage-bde -protectors -adbackup, and review the computers without a key.
- remediation: Back up the recovery keys of encrypted computers to Active Directory through Group Policy and encrypt the computers that are not protected.
- collectionNote: The child msFVE-RecoveryInformation objects of the computer objects are counted. Reading them requires the corresponding right (Domain Admins or delegated BitLocker recovery readers). Without this right the list is empty and the check reports “not applicable”.
- references:
  - https://learn.microsoft.com/windows/security/operating-system-security/data-protection/bitlocker/configure
- mitre:
  - T1005
- category: Operations
- postureWeight: 3.3

#### table

| Object | Finding |
| --- | --- |
| WKS-003 | Windows 11 Enterprise: no BitLocker recovery key stored |
| WKS-004 | Windows 11 Enterprise: no BitLocker recovery key stored |
| WKS-005 | Windows 11 Enterprise: no BitLocker recovery key stored |
| WKS-006 | Windows 11 Enterprise: no BitLocker recovery key stored |
| WKS-007 | Windows 11 Enterprise: no BitLocker recovery key stored |
| WKS-008 | Windows 11 Enterprise: no BitLocker recovery key stored |
| WKS-009 | Windows 11 Enterprise: no BitLocker recovery key stored |
| WKS-010 | Windows 11 Enterprise: no BitLocker recovery key stored |
| WKS-011 | Windows 11 Enterprise: no BitLocker recovery key stored |
| WKS-012 | Windows 11 Enterprise: no BitLocker recovery key stored |
| WKS-013 | Windows 11 Enterprise: no BitLocker recovery key stored |
| WKS-014 | Windows 11 Enterprise: no BitLocker recovery key stored |
| WKS-015 | Windows 11 Enterprise: no BitLocker recovery key stored |
| WKS-016 | Windows 11 Enterprise: no BitLocker recovery key stored |
| WKS-017 | Windows 11 Enterprise: no BitLocker recovery key stored |
| WKS-018 | Windows 11 Enterprise: no BitLocker recovery key stored |
| WKS-019 | Windows 11 Enterprise: no BitLocker recovery key stored |
| WKS-020 | Windows 11 Enterprise: no BitLocker recovery key stored |
| WKS-021 | Windows 11 Enterprise: no BitLocker recovery key stored |
| WKS-022 | Windows 11 Enterprise: no BitLocker recovery key stored |
|  | ... 1 additional entries truncated |

- more: 0

#### objectGroups


##### 1

- names:
  - WKS-003
  - WKS-004
  - WKS-005
  - WKS-006
  - WKS-007
  - WKS-008
  - WKS-009
  - WKS-010
  - WKS-011
  - WKS-012
  - WKS-013
  - WKS-014
  - WKS-015
  - WKS-016
  - WKS-017
  - WKS-018
  - WKS-019
  - WKS-020
  - WKS-021
  - WKS-022
  - WKS-024

### AD-0316

- id: AD-0316
- title: Break-Glass Accounts in Regular Use or With Old Passwords
- area: PG03
- areas:
  - PG03
- status: notAssessable
- raw: NotApplicable
- label: Not assessable
- severity: critical
- severityRank: 4
- summary: No account with a break-glass name was found; if emergency access exists under another name, review it manually.
- cvss: 9.0
- affected: 0
- moreDetails: 0
- risk: Break-glass accounts are emergency accounts with the highest rights that work even when the identity services fail. If they are used in everyday work or have old passwords, they are a permanently valid access to Tier 0. Abuse goes unnoticed, because sign-ins with these accounts are not monitored as an exception.
- mitigation:
  > - Define a strict break-glass model:
  > - Use the minimum number of accounts necessary.
  > - Ensure each has a clear owner and documented use-case.
  > - Harden credentials and storage:
  > - Strong, randomly generated passwords stored in a controlled vault with audited access.
  > - Implement periodic rotation with documented validation.
  > - Make usage noisy:
  > - Alert on any authentication by break-glass accounts.
  > - Require an incident or change ticket for any planned use; investigate any unplanned use immediately.
  > - Constrain blast radius:
  > - Where possible, avoid making break-glass accounts permanent Domain Admins; use a controlled elevation process.
  > - Ensure break-glass accounts cannot log on to lower-tier devices and are used only from Tier-0 administrative endpoints.
- references:
  - https://learn.microsoft.com/security/privileged-access-workstations/privileged-access-accounts
- category: Privileged Access
- postureWeight: 9.0

### AD-1105

- id: AD-1105
- title: Risky RODC Password Replication Policy (Privileged Credential Caching)
- area: PG11
- areas:
  - PG11
- status: notAssessable
- raw: NotApplicable
- label: Not assessable
- severity: high
- severityRank: 3
- summary: The domain has no read-only domain controllers.
- cvss: 8.7
- affected: 0
- moreDetails: 0
- risk: A read-only domain controller (RODC) often stands in less protected environments, for example branch offices. It may cache only the passwords of the accounts on its allowed list. If this list contains “Domain Users”, it can store almost every credential. If the RODC is compromised, the attacker steals the cached passwords, including those of privileged accounts, and can advance into higher tiers.
- mitigation:
  > - Explicitly deny privileged identities
  > - Ensure Tier 0 / highly privileged accounts are included in the Denied list and are never cached on RODCs.
  > - Minimize the allowed set
  > - Restrict the Allowed list to the minimum branch-specific identities that truly need local authentication resilience.
  > - Reduce credential value
  > - Apply strong password policies / MFA for accounts that must be allowed (where applicable).
  > - Prefer non-privileged accounts for branch operations; prevent privileged logons to branch systems.
  > - Operational guardrails
  > - Track “revealed accounts” and treat unexpected privileged caching as an incident.
  > - Document PRP design and implement routine drift checks.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/deploy/rodc/rodc-guidance
- category: Privileged Access
- postureWeight: 8.7

### AD-0204

- id: AD-0204
- title: Fine-Grained Password Policies Weaker Than the Domain Policy or Without Effect
- area: PG02
- areas:
  - PG02
- status: notAssessable
- raw: NotApplicable
- label: Not assessable
- severity: medium
- severityRank: 2
- summary: No fine-grained password policy was returned: either none is defined or the assessing account may not read the Password Settings Container (Domain Admins or a delegated read is needed).
- cvss: 6.5
- affected: 0
- moreDetails: 0
- risk: Fine-grained password policies (Password Settings Objects, PSOs) allow different password and lockout settings for individual users or groups.
- mitigation:
  > - Raise every fine-grained policy to at least the values of the domain policy; for administrators and service accounts use 14 characters or more (service accounts: 25 or more, better a gMSA).
  > - Remove policies that apply to nobody, or apply them to the group they were meant for.
  > - Give every policy a unique precedence and document which group each policy is for.
  > - Apply policies to global security groups, not to individual users, so that the policy follows the role.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100-#fine_grained_pswd_policy_mgmt
  - https://learn.microsoft.com/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc770394(v=ws.10)
- mitre:
  - T1110
  - T1110.002
  - T1110.003
- category: Account Security
- postureWeight: 6.5

### AD-0404

- id: AD-0404
- title: Orphaned RODC krbtgt Accounts
- area: PG04
- areas:
  - PG04
- status: notAssessable
- raw: NotApplicable
- label: Not assessable
- severity: medium
- severityRank: 2
- summary: The domain has no read-only domain controllers and no krbtgt_&lt;number> accounts.
- cvss: 5.3
- affected: 0
- moreDetails: 0
- risk: Every read-only domain controller (RODC) has its own krbtgt_&lt;number> account. It is not deleted automatically when the RODC is removed. Orphaned accounts keep a valid secret and remain an unnecessary point of attack.
- mitigation:
  > - Confirm that the RODC the account belonged to no longer exists.
  > - Delete the orphaned krbtgt_&lt;number> accounts, or reset their password once if they must stay.
  > - Demote RODCs with the demotion wizard or Uninstall-ADDSDomainController, which removes the account.
- collectionNote: The accounts are matched by the msDS-KrbTgtLink attribute of the existing read-only domain controllers.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/deploy/rodc/rodc-guidance
- category: Operations
- postureWeight: 5.3

### AD-1202

- id: AD-1202
- title: No Documented and Exercised AD Forest Recovery Plan
- area: PG12
- areas:
  - PG12
- status: notAssessable
- raw: NotApplicable
- label: Not assessable
- severity: medium
- severityRank: 2
- summary: No evidence of the forest recovery plan was provided. As a process finding it cannot be assessed from the directory.
- cvss: 5.0
- affected: 0
- moreDetails: 0
- risk: Without a documented and exercised recovery plan for the forest it is unclear after a severe incident (for example ransomware or a compromise of the domain) how the domain is rebuilt cleanly. Recovery takes longer, and an attacker can regain access through incomplete clean-up (for example a krbtgt password that was not rotated).
- mitigation:
  > - Create an AD forest recovery runbook:
  > - Define clean recovery patterns for different incident classes (malware vs misconfiguration vs insider).
  > - Test it:
  > - Run tabletop exercises and at least periodic technical drills.
  > - Include “security re-establishment” steps:
  > - Credential rotation, tier boundary re-assertion, re-baselining of AdminSDHolder and GPOs.
  > - Hybrid-aware recovery:
  > - Document and test how hybrid components are handled during recovery (sync pause, connector credential reset, federation controls).
  > - Operationalize ownership:
  > - Assign accountable owners for Tier-0 recovery, and ensure necessary privileges/tooling are available in a secure manner.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/manage/ad-forest-recovery-guide
- category: Operations
- postureWeight: 5.0

### AD-0104

- id: AD-0104
- title: sIDHistory without SIDs of the own domain
- area: PG01
- areas:
  - PG01
- status: pass
- raw: Pass
- label: Met
- severity: critical
- severityRank: 4
- summary: No sIDHistory entry references the own domain.
- cvss: 9.1
- affected: 0
- moreDetails: 0
- risk: sIDHistory is an attribute in which an account keeps its old SIDs after a migration so that old permissions are preserved. Every SID in sIDHistory ends up in the access token of the account, without a trust boundary and without SID filtering. Entries of the same domain are therefore a hidden way to hold a privileged group membership that is visible in no group.
- mitigation:
  > - Treat every hit as a potential compromise: identify who changed the attribute (Directory Service Changes audit, replication metadata).
  > - Remove the entry and reset the credentials of the account.
  > - Review the domain for further persistence (AdminSDHolder, ACLs, GPOs) and hunt for SID-history injection tooling.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Remove the sIDHistory entry, investigate the change and reset the account credentials.
  > See also AD-0105 (sIDHistory with SIDs of foreign domains after migrations), AD-0317 (privileged SIDs in the SID history).
- references:
  - https://attack.mitre.org/techniques/T1134/005/
- category: Trusts
- postureWeight: 9.1

### AD-0205

- id: AD-0205
- title: Reversible password encryption disabled
- area: PG02
- areas:
  - PG02
- status: pass
- raw: Pass
- label: Met
- severity: critical
- severityRank: 4
- summary: Reversible password encryption is not enabled.
- cvss: 9.6
- affected: 0
- moreDetails: 0
- risk:
  > With reversible encryption AD stores the password in a way that allows recovering it in plain text. Only a few legacy methods (for example CHAP, digest authentication) need it.
  > - Tier 0: Reversibly stored privileged passwords can enable rapid forest compromise if directory secrets are exposed.
  > - Tier 1/2: Enables credential recovery and broad lateral movement.
  > - Business impact: Credential disclosure, regulatory exposure, and accelerated breach progression.
- mitigation:
  > Step-by-step remediation
  > - Identify the source of enablement
  > - Determine whether reversible encryption is set via Default Domain Policy, a PSO, or per-user flags.
  > - Eliminate legacy dependencies
  > - Inventory applications/protocols that require reversible passwords.
  > - Replace with modern authentication (Kerberos, modern LDAP binds with SASL/Negotiate, modern app auth).
  > - Disable reversible encryption in policy
  > - Set “Store passwords using reversible encryption” to Disabled in the effective password policy.
  > - Clear per-user flags
  > - Remove ENCRYPTED_TEXT_PASSWORD_ALLOWED from all user accounts, prioritizing Tier 0/1 identities.
  > - Rotate impacted credentials
  > - Any account that may have been stored reversibly must be treated as potentially disclosed:
  > - Force password reset for users
  > - Rotate service accounts (prefer migration to gMSA)
  > - Prevent recurrence
  > - Implement change control and alerting for the password policy setting and userAccountControl changes.
  > Compatibility
  > - Some legacy protocols (e.g., certain CHAP variants) historically required reversible passwords. If unavoidable, isolate to Tier 2, tightly scope PSO to only required accounts, and implement compensating controls (MFA where possible, strict logon restrictions, monitoring).
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Disable 'Store passwords using reversible encryption' in the domain policy and in every fine-grained policy, clear the per-account flag, and reset the passwords of affected accounts so that the reversible copy is replaced.
  > See also AD-0904 (LM hashes and reversible encryption in the GPO evaluation), AD-0912 (weak credential security options, among them LM hashes).
- references:
  - https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/store-passwords-using-reversible-encryption
  - https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-devicelock
  - https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/store-passwords-using-reversible-encryption
  - https://learn.microsoft.com/en-us/windows/win32/adschema/a-useraccountcontrol
  - https://attack.mitre.org/techniques/T1555/
  - https://csrc.nist.gov/pubs/sp/800/63/b/upd2/final
- category: Account Security
- postureWeight: 9.6

### AD-0210

- id: AD-0210
- title: No retrievable passwords in directory attributes and GPP
- area: PG02
- areas:
  - PG02
- status: pass
- raw: Pass
- label: Met
- severity: critical
- severityRank: 4
- summary: No retrievable password material was found in account attributes or Group Policy Preferences.
- cvss: 9.6
- affected: 0
- moreDetails: 0
- risk:
  > - Security impact: Direct credential disclosure, often including local admin credentials or service credentials; enables privilege escalation and lateral movement.
  > - Tier impact: If retrieved credentials belong to privileged users or services, Tier 0 compromise can follow rapidly.
  > - Business impact: Broad compromise, stealth persistence via recovered service accounts, and rapid ransomware staging.
- mitigation:
  > - Immediate containment for discovered credentials
  > - Treat any discovered cpassword or plaintext attribute usage as an active credential exposure incident.
  > - Identify all accounts/passwords implicated and prioritize rotation by tier:
  > - Tier 0 first, then Tier 1, then Tier 2.
  > - Remove GPP stored credentials from SYSVOL
  > - For each identified file:
  > - Remove the preference item that contains cpassword using Group Policy Management (do not simply delete the XML file without understanding the policy intent).
  > - Replace the function with secure alternatives:
  > - LAPS / Windows LAPS for local admin password management.
  > - gMSA for services and scheduled tasks where applicable.
  > - Just-in-time credential provisioning rather than static embedded passwords.
  > - Ensure SYSVOL replication is healthy so removals propagate.
  > - Rotate all exposed passwords
  > - Rotate passwords for all accounts found in GPP preferences.
  > - Validate no other systems rely on the old credentials; coordinate service restarts and dependency updates as needed.
  > - Eliminate plaintext password attributes
  > - For userPassword / unixUserPassword style attributes:
  > - Identify why they exist (integration, custom schema, legacy identity sync).
  > - Remove or null out values where not required.
  > - Restrict ACLs so only dedicated, least-privileged service principals can read/write (if business-critical).
  > - Prefer modern integrations that do not store retrievable plaintext passwords.
  > - Prevent recurrence
  > - Enforce administrative standards:
  > - Prohibit using GPP to deploy passwords.
  > - Require LAPS/Windows LAPS for local admin credentials.
  > - Require managed service accounts (gMSA) for Windows services/scheduled tasks where supported.
  > - Monitor SYSVOL continuously for re-introduction of cpassword.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Clear the userPassword/unixUserPassword/msSFU30Password attributes (and migrate the Unix integration to Kerberos or LDAP bind over TLS), restrict read access to them, remove GPP passwords and rotate every credential that was exposed.
  > See also AD-0905 (GPP passwords (cpassword) in SYSVOL), AD-0209 (passwords in the attributes “description” and “info”).
- references:
  - https://learn.microsoft.com/windows/win32/adschema/a-userpassword
  - https://learn.microsoft.com/security-updates/securitybulletins/2014/ms14-025
  - https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/81f19acd-920c-4d30-93f1-22143ec76bab
  - https://learn.microsoft.com/windows-server/identity/laps/laps-overview
- category: Account Security
- postureWeight: 9.6

### AD-0302

- id: AD-0302
- title: Built-in operator groups without members
- area: PG03
- areas:
  - PG03
- status: pass
- raw: Pass
- label: Met
- severity: critical
- severityRank: 4
- summary: The Account, Server and Print Operators groups are empty.
- cvss: 9.1
- affected: 0
- moreDetails: 0
- risk:
  > Account, Server and Print Operators are legacy groups with far-reaching rights, for example to sign in locally on domain controllers, to manage accounts or to load drivers.
  > - Security impact: Privilege escalation paths via legacy delegation groups; persistence through group membership abuse.
  > - Tier implications: Operator groups intersect with core admin surfaces; misuse can undermine Tier 0 boundary protections.
  > - Business impact: Elevated breach probability; complex cleanup due to legacy dependencies.
- mitigation:
  > - Eliminate legacy operator group usage
  > - Prefer modern delegation:
  > - Custom role groups with least-privilege ACL delegation
  > - Just Enough Administration (JEA) where applicable
  > - Tier-aligned admin accounts and PAWs
  > - Remove broad memberships
  > - Remove non-essential accounts; prohibit “human daily driver” accounts from these groups.
  > - For any remaining usage, implement approvals, logging, and periodic access reviews.
  > - Implement governance and monitoring
  > - Enable auditing for group membership changes (and forward logs centrally).
  > - Alert on membership changes for these groups as Tier 0/Tier 0-adjacent events.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Empty the operator groups and delegate the individual tasks (reset passwords, manage printers, service control) with scoped permissions instead. Keep a member only with a documented justification and compensating monitoring.
  > See also AD-0303 (members of Backup Operators), AD-0319 (exclusion of the operator groups from the AdminSDHolder protection).
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-b--privileged-accounts-and-groups-in-active-directory
  - https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/privileged-accounts-and-groups-in-active-directory#appendix-b-privileged-ad-groups-and-users
  - https://attack.mitre.org/techniques/T1098/
- mitre:
  - T1098
- category: Privileged Access
- postureWeight: 9.1

### AD-0304

- id: AD-0304
- title: DnsAdmins membership tightly controlled (group empty)
- area: PG03
- areas:
  - PG03
- status: pass
- raw: Pass
- label: Met
- severity: critical
- severityRank: 4
- summary: DnsAdmins is empty.
- cvss: 9.1
- affected: 0
- moreDetails: 0
- risk: Members of the group DnsAdmins may manage the DNS service on domain controllers. Through the setting ServerLevelPluginDll a DLL can be loaded there that runs with SYSTEM rights on the domain controller. Members can thereby run code on domain controllers and take over the domain.
- mitigation:
  > - Treat DNS administration as Tier 0:
  > - Restrict DNSAdmins membership to a minimal Tier-0 group, or avoid DNSAdmins and use explicit RBAC/role separation where possible.
  > - Separate duties:
  > - If teams need to manage records (not server configuration), delegate record management at the zone level instead of granting server-wide privileges.
  > - Harden DNS servers:
  > - Prefer dedicated DNS servers (where feasible) rather than co-locating all DNS management on DCs.
  > - Monitor changes to DNS server configuration and sensitive records.
  > - Alert on membership changes:
  > - DNSAdmins changes should be rare; treat unexpected additions as a security incident.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Treat DnsAdmins as a Tier 0 group: keep it empty or limited to named Tier 0 DNS administrators, remove nested groups, and monitor the ServerLevelPluginDll setting and membership changes.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-b--privileged-accounts-and-groups-in-active-directory
- category: Privileged Access
- postureWeight: 9.1

### AD-0318

- id: AD-0318
- title: adminCount matches the membership of protected groups
- area: PG03
- areas:
  - PG03
- status: pass
- raw: Pass
- label: Met
- severity: critical
- severityRank: 4
- summary: The adminCount marker matches the membership of the protected groups.
- cvss: 9.9
- affected: 0
- moreDetails: 0
- risk: AdminSDHolder protects members of privileged groups: the process SDProp resets their permissions to the template every hour and marks them with adminCount = 1. If the marker deviates from the actual membership, orphaned accounts with restricted inheritance and possibly old rights remain, or new members are not protected. Privileged rights can thus be kept unnoticed.
- mitigation:
  > - Establish a baseline
  > - Define an approved AdminSDHolder security descriptor baseline consistent with Microsoft guidance.
  > - Restrict modifications to Tier 0 change control only.
  > - Restore AdminSDHolder to baseline
  > - Remove unauthorized ACEs.
  > - Ensure only intended Tier 0 admin groups have the required rights.
  > - Remediate protected objects
  > - Review adminCount=1 objects and remove unnecessary protected status:
  > - Remove from privileged groups, then (where appropriate) restore inheritance and clear adminCount through controlled processes.
  > - Validate SDProp runs and enforces expected descriptors.
  > - Harden operational governance
  > - Use Tiered admin model with dedicated admin accounts.
  > - Require PAWs for Tier 0 changes.
  > - Enable auditing and alerting for changes to AdminSDHolder and privileged groups.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: For every orphaned account clear adminCount, re-enable ACL inheritance on the object and check whether it still holds rights that came with the old group membership. If members of protected groups lack adminCount, check that SDProp runs on the PDC emulator (it runs hourly) and that the AdminSDHolder ACL is intact.
  > See also AD-0309 (adminCount of empty groups).
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/manage/component-updates/adminsdholder-protected-groups-and-security-descriptor
  - https://attack.mitre.org/techniques/T1098/
  - https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-directory-service-changes
  - https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5136
- mitre:
  - T1098
- category: Privileged Access
- postureWeight: 9.9

### AD-0601

- id: AD-0601
- title: Domain Controllers Run Supported Operating Systems
- area: PG06
- areas:
  - PG06
  - PG01
- status: pass
- raw: Pass
- label: Met
- severity: critical
- severityRank: 4
- summary: Domain controllers run supported operating systems.
- cvss: 9.8
- affected: 0
- moreDetails: 0
- risk: Attackers can use known vulnerabilities reliably, because no update closes them. A compromised domain controller means the compromise of the whole domain.
- mitigation: Set up a new domain controller on a supported version instead of an in-place upgrade. Move the FSMO roles, check replication and DNS, then demote the old controller and remove it.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Build new domain controllers on a supported Windows Server version, move the FSMO roles and demote the old controllers.
  > See also AD-0630 (functional levels).
- references:
  - https://learn.microsoft.com/windows-server/get-started/windows-server-release-info
  - https://learn.microsoft.com/windows-server/identity/ad-ds/plan/active-directory-functional-levels
- category: Operations
- postureWeight: 9.8

### AD-0605

- id: AD-0605
- title: NTLMv2 Enforced
- area: PG06
- areas:
  - PG06
- status: pass
- raw: Pass
- label: Met
- severity: critical
- severityRank: 4
- summary: Domain controllers refuse LM and NTLMv1, and no policy lets domain members send them.
- cvss: 9.3
- affected: 0
- moreDetails: 0
- risk: An attacker who records an LM or NTLMv1 logon can calculate the password hash from it and log on as this user. If domain controllers still accept these versions, an attacker can also force a system to use them.
- mitigation: Find the systems that still use NTLMv1 in the logon events (4624, package name NTLM V1) and update them. Then set level 5 by Group Policy, first on a pilot group and then on all systems.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Set 'Network security: LAN Manager authentication level' to 'Send NTLMv2 response only. Refuse LM &amp; NTLM' (5) on domain controllers and at least level 3 everywhere. Check the use of NTLMv1 in the logon events (4624) first.
  > See also AD-0607 (SMB signing), AD-0903 (hardened UNC paths for SYSVOL and NETLOGON), AD-0606 (NTLM restriction programme (auditing and restriction)), AD-0610 (Group Policies that enable legacy protocols).
- references:
  - https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/network-security-lan-manager-authentication-level
  - https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-lan-manager-authentication-level
  - https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-incoming-ntlm-traffic
  - https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-outgoing-ntlm-traffic-to-remote-servers
  - https://learn.microsoft.com/windows-server/storage/file-server/smb-signing-overview
  - https://learn.microsoft.com/windows-server/storage/file-server/smb-feature-descriptions
  - https://techcommunity.microsoft.com/blog/coreinfrastructureandsecurityblog/active-directory-hardening-series---part-1-%E2%80%93-disabling-ntlmv1/3934787
- mitre:
  - T1550.003
- category: Infrastructure Security
- postureWeight: 9.3

### AD-0607

- id: AD-0607
- title: SMB Signing Required
- area: PG06
- areas:
  - PG06
- status: pass
- raw: Pass
- label: Met
- severity: critical
- severityRank: 4
- summary: SMB signing is required on the assessed systems.
- cvss: 9.6
- affected: 0
- moreDetails: 0
- risk: An attacker in the network can relay the logon of a user or computer to another system and act there with its rights (NTLM relay), or change files and policies in transit. With the logon of an administrator this leads to the takeover of servers.
- mitigation: Require signing on the domain controllers first, then on servers and clients. Look for devices without SMB signing (older NAS devices, scanners) with a pilot group, and update, replace or isolate them.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Set 'Microsoft network server/client: Digitally sign communications (always)' for domain controllers, servers and clients. Test with older NAS devices and SMB clients first.
  > See also AD-0605 (LAN Manager authentication level), AD-0903 (hardened UNC paths for SYSVOL and NETLOGON).
- references:
  - https://learn.microsoft.com/windows-server/storage/file-server/smb-signing-overview
  - https://learn.microsoft.com/windows-server/storage/file-server/smb-signing
  - https://learn.microsoft.com/troubleshoot/windows-server/networking/overview-server-message-block-signing
  - https://learn.microsoft.com/windows-server/storage/dfs-replication/migrate-sysvol-to-dfsr
  - https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/microsoft-network-client-digitally-sign-communications-always
  - https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/microsoft-network-server-digitally-sign-communications-always
- category: Infrastructure Security
- postureWeight: 9.6

### AD-0609

- id: AD-0609
- title: Netlogon Secure Channel Enforcement Weakened (Zerologon)
- area: PG06
- areas:
  - PG06
- status: pass
- raw: Pass
- label: Met
- severity: critical
- severityRank: 4
- summary: All 2 readable domain controllers keep the Netlogon secure channel enforcement and have no exception list (VulnerableChannelAllowList).
- cvss: 9.8
- affected: 0
- moreDetails: 0
- risk: The vulnerability Zerologon (CVE-2020-1472) allows an attacker in the network without credentials to overwrite the password of the domain controller account and take over the domain. The enforcement of the Netlogon secure channel closes the gap. If it is switched off (FullSecureChannelProtection = 0) or if there are exceptions (VulnerableChannelAllowList), the domain controller remains vulnerable.
- mitigation: Install the current cumulative updates on all domain controllers, remove FullSecureChannelProtection=0 (the default enforces protection), clear VulnerableChannelAllowList by updating or replacing the devices that need it, and monitor Netlogon events 5827 to 5831 on the domain controllers.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Remove FullSecureChannelProtection=0 and the VulnerableChannelAllowList entries on the listed controllers and keep the domain controllers fully patched.
- collectionNote: The values are read through the remote registry from HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters. A missing value FullSecureChannelProtection means enforcement on for patched controllers. The patch level itself is not visible.
- references:
  - https://support.microsoft.com/topic/how-to-manage-the-changes-in-netlogon-secure-channel-connections-associated-with-cve-2020-1472-f7e8cc17-0309-1d6a-304e-5ba73cd1a11e
- mitre:
  - T1210
  - T1068
- category: Vulnerability Assessment
- postureWeight: 9.8

### AD-0610

- id: AD-0610
- title: Weak authentication protocols disabled
- area: PG06
- areas:
  - PG06
- status: pass
- raw: Pass
- label: Met
- severity: critical
- severityRank: 4
- summary: No Group Policy enables legacy authentication protocols; the effective state on the systems was not checked.
- cvss: 9.8
- affected: 0
- moreDetails: 0
- risk:
  > - Tier 0 impact: Protocol downgrade or NTLM relay against Tier 0 services can yield privileged access without cracking passwords.
  > - Tier 1 impact: Legacy protocols on servers facilitate lateral movement, credential theft, and ransomware propagation.
  > - Business impact: Increased breach probability and larger blast radius due to weak, reusable authentication artifacts.
- mitigation:
  > This hardening work must be staged: audit → remediate dependencies → enforce.
  > Step 1 — Establish an audit baseline (do not break production first)
  > - Enable NTLM auditing to identify:
  > - Which systems/clients still use NTLMv1.
  > - Which applications use NTLM at all and could be migrated to Kerberos.
  > - Collect a minimum of 2–4 weeks of telemetry (or longer if business cycles require).
  > Step 2 — Eliminate SMBv1
  > - Remove/disable SMBv1:
  > - Uninstall the SMB1 optional feature where present.
  > - Ensure SMB server configuration disables SMB1 and retains SMB2/SMB3.
  > - Validate:
  > - File shares, SYSVOL/NETLOGON access, application file dependencies.
  > - Isolate any non-upgradable SMBv1 dependency into a containment segment with strict firewall rules and dedicated accounts; set a sunset date.
  > Step 3 — Enforce NTLMv2-only behavior via LM authentication level
  > - Configure “Network security: LAN Manager authentication level” to require NTLMv2 and refuse LM/NTLM where compatible.
  > - Apply in stages:
  > - Pilot to a controlled OU/site.
  > - Expand to servers and DCs.
  > - Expand to endpoints.
  > - Validate logons, file access, and application authentication after each wave.
  > Step 4 — Restrict or block NTLM (audit to deny)
  > - Use “Network security: Restrict NTLM …” policies:
  > - Start with audit modes to identify remaining NTLM usage.
  > - Progress to deny modes after dependencies are remediated.
  > - Target Tier 0 first:
  > - DCs and Tier 0 management hosts should have the strictest NTLM restrictions because NTLM relay/downgrade there is high impact.
  > Step 5 — Remove DES from Kerberos
  > - Ensure DES is not allowed in Kerberos encryption policy.
  > - For accounts that are explicitly configured for DES-only (rare but possible), reset configuration and rotate credentials.
  > - Validate Kerberos authentication for services, especially cross-platform integrations.
  > Step 6 — Monitoring and continuous enforcement
  > - Keep NTLM auditing enabled long-term to detect regressions.
  > - Alert on:
  > - SMBv1 re-enabled.
  > - NTLMv1 usage spikes.
  > - NTLM usage against Tier 0 assets.
  > Rollback considerations
  > - If enforcement blocks critical services, roll back only the minimal scope required (OU/site) while you remediate the specific dependency. Avoid global re-enablement.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Disable legacy protocols (LM hash, NTLMv1, SMBv1, TLS 1.0/1.1) and ensure only modern alternatives remain enabled.
  > See also AD-0605 (LAN Manager authentication level), AD-0606 (NTLM restriction programme (auditing and restriction)), AD-0612 (TLS versions of the LDAPS and CA endpoints in the test).
- collectionNote: Gap in the assessment: The scope of this finding is not conclusively defined. Only whether Group Policy explicitly enables legacy protocols (LM hash, NTLMv1, SMBv1, TLS 1.0/1.1) is assessed; the effective state on domain controllers, servers and clients is not checked. The previous finding therefore only said that the protocols “appear disabled”. Whether TLS 1.0 and 1.1 are actually accepted is shown by AD-0612 at the LDAPS and CA endpoints; NTLM and the LAN Manager authentication level are assessed by AD-0605 and AD-0606. The result therefore applies only to the assessed part.
- references:
  - https://learn.microsoft.com/windows/security/threat-protection/windows-defender-advanced-threat-protection/reduce-attack-surface
  - https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-lan-manager-authentication-level
  - https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/jj852267%28v%3Dws.11%29
  - https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/jj852138%28v%3Dws.11%29
  - https://learn.microsoft.com/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3
  - https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/audit-domain-controller-ntlmv1
  - https://support.microsoft.com/en-us/topic/security-guidance-for-ntlmv1-and-lm-network-authentication-da2168b6-4a31-0088-fb03-f081acde6e73
  - https://support.microsoft.com/en-us/topic/kb5021131-how-to-manage-the-kerberos-protocol-changes-related-to-cve-2022-37966-fd837ac3-cdec-4e76-a6ec-86e67501407d
- category: Vulnerability Assessment
- postureWeight: 9.8
- tag: partially assessable

### AD-0614

- id: AD-0614
- title: LLMNR / NBNS Hardened
- area: PG06
- areas:
  - PG06
- status: pass
- raw: Pass
- label: Met
- severity: critical
- severityRank: 4
- summary: LLMNR is disabled by Group Policy; NetBIOS and WPAD could not be assessed.
- cvss: 9.3
- affected: 0
- details:
  - Still to be checked: NetBIOS over TCP/IP and WPAD on every single computer (a setting per network adapter or user that Group Policy does not show).
- moreDetails: 0
- risk:
  > - Security impact: Enables credential interception/relay on local segments, supporting privilege escalation and lateral movement.
  > - Tier 0/1 implications: If administrative workstations or servers participate in LLMNR/NBNS traffic, captured/relayed credentials can rapidly lead to privileged compromise.
  > - Business impact: Increased probability of domain-wide lateral movement, compromised privileged accounts, and accelerated ransomware deployment.
- mitigation:
  > - Stabilize DNS first (precondition)
  > - Ensure clients use only authorized DNS servers and that internal DNS records (A/AAAA/CNAME) are correct.
  > - Remediate single-label name dependencies by enforcing FQDN usage in scripts, shortcuts, and management tooling.
  > - Disable LLMNR using centralized policy
  > - Create a dedicated GPO linked to workstation and member-server OUs (and separately to any Tier 0/1 administrative OUs if applicable).
  > - Configure:
  > - Turn off multicast name resolution = Enabled
  > - Deploy in phases:
  > - Phase 1 (Audit): apply to a pilot OU; monitor helpdesk tickets and name-resolution logs.
  > - Phase 2 (Broader deployment): expand OU scope; enforce change control and rollback plan.
  > - Phase 3 (Enforcement): make this a baseline requirement for all Tier 1/2 assets; Tier 0/1 should be enforced earliest.
  > - Disable NetBIOS over TCP/IP
  > - Preferred enterprise method: disable via DHCP vendor class options where DHCP is authoritative for clients.
  > - Where static IPs or special subnets exist, disable NetBIOS per-interface (GPO-driven scripting or configuration management).
  > - Apply the same phased rollout as LLMNR and document explicit exceptions (with business justification and compensating controls).
  > - Harden against residual NTLM relay
  > - Even after disabling LLMNR/NBNS, maintain protections on SMB/HTTP/LDAP endpoints:
  > - Require SMB signing where applicable.
  > - Enforce LDAP signing/channel binding (covered by AD-0604).
  > - For AD CS/HTTP endpoints, apply Microsoft’s NTLM relay mitigations (EPA, signing, and related controls).
  > - Tiering alignment
  > - In Tier 0/1 segments, explicitly disallow link-local name resolution protocols as part of “no ambient authentication” principles.
  > - Ensure administrative access uses hardened name resolution paths and does not depend on broadcast/multicast fallback mechanisms.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Enable the 'Turn off multicast name resolution' policy, disable NetBIOS over TCP/IP, and harden WPAD usage across all tiers—especially Tier 0/1 admin hosts.
  > In addition, check how NetBIOS over TCP/IP and WPAD is configured on every single computer.
  > See also AD-0615 (security of the DNS zones), AD-0622 (change auditing of the DNS zones), AD-0616 (WPAD and ISATAP records in DNS).
- references:
  - https://learn.microsoft.com/windows/client-management/mdm/policy-csp-admx-dnsclient
  - https://learn.microsoft.com/troubleshoot/windows-server/networking/disable-netbios-tcp-ip-using-dhcp
  - https://attack.mitre.org/techniques/T1557/001/
- mitre:
  - T1557.001
- category: Infrastructure Security
- postureWeight: 9.3
- tag: partially assessable

#### table

| Object | Finding |
| --- | --- |
| Still to be checked | NetBIOS over TCP/IP and WPAD on every single computer (a setting per network adapter or user that Group Policy does not show). |

- more: 0

### AD-0615

- id: AD-0615
- title: DNS Zone Security
- area: PG06
- areas:
  - PG06
- status: pass
- raw: Pass
- label: Met
- severity: critical
- severityRank: 4
- summary: DNS zones enforce secure updates, restricted transfers, and least-privilege ACLs.
- cvss: 9.6
- affected: 0
- moreDetails: 0
- risk:
  > - Tier 0 impact: DNS manipulation can redirect Tier 0 clients/admins to attacker endpoints, increasing likelihood of credential interception and administrative compromise.
  > - Tier 1/2 impact: Widespread lateral movement enablement through name resolution manipulation; persistence via DNS record control.
  > - Business impact: Authentication failures, service outages, stealthy redirection to attacker infrastructure, and increased compromise scope.
- mitigation:
  > Step 1 — Enforce secure dynamic updates for AD-integrated zones
  > - For each AD-integrated zone, set Dynamic updates to Secure only.
  > - Where devices cannot perform secure updates:
  > - Use controlled registration via DHCP with credentials designed for secure update delegation.
  > - Isolate non-compliant devices (printers, OT systems) and implement compensating controls.
  > Step 2 — Restrict zone transfers and secondary behavior
  > - Disable zone transfers unless explicitly required.
  > - If required:
  > - Restrict transfers to specific, known secondary servers.
  > - Avoid broad “any server” configuration.
  > - Consider DNSSEC where applicable and supported by your environment and operational model.
  > Step 3 — Harden zone and record ACLs
  > - Review and reduce delegated write permissions on zone objects.
  > - Remove “everyone-like” broad write grants.
  > - Ensure only:
  > - DNS server service accounts/computers
  > - Designated DNS administrators (Tier 0 or Tier 1 depending on role design)
  > - Approved automation accounts
  > - have write permissions.
  > Step 4 — Governance of DNS administrative roles
  > - Minimize DNSAdmins membership; treat as privileged.
  > - Apply tiering:
  > - DNS administration for AD zones is commonly Tier 0-adjacent because it influences DC discovery.
  > - Audit changes:
  > - Monitor DNSAdmins membership changes.
  > - Monitor zone ACL changes and record changes (where feasible).
  > Step 5 — Monitoring
  > - Enable logging/monitoring of:
  > - DNS record additions/modifications/deletions for AD zones
  > - Unusual SRV record changes
  > - Alert on:
  > - Changes to _ldap._tcp, _kerberos._tcp, and DC locator records
  > - Sudden creation of high-value hostnames pointing to non-standard IPs
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Configure AD-integrated zones for secure dynamic updates, restrict zone transfers to specific servers, and remove broad write permissions from zone ACLs.
  > See also AD-0622 (change auditing of the DNS zones), AD-0616 (WPAD and ISATAP records in DNS), AD-0614 (LLMNR, NetBIOS and WPAD on the computers).
- references:
  - https://learn.microsoft.com/windows-server/networking/dns/deploy/dns-deploy-secure-dns
  - https://learn.microsoft.com/windows-server/networking/dns/manage-dns-zones/configure-dns-dynamic-updates
  - https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/securing-domain-controllers
- category: Infrastructure Security
- postureWeight: 9.6

### AD-0702

- id: AD-0702
- title: No risky constrained or resource-based delegation (user accounts)
- area: PG07
- areas:
  - PG07
- status: pass
- raw: Pass
- label: Met
- severity: critical
- severityRank: 4
- summary: No user account has constrained or resource-based delegation configured.
- cvss: 9.9
- affected: 0
- moreDetails: 0
- risk:
  > Security impact: Impersonation to services as arbitrary users; lateral movement; privilege escalation; persistence via delegated paths.
  > Tier implications:
  > - Tier 0: Delegation paths to Tier 0 SPNs (or Tier 0 management interfaces) are high-risk and can become forest compromise paths.
  > - Tier 1/2: Enables lateral movement across server fleets and often leads to Tier 0 via service impersonation or credential theft.
  > Business impact: Compromise of critical services, identity systems, and administrative infrastructure.
- mitigation:
  > - Inventory and ownership
  > - Identify all KCD and RBCD configurations.
  > - Assign service owners and document the business need for each delegation relationship.
  > - Apply strict scope
  > - For KCD: restrict msDS-AllowedToDelegateTo to the minimum set of SPNs strictly required.
  > - For RBCD: restrict the security descriptor to the minimum set of principals that must delegate.
  > - Prevent delegation to Tier 0 services
  > - Remove delegation to Tier 0 SPNs unless there is an approved, tightly controlled Tier 0 scenario (rare). Prefer architectural redesign.
  > - Harden object ACLs
  > - Restrict who can set:
  > - msDS-AllowedToDelegateTo on service accounts.
  > - msDS-AllowedToActOnBehalfOfOtherIdentity / PrincipalsAllowedToDelegateToAccount on resource servers.
  > - Ensure low-privilege groups do not have write permissions on computer objects used as resource servers.
  > - Prefer gMSA and reduce service account privileges
  > - Use gMSA for services participating in delegation where supported.
  > - Remove interactive logon and local admin rights unless strictly required.
  > - Monitoring
  > - Enable Directory Service Changes auditing and alert on modifications to the delegation attributes.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Audit all constrained delegation entries to ensure only required SPNs are present, enforce service isolation, and prefer resource-based delegation with strict ACLs. Remove obsolete delegation targets and monitor for unauthorized writes to msDS-AllowedToActOnBehalfOfOtherIdentity.
  > See also AD-0701 (unconstrained delegation of user accounts), AD-0703 (delegation of computer accounts), AD-0704 (privileged accounts that can be delegated).
- references:
  - https://learn.microsoft.com/windows-server/security/kerberos/service-for-user-and-resource-based-constrained-delegation-overview
  - https://learn.microsoft.com/windows-server/security/kerberos/kerberos-constrained-delegation-overview
  - https://learn.microsoft.com/windows/win32/adschema/a-msds-allowedtodelegateto
  - https://learn.microsoft.com/windows/win32/adschema/a-msds-allowedtoactonbehalfofotheridentity
  - https://learn.microsoft.com/powershell/scripting/security/remoting/ps-remoting-second-hop
  - https://attack.mitre.org/techniques/T1558/
  - https://attack.mitre.org/techniques/T1550/003/
- mitre:
  - T1558
  - T1550.003
- category: Account Security
- postureWeight: 9.9

### AD-0803

- id: AD-0803
- title: AdminSDHolder ACL without unexpected principals
- area: PG08
- areas:
  - PG08
- status: pass
- raw: Pass
- label: Met
- severity: critical
- severityRank: 4
- summary: Only Tier 0 principals can modify AdminSDHolder.
- cvss: 9.9
- affected: 0
- moreDetails: 0
- risk: AdminSDHolder is the template whose permissions are copied to all privileged accounts and groups every hour. Whoever may change the ACL of AdminSDHolder gains control over all protected objects, for example Domain Admins, after a short time and keeps it for good.
- mitigation:
  > - Perform a strict AdminSDHolder ACL baseline:
  > - Keep permissions minimal and aligned to Tier-0 admin roles only.
  > - Remove non-essential delegated groups and avoid “helpdesk” or “ops” groups in AdminSDHolder security.
  > - Remediate privileged object ACL drift:
  > - For each protected group/account, remove unauthorized ACEs that provide modification rights.
  > - Be deliberate: removing rights can break delegated admin tasks; that is often a sign of improper delegation that should be redesigned rather than preserved.
  > - Address adminCount=1 hygiene:
  > - Identify accounts incorrectly flagged as protected due to historical membership in privileged groups.
  > - Remove them from protected groups, then allow permissions to normalize (or explicitly reset ACLs where needed).
  > - Add monitoring:
  > - Alert on changes to AdminSDHolder ACLs and privileged group membership.
  > - Treat unexpected AdminSDHolder modifications as a Tier-0 security incident.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Remove the unexpected entries and owner from AdminSDHolder (dsacls "CN=AdminSDHolder,CN=System,&lt;domain>" /R &lt;principal>), then run SDProp (RunProtectAdminGroupsTask) so that the protected objects are reset, and investigate how the entry was added.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/manage/component-updates/adminsdholder-protected-groups-and-security-descriptor
- category: Privileged Access
- postureWeight: 9.9

### AD-0807

- id: AD-0807
- title: AD FS Key Container Readable by Unexpected Principals
- area: PG08
- areas:
  - PG08
- status: pass
- raw: Pass
- label: Met
- severity: critical
- severityRank: 4
- summary: Only the AD FS service account and the directory administrators can read the AD FS key container and the service account is not privileged.
- cvss: 10.0
- affected: 0
- moreDetails: 0
- risk: AD FS (Active Directory Federation Services) stores the keys for signing and decrypting tokens (DKM container) in the directory. Whoever can read these keys can forge tokens (“Golden SAML”) and sign in as any user to all applications that trust the federation.
- mitigation:
  > - Tier federation infrastructure appropriately:
  > - Admin access only from hardened admin endpoints and restricted networks.
  > - Harden service accounts:
  > - Prefer gMSA where supported.
  > - Remove unnecessary privileges; prohibit interactive logon.
  > - Certificate governance:
  > - Ensure token signing/decryption certificates are rotated, protected, and monitored.
  > - Protect private keys; treat token signing keys as sensitive assets.
  > - Reduce attack surface:
  > - Restrict management interfaces and ports.
  > - Ensure WAP is properly segmented and does not become a “backdoor” into internal networks.
  > - Monitoring:
  > - Alert on configuration changes, certificate changes, and anomalous authentication/token issuance patterns.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Restrict read access to the DKM key objects to the AD FS service account (preferably a group managed service account) and the directory administrators, make sure inheritance does not add other readers, keep the service account out of privileged groups and treat the AD FS and WAP servers as Tier 0.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-fs/deployment/best-practices-securing-ad-fs
- category: Privileged Access
- postureWeight: 10.0

### AD-0810

- id: AD-0810
- title: No shadow credentials (msDS-KeyCredentialLink)
- area: PG08
- areas:
  - PG08
- status: pass
- raw: Pass
- label: Met
- severity: critical
- severityRank: 4
- summary: No shadow credential entries detected.
- cvss: 9.9
- affected: 0
- moreDetails: 0
- risk:
  > With shadow credentials an attacker with write access to msDS-KeyCredentialLink stores a key of their own and signs in as the account with it, without knowing or changing its password.
  > - Security impact: Stealth persistence; password-independent authentication; potential bypass of password rotation controls.
  > - Tier implications:
  > - Tier 0: If msDS-KeyCredentialLink is abused on Domain Admins/Enterprise Admins/DC computer objects, this can enable forest compromise persistence.
  > - Tier 1/2: Enables durable persistence and lateral movement; can be chained into Tier 0.
  > - Business impact: Long-term undetected access, incident response complexity, identity compromise.
- mitigation:
  > - Incident-aware response
  > - Treat unexpected key credential links on privileged accounts as possible compromise; initiate IR triage.
  > - Remove unauthorized values
  > - Remove unapproved entries from msDS-KeyCredentialLink on affected objects.
  > - Ensure changes are tracked and approved.
  > - Restrict permissions
  > - Review and remediate ACLs on privileged users/computers:
  > - Remove broad WriteProperty permissions that allow modification of msDS-KeyCredentialLink.
  > - Ensure Tiering boundaries: Tier 2 operators cannot modify Tier 0 identities.
  > - Harden privileged access workflow
  > - Use dedicated privileged admin accounts, PAWs, and approvals for changes to Tier 0 objects.
  > - Reduce standing privileges; enforce Just-in-Time where possible.
  > - Enable and tune auditing
  > - Enable Directory Service Changes auditing and apply SACLs to capture modifications to msDS-KeyCredentialLink.
  > - Centralize logs and alert on changes for Tier 0 objects.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Review each account with msDS-KeyCredentialLink entries to confirm legitimate usage (e.g., hybrid key trust with Microsoft Entra ID). Remove unauthorized entries and restrict WriteProperty rights on msDS-KeyCredentialLink to Tier 0 administrators.
- references:
  - https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/mitigating-pass-the-ticket-kerberos-delegation
  - https://learn.microsoft.com/windows-server/identity/ad-ds/manage/view-and-remove-msds-keycredentiallink
  - https://attack.mitre.org/techniques/T1098/
  - https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-directory-service-changes
  - https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5136
- mitre:
  - T1098
- category: Account Security
- postureWeight: 9.9

### AD-0901

- id: AD-0901
- title: Write access to GPOs restricted to administrative principals
- area: PG09
- areas:
  - PG09
- status: pass
- raw: Pass
- label: Met
- severity: critical
- severityRank: 4
- summary: All evaluated GPOs restrict write access to administrative principals.
- cvss: 9.9
- affected: 0
- moreDetails: 0
- risk:
  > - Tier 0 impact: Compromising a DC-scoped GPO (Domain Controllers OU) is direct Tier 0 compromise and can yield domain takeover.
  > - Tier 1 impact: GPO abuse can provide rapid lateral movement and persistence across servers.
  > - Tier 2 impact: Endpoint GPO tampering can establish broad persistence and credential theft opportunities.
  > - Business impact: Domain-wide malware deployment, ransomware propagation, and loss of trust in configuration integrity.
- mitigation:
  > Step 1 — Establish tiered GPO administration model
  > - Define GPO admin roles per tier:
  > - Tier 0: DC policies, identity infrastructure policies.
  > - Tier 1: server policies and admin workstation policies.
  > - Tier 2: user endpoint policies.
  > - Create dedicated security groups for each role and ensure membership is tightly governed (JIT where feasible).
  > Step 2 — Remove unsafe write permissions from GPOs
  > For each flagged GPO:
  > - Identify the required administrators/editors.
  > - Remove broad write permissions (Authenticated Users/Domain Users/Everyone).
  > - Grant only:
  > - Read to appropriate scope (usually Authenticated Users read/apply, depending on design).
  > - Edit rights to the dedicated GPO admin groups for the correct tier.
  > - Ensure that only Tier 0 admins can modify DC-scoped policies.
  > Step 3 — Secure SYSVOL and GPO file deployment patterns
  > - Review SYSVOL share and NTFS permissions:
  > - Ensure only appropriate administrative principals can write to SYSVOL policy paths.
  > - Eliminate “script drop” patterns that rely on writable script locations.
  > - Treat any executable content delivered via SYSVOL as a controlled software distribution channel with:
  > - Code signing where feasible.
  > - Integrity monitoring and auditing.
  > Step 4 — Modernize SYSVOL replication and harden replication mode
  > - Ensure SYSVOL is replicated using DFSR (not legacy FRS), aligning with supported guidance.
  > - Verify DFSR health and ensure replication backlog is controlled.
  > Step 5 — Implement auditing and detection for GPO/SYSVOL tampering
  > - Enable Advanced Audit Policy for:
  > - Directory Service Changes (to capture GPO object ACL changes).
  > - Object Access on SYSVOL folders (file tampering).
  > - Alert on:
  > - Changes to GPO permissions.
  > - Changes to scripts/executables under SYSVOL.
  > - GPO changes affecting local administrators or security posture.
  > Rollback considerations
  > - When tightening GPO permissions, avoid removing legitimate delegated admin access without providing a controlled replacement. Use a staged approach with a clear owner for each GPO.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Restrict GPO edit rights to tier-aligned admin groups only, remove broad write access from both the GPO object and SYSVOL folders, and implement change control over all Tier 0/1 policies.
  > See also AD-0906 (write access to the folders SYSVOL and NETLOGON).
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/manage/group-policy/group-policy-overview
  - https://attack.mitre.org/techniques/T1484/001/
  - https://learn.microsoft.com/windows-server/storage/dfs-replication/migrate-replication-sysvol
- category: Group Policy
- postureWeight: 9.9

### AD-0902

- id: AD-0902
- title: No broad local administrator rights through GPO
- area: PG09
- areas:
  - PG09
- status: pass
- raw: Pass
- label: Met
- severity: critical
- severityRank: 4
- summary: No GPO-driven local administrator assignments for broad groups were found.
- cvss: 9.6
- affected: 0
- moreDetails: 0
- risk:
  > - Tier 1 impact: Broad local admin on servers enables credential theft and service compromise, often leading to Tier 0.
  > - Tier 2 impact: Broad local admin on endpoints enables mass compromise and lateral movement.
  > - Business impact: Large attack surface, rapid ransomware propagation, and increased likelihood of compromise of privileged credentials.
- mitigation:
  > Step 1 — Map administrative needs to tier boundaries
  > - Separate “endpoint support” administration (Tier 2) from “server administration” (Tier 1) and “identity infrastructure administration” (Tier 0).
  > - Ensure the same identities are not used across tiers.
  > Step 2 — Replace broad groups with scoped admin groups
  > - Create OU-scoped local admin groups, for example:
  > - LA-Workstations-&lt;OU>-Admins
  > - LA-Servers-&lt;OU>-Admins
  > - Populate with the minimal set of admin identities required for that scope.
  > Step 3 — Enforce membership deterministically
  > - Use Restricted Groups (or the modern equivalent approach) to enforce the intended membership of local groups.
  > - For Group Policy Preferences:
  > - Avoid “Update” patterns that accumulate membership over time.
  > - Prefer “Replace” when the goal is deterministic membership (and validate carefully to avoid removing required built-in admins).
  > - Remove legacy or broad membership additions (Domain Users, Authenticated Users, Everyone).
  > Step 4 — Minimize and harden local administrator accounts
  > - Ensure local administrator accounts are unique and managed:
  > - Deploy Windows LAPS (or Microsoft LAPS where applicable) to randomize and rotate local admin passwords.
  > - Remove unnecessary local admin accounts and disable “shared local admin password” practices.
  > Step 5 — Add operational safeguards
  > - For Tier 1 servers and admin workstations:
  > - Require admin actions from PAWs/jump hosts only.
  > - Avoid granting local admin to large support groups.
  > - Use separate admin accounts and enforce logon rights to prevent cross-tier credential exposure.
  > Step 6 — Monitoring and drift control
  > - Regularly validate effective local Administrators membership on representative machines.
  > - Alert on:
  > - GPO changes that touch local group membership.
  > - Unexpected accounts appearing in local Administrators.
  > Rollback considerations
  > - Removing local admin rights can disrupt support workflows. Use a staged rollout:
  > - Pilot OU → expand by department/site → enforce organization-wide, with documented exception handling.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Replace broad local administrator assignments with tier-scoped admin groups, enforce deterministic membership via Restricted Groups, and ensure helpdesk groups do not span tiers. Deploy Windows LAPS so local admin creds remain unique.
- references:
  - https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/restricted-groups
  - https://attack.mitre.org/techniques/T1098/
  - https://support.microsoft.com/en-us/topic/how-to-use-group-policy-to-remotely-add-local-users-to-groups-on-a-workstation-8a66d09c-372c-d866-9b0f-48d761f45248
  - https://learn.microsoft.com/windows-server/identity/ad-ds/manage/group-policy/group-policy-preferences
  - https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-l-securing-local-administrator-accounts-and-groups
  - https://learn.microsoft.com/windows-server/identity/laps/laps-overview
- category: Group Policy
- postureWeight: 9.6

### AD-0903

- id: AD-0903
- title: Hardened UNC paths for SYSVOL and NETLOGON
- area: PG09
- areas:
  - PG09
- status: pass
- raw: Pass
- label: Met
- severity: critical
- severityRank: 4
- summary: SYSVOL/NETLOGON enforce hardened UNC paths and SMB signing.
- cvss: 9.6
- affected: 0
- moreDetails: 0
- risk: Hardened UNC paths enforce mutual authentication and integrity protection for access to SYSVOL and NETLOGON. Without them clients can be redirected to fake servers, for example through name resolution spoofing, that deliver manipulated policies or logon scripts. The result is code execution on domain members and in the worst case domain-wide persistence.
- mitigation:
  > Step 1 — Confirm platform support and baseline prerequisites
  > - Ensure domain-joined Windows systems are current on security updates that include UNC hardening capability (historically introduced in MS15-011 era for older systems).
  > - Confirm the relevant ADMX templates exist in the central store:
  > - The policy “Hardened UNC Paths” is provided by Network Provider administrative templates.
  > Step 2 — Configure Hardened UNC Paths for SYSVOL and NETLOGON
  > - In a domain-wide baseline GPO applied to domain-joined clients, configure:
  > - Computer Configuration -> Policies -> Administrative Templates -> Network -> Network Provider -> Hardened UNC Paths
  > - Add at minimum:
  > - \\*\SYSVOL = RequireMutualAuthentication=1,RequireIntegrity=1
  > - \\*\NETLOGON = RequireMutualAuthentication=1,RequireIntegrity=1
  > - Rollout sequence:
  > - Pilot on a subset of clients (including remote sites/VPN users) to detect unexpected name resolution or legacy SMB pathing issues.
  > - Enforce broadly after validation.
  > Step 3 — Require SMB signing across the domain (with Tier-based enforcement)
  > - On Domain Controllers, require SMB signing for inbound connections:
  > - Enable “Microsoft network server: Digitally sign communications (always)”.
  > - On domain members (clients and servers), require SMB signing for outbound SMB:
  > - Enable “Microsoft network client: Digitally sign communications (always)”.
  > - Compatibility handling:
  > - Identify and remediate legacy SMB clients/servers that cannot negotiate signing.
  > - For unavoidable legacy islands, isolate them via network segmentation and do not allow them to access SYSVOL/NETLOGON.
  > Step 4 — Validate and monitor
  > - Validate Hardened UNC settings are applied via registry inspection and RSOP.
  > - Validate SMB signing negotiation via PowerShell Get-Smb*Configuration and, where needed, packet capture in controlled testing.
  > - Monitor for failures:
  > - Group Policy processing errors that may indicate clients failing to meet UNC hardening requirements.
  > - SMB authentication anomalies that may indicate attempted interception.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Configure Hardened UNC Paths for \\*\SYSVOL and \\*\NETLOGON with mutual auth/integrity, and require SMB signing on both DCs and domain members.
  > See also AD-0605 (LAN Manager authentication level), AD-0607 (SMB signing).
- references:
  - https://learn.microsoft.com/troubleshoot/windows-server/networking/overview-server-message-block-signing
  - https://learn.microsoft.com/security-updates/securitybulletins/2015/ms15-011
  - https://techcommunity.microsoft.com/blog/coreinfrastructureandsecurityblog/guidance-on-deployment-of-ms15-011-and-ms15-014/257759
  - https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/microsoft-network-client-digitally-sign-communications-always
  - https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/microsoft-network-server-digitally-sign-communications-always
- category: Group Policy
- postureWeight: 9.6

### AD-0905

- id: AD-0905
- title: No embedded passwords (cpassword) in Group Policy
- area: PG09
- areas:
  - PG09
- status: pass
- raw: Pass
- label: Met
- severity: critical
- severityRank: 4
- summary: No stored passwords found in 14 Group Policy Preferences files.
- cvss: 9.9
- affected: 0
- moreDetails: 0
- risk: Group Policy Preferences (GPP) used to be able to store passwords (attribute cpassword), encrypted with a publicly known key. Every domain user can read the file in SYSVOL and decrypt the password. They are often local administrator or service passwords, which enables lateral movement and privilege escalation.
- mitigation:
  > - Remove the artifacts:
  > - Delete or remediate the GPP XML entries containing cpassword.
  > - Assume exposure and rotate credentials:
  > - Treat any discovered cpassword credential as compromised.
  > - Rotate passwords immediately and verify no critical service depends on the old value.
  > - Replace with modern mechanisms:
  > - Use Windows LAPS for local admin passwords.
  > - Use gMSA or managed secrets for services, never static passwords in policy.
  > - Monitor SYSVOL:
  > - Alert on creation/modification of GPP-related XML files and suspicious SYSVOL access patterns.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Treat every listed password as compromised: change it on all systems that use it, then delete the preference item (or the GPO) from SYSVOL. Replace local administrator passwords by (Windows) LAPS and service credentials by group managed service accounts.
  > See also AD-0210 (retrievable passwords in directory attributes and GPP), AD-0209 (passwords in the attributes “description” and “info”).
- references:
  - https://learn.microsoft.com/security-updates/securitybulletins/2014/ms14-025
- category: Group Policy
- postureWeight: 9.9

### AD-0906

- id: AD-0906
- title: Write permissions on SYSVOL / NETLOGON restricted to Tier 0
- area: PG09
- areas:
  - PG09
- status: pass
- raw: Pass
- label: Met
- severity: critical
- severityRank: 4
- summary: Only Tier 0 principals can write to the 2 inspected SYSVOL/NETLOGON folders.
- cvss: 9.9
- affected: 0
- moreDetails: 0
- risk:
  > Primary tier impact: Tier 0 (domain-wide code execution via GPO/script tampering)
  > - Immediate code execution: Attackers can drop or modify scripts executed at logon/startup.
  > - Stealth persistence: Changes can survive reboots and be distributed automatically.
- mitigation:
  > - Restore least-privilege permissions
  > - Ensure only authorized admin groups, SYSTEM, and trusted GPO management groups can write.
  > - Ensure general users retain read access only.
  > - Constrain who can edit GPOs
  > - Tighten delegation: avoid granting GPO edit rights to helpdesk or lower tiers.
  > - Apply tier boundaries: Tier 2 should not control artifacts executed by Tier 0/1.
  > - Monitoring and integrity
  > - Audit changes to SYSVOL/NETLOGON content and alert on modifications.
  > - Implement integrity monitoring (hash-based, file auditing) for scripts and policy files.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Reset the NTFS permissions of the folders to the defaults (Authenticated Users read &amp; execute; SYSTEM, Administrators and Domain Admins full control; Group Policy Creator Owners modify on Policies) and remove every other write permission. Compare the AD and SYSVOL permissions of each GPO afterwards.
  > See also AD-0901 (write access to GPO objects and GPO folders).
- references:
  - https://learn.microsoft.com/troubleshoot/windows-server/group-policy/mismatch-group-policy-object-user-permissions
- category: Infrastructure Security
- postureWeight: 9.9

### AD-1005

- id: AD-1005
- title: Exportable private keys in authentication templates
- area: PG10
- areas:
  - PG10
- status: pass
- raw: Pass
- label: Met
- severity: critical
- severityRank: 4
- summary: None of the 4 published templates lets broad groups export the key of an authentication certificate.
- cvss: 9.9
- affected: 0
- moreDetails: 0
- risk:
  > - Tier 0 impact: Certificate-based authentication can provide stealthy persistence and privileged access, especially when certificates can be mapped to privileged accounts.
  > - Tier 1 impact: Mis-issued server or client auth certs can enable lateral movement, service impersonation, and credential bypass.
  > - Business impact: Difficult-to-detect persistence, audit complexity, and erosion of trust in enterprise PKI.
- mitigation:
  > AD CS hardening is a program, not a single change. The steps below mirror the practical approach used in mature PKI operations: inventory → design → pilot → enforce → monitor.
  > Step 1 — Establish PKI trust boundaries and tier classification
  > - Classify issuing CAs, CA management servers, and template administration as Tier 0.
  > - Define who is allowed to:
  > - Manage CAs (CA admins).
  > - Manage templates (template admins).
  > - Publish templates to CAs.
  > - Approve high-impact issuance (issuance managers / RA roles).
  > Step 2 — Inventory, reduce, and standardize templates
  > - Export all templates and identify which are actually used.
  > - Decommission unused templates:
  > - Unpublish from CAs.
  > - Remove enroll rights.
  > - Document retirement.
  > - Standardize to a minimal set of well-understood templates per use case (user auth, machine auth, TLS server, code signing, etc.).
  > Step 3 — Harden enrollment permissions (least privilege)
  > For every authentication-capable template:
  > - Remove broad enrollment groups unless explicitly required.
  > - Create scoped security groups for enrollment:
  > - Example: “TLS-Server-Certs-Autoenroll-Servers”, “User-Auth-Certs-Privileged-Workstations”.
  > - Apply Enroll/Autoenroll rights only to those groups.
  > - Ensure only Tier-appropriate admins can modify templates:
  > - Remove “GenericWrite/WriteDacl/WriteOwner” rights from non-admin groups.
  > Step 4 — Constrain subject naming and identity binding
  > - Prefer “Build from Active Directory information” subject construction over requester-supplied subject fields.
  > - If requester-supplied subject/SAN is required for a specific use case:
  > - Create a dedicated template for that use case.
  > - Scope enrollment tightly to the specific service owners.
  > - Consider additional issuance controls (manager approval, authorized signature).
  > - Avoid combining broad enrollment with requester-controlled subject identity.
  > Step 5 — Strengthen issuance controls for high-impact templates
  > - Require manager approval (or equivalent issuance workflow) for templates that could meaningfully change identity posture.
  > - Require authorized signatures for especially sensitive templates where operationally feasible.
  > - Separate roles:
  > - The group that can request should not be the same group that can approve, unless explicitly justified.
  > Step 6 — Modernize crypto and protocol exposure
  > - Ensure minimum key sizes meet your enterprise baseline (avoid weak key sizes).
  > - Remove deprecated algorithms where applicable; align with Windows crypto policy and TLS best practices.
  > - Prefer secure enrollment transports and endpoints; minimize web enrollment exposure and limit enrollment services to controlled networks.
  > Step 7 — Monitoring and auditing
  > - Enable CA auditing and regularly review:
  > - Certificate issuance for high-impact templates.
  > - Enrollment failures that may indicate probing.
  > - Alert on:
  > - Template ACL changes.
  > - Publication of new templates to issuing CAs.
  > - Spike in enrollment requests or unusual requesters.
  > Rollback considerations
  > - Template changes can break autoenrollment-dependent services. Use a staged deployment:
  > - Clone template → harden clone → publish clone to pilot CA → migrate pilot OU → expand → retire old template.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Disable "Allow private key to be exported" on authentication templates, limit enrollment to the groups that need the template and unpublish templates that are no longer needed.
  > See also PKI-ESC1 to PKI-ESC3 (unsafe templates), PKI-ESC4 and PKI-ESC5 (rights on templates and PKI objects).
- references:
  - https://support.microsoft.com/topic/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers-ad2c23b0-15d8-4340-a468-4d4f3b188f16
  - https://attack.mitre.org/techniques/T1649/
  - https://learn.microsoft.com/windows-server/identity/ad-cs/certificate-template-concepts
  - https://learn.microsoft.com/windows-server/identity/ad-cs/manage-certificate-templates
  - https://techcommunity.microsoft.com/blog/coreinfrastructureandsecurityblog/secure-configuration-and-hardening-of-active-directory-certificate-services/4463240
- category: PKI
- postureWeight: 9.9

### AD-1104

- id: AD-1104
- title: RDP Hardening on Administrative Targets
- area: PG11
- areas:
  - PG11
- status: pass
- raw: Pass
- label: Met
- severity: critical
- severityRank: 4
- summary: RDP is restricted per tiering guidance with NLA and secure RPC enforced.
- cvss: 9.8
- affected: 0
- moreDetails: 0
- risk:
  > - Tier 0 impact: Interactive access to DCs/identity systems enables immediate credential exposure, tooling execution, and policy modification. Compromised Tier 0 RDP can result in full forest compromise.
  > - Tier 1/2 impact: Lateral movement and privilege escalation across server estates; high operational disruption potential via ransomware.
  > - Business impact: Increased probability of domain-wide compromise, rapid attacker dwell-to-impact, and elevated recovery costs.
- mitigation:
  > Step 1 — Enforce Tiering principles for RDP
  > - Disable RDP on Domain Controllers unless explicitly required for break-glass scenarios:
  > - Use a DC baseline GPO scoped to the Domain Controllers OU that sets:
  > - fDenyTSConnections = 1
  > - Document and tightly control any exceptions, including:
  > - Dedicated break-glass accounts (Tier 0) with strong controls
  > - Strict network ACLs allowing RDP only from a small set of PAWs
  > - For Tier 0/1 administrative targets where RDP is required, restrict access paths:
  > - Permit RDP only from Privileged Access Workstations (PAWs) or hardened admin jump hosts.
  > - Enforce management-plane network segmentation (firewall rules) rather than relying on identity controls alone.
  > Step 2 — Require Network Level Authentication everywhere RDP is allowed
  > - Configure the policy to require NLA:
  > - GPO: Remote Desktop Session Host > Security > “Require user authentication for remote connections by using Network Level Authentication”
  > - Rollout approach:
  > - Pilot on a representative set of servers.
  > - Identify legacy clients that cannot support NLA and remediate/replace them.
  > - Enforce broadly after compatibility is confirmed.
  > Step 3 — Strengthen RDP session host security settings (TerminalServer.admx)
  > - Require secure RPC communication:
  > - Set fEncryptRPCTraffic = 1
  > - Always prompt for password upon connection (reduces cached/auto-logon risks in some operational models):
  > - Set fPromptForPassword = 1
  > - Ensure the environment uses modern TLS configuration for RDP by:
  > - Maintaining current OS versions and security updates.
  > - Enforcing modern TLS/cipher baselines at the OS level (separate TLS baseline checks typically cover this).
  > Step 4 — Protect administrative credentials in RDP sessions
  > - Adopt Remote Credential Guard for administrative RDP to Tier 0/1 where feasible.
  > - Establish an operational rule:
  > - Tier 0 admins must connect from PAWs using Remote Credential Guard (or equivalent Microsoft mechanism such as Restricted Admin mode where applicable and approved).
  > - Validate that admins are not using shared workstations or Tier 2 endpoints to RDP into Tier 0/1 assets.
  > Step 5 — Enforce least privilege for “who can RDP”
  > - Explicitly define admin groups allowed to use RDP on each tier.
  > - Use GPO to configure user rights:
  > - Allow logon through Remote Desktop Services: restrict to dedicated admin groups
  > - Deny logon through Remote Desktop Services: explicitly deny high-risk groups as needed
  > - Avoid placing broad groups (Domain Users, Authenticated Users) into Remote Desktop Users on servers.
  > Step 6 — Monitoring and response readiness
  > - Enable and forward:
  > - Logon events (success/failure) for RDP logons
  > - Special logon events for administrative sessions
  > - Alert on:
  > - RDP logons to Tier 0 assets
  > - RDP logons outside approved admin source ranges (if network telemetry is available)
  > - Multiple failures indicating brute force attempts
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Disable RDP on Domain Controllers, require Network Level Authentication (NLA) and secured RPC traffic for any remaining Tier 0/1 hosts, enforce Remote Credential Guard from PAWs, and scope RDP logon rights to dedicated admin groups.
  > See also AD-0910 (RDP settings that weaken authentication).
- references:
  - https://learn.microsoft.com/windows/security/identity-protection/remote-credential-guard
  - https://learn.microsoft.com/windows/client-management/mdm/policy-csp-remotedesktopservices
  - https://attack.mitre.org/techniques/T1021/001/
- category: Group Policy
- postureWeight: 9.8

### PKI-ESC2

- id: PKI-ESC2
- title: No open templates for any purpose (ESC2)
- area: PG10
- areas:
  - PG10
- status: pass
- raw: Pass
- label: Met
- severity: critical
- severityRank: 4
- summary: None of the 4 published templates is open to ESC2.
- cvss: 9.9
- affected: 0
- moreDetails: 0
- risk: With a certificate for any purpose an attacker can log on, sign code or request certificates on behalf of other users. This can lead to the takeover of the domain.
- mitigation:
  > - Enter only the application policies that the certificate needs and remove Any Purpose.
  > - Limit Enroll and Autoenroll to the group that needs the template.
  > - Require the approval of a CA certificate manager for certificates of a subordinate CA.
  > - Unpublish the template when nobody uses it.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Restrict the templates to the application policies they need and remove Any Purpose. Limit enrollment to the group that needs the template and unpublish templates that are not used.
  > See also PKI-ESC4 and PKI-ESC5 (rights on templates and PKI objects), PKI-ESC15 (schema version 1 templates), AD-1005 (exportable private keys).
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-cs/certificate-template-concepts
  - https://posts.specterops.io/certified-pre-owned-d95910965cd2
- mitre:
  - T1649
- category: PKI
- postureWeight: 9.9

### PKI-ESC3

- id: PKI-ESC3
- title: No open enrollment agent templates (ESC3)
- area: PG10
- areas:
  - PG10
- status: pass
- raw: Pass
- label: Met
- severity: critical
- severityRank: 4
- summary: None of the 4 published templates is open to ESC3.
- cvss: 9.9
- affected: 0
- moreDetails: 0
- risk: Enrollment agent templates (ESC3) allow requesting certificates on behalf of other users. If broad or wrong groups may use the template, an attacker can request a certificate for, for example, a Domain Admin and sign in with it. Certificate-based privilege escalation often leads to takeover of the domain within a short time.
- mitigation:
  > - Allow enrollment for enrollment agent templates only to a small Tier 0 group.
  > - Restrict the enrollment agents on the CA (tab Enrollment Agents): which agent, which template, which users.
  > - Require the approval of a CA certificate manager for enrollment agent certificates.
  > - Unpublish the templates when smart cards are not issued on behalf of others.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Limit enrollment agent templates to a small Tier 0 group, restrict the enrollment agents on the CA and unpublish templates that are not used.
  > See also PKI-ESC4 and PKI-ESC5 (rights on templates and PKI objects), PKI-ESC15 (schema version 1 templates), AD-1005 (exportable private keys).
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-cs/certificate-template-concepts
  - https://posts.specterops.io/certified-pre-owned-d95910965cd2
- mitre:
  - T1649
- category: PKI
- postureWeight: 9.9

### PKI-ESC4

- id: PKI-ESC4
- title: Certificate templates can be modified by Tier 0 only (ESC4)
- area: PG10
- areas:
  - PG10
- status: pass
- raw: Pass
- label: Met
- severity: critical
- severityRank: 4
- summary: Only Tier 0 principals can modify the certificate templates (4).
- cvss: 9.9
- affected: 0
- moreDetails: 0
- risk: Whoever can change a template can make it unsafe, request a certificate for an administrator and take over the domain. The holder of this right is therefore as powerful as a Domain Admin.
- mitigation:
  > - Remove Write, WriteDacl, WriteOwner and Full Control on the templates from every principal outside Tier 0.
  > - Set the owner of the templates to Enterprise Admins.
  > - Manage templates only with Tier 0 accounts.
  > - Watch for changes to templates (events 4899 and 4900 on the CA, 5136 on the domain controllers).
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Allow only Enterprise Admins (or a small Tier 0 PKI administration group) to write to certificate templates. Remove write, WriteDacl and WriteOwner rights and ownership from every other principal.
  > See also PKI-ESC1 to PKI-ESC3 (unsafe templates).
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-cs/certificate-template-concepts
  - https://posts.specterops.io/certified-pre-owned-d95910965cd2
- mitre:
  - T1649
  - T1222.001
- category: PKI
- postureWeight: 9.9

### PKI-ESC5

- id: PKI-ESC5
- title: PKI objects can be modified by Tier 0 only (ESC5)
- area: PG10
- areas:
  - PG10
- status: pass
- raw: Pass
- label: Met
- severity: critical
- severityRank: 4
- summary: Only Tier 0 principals can modify the PKI containers and the CA objects (1).
- cvss: 9.9
- affected: 0
- moreDetails: 0
- risk: Whoever controls the PKI objects decides which certificates the domain trusts. With a CA certificate of their own an attacker can create a valid certificate for every account at any time.
- mitigation:
  > - Remove write rights on the containers below CN=Public Key Services,CN=Services,CN=Configuration from every principal outside Tier 0.
  > - Set the owner of the objects to Enterprise Admins.
  > - Check inherited rights on CN=Services and CN=Configuration as well.
  > - Treat the computer objects and the local administrators of the CA servers as Tier 0.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Allow only Enterprise Admins (or a small Tier 0 PKI administration group) to write to the enterprise CA objects and the Public Key Services containers. Remove write, WriteDacl and WriteOwner rights and ownership from every other principal.
  > See also PKI-ESC1 to PKI-ESC3 (unsafe templates).
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-cs/certificate-template-concepts
  - https://posts.specterops.io/certified-pre-owned-d95910965cd2
- mitre:
  - T1649
  - T1222.001
- category: PKI
- postureWeight: 9.9

### PKI-ESC6

- id: PKI-ESC6
- title: CA accepts no names chosen by the requester (ESC6)
- area: PG10
- areas:
  - PG10
- status: pass
- raw: Pass
- label: Met
- severity: critical
- severityRank: 4
- summary: No CA accepts names chosen by the requester (CAs read: 1).
- cvss: 9.6
- affected: 0
- moreDetails: 0
- risk: Every user with an enrollment right can request a certificate for any identity, whatever the settings of the template are. This leads to the takeover of any account, including administrators.
- mitigation:
  > - Clear the flag with certutil -config "&lt;CA host>\&lt;CA name>" -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2 and restart the Certificate Services service.
  > - Review certificates issued with a subject alternative name that differs from the requester.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Remove EDITF_ATTRIBUTESUBJECTALTNAME2 from the policy EditFlags, then restart Certificate Services.
- collectionNote: The values are read from the CA configuration in the registry of the CA host (HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration). The Remote Registry service is needed for this.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-cs/certificate-template-concepts
  - https://posts.specterops.io/certified-pre-owned-d95910965cd2
- mitre:
  - T1649
- category: PKI
- postureWeight: 9.6

### PKI-ESC7

- id: PKI-ESC7
- title: CA Management Rights Held by Non-Administrators (ESC7)
- area: PG10
- areas:
  - PG10
- status: pass
- raw: Pass
- label: Met
- severity: critical
- severityRank: 4
- summary: Only PKI administrators hold ManageCA or ManageCertificates on the CA.
- cvss: 9.9
- affected: 0
- moreDetails: 0
- risk: The rights ManageCA and ManageCertificates on a certification authority allow changing the CA configuration or approving pending certificate requests (ESC7). Whoever holds them can have certificates issued for any identity, for example for Domain Admins, and sign in with them, regardless of password resets. Accounts with these rights therefore belong to Tier 0.
- mitigation:
  > - Remove ManageCA and ManageCertificates from every principal except the PKI administrators (Administrators, Domain Admins, Enterprise Admins and dedicated PKI admin groups that are themselves Tier 0).
  > - Prefer role separation with dedicated, Tier 0 PKI administrator and certificate manager groups.
  > - Review issued and pending requests for certificates that carry other subjects.
  > - Monitor changes to the CA configuration (events 4882, 4890, 4896).
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Remove ManageCA and ManageCertificates from every principal that is not a Tier 0 PKI administrator.
  > Keep necessary integration accounts (for example for smart card or token management) as a documented exception, restrict their rights to what is needed and treat them like Tier 0 accounts.
- collectionNote: The CA permissions are the value “Security” of the CA configuration in the registry of the CA host. ManageCA (0x1) and ManageCertificates (0x2) are checked for allow entries. Domain Admins, Enterprise Admins, Administrators and SYSTEM are expected holders.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-cs/certification-authority-role-based-administration
  - https://posts.specterops.io/certified-pre-owned-d95910965cd2
- mitre:
  - T1649
  - T1098
- category: PKI
- postureWeight: 9.9

### PKI-ESC11

- id: PKI-ESC11
- title: CA requires encrypted RPC requests (ESC11)
- area: PG10
- areas:
  - PG10
- status: pass
- raw: Pass
- label: Met
- severity: critical
- severityRank: 4
- summary: Every CA requires encrypted RPC requests (CAs read: 1).
- cvss: 9.6
- affected: 0
- moreDetails: 0
- risk: An attacker can force a server to authenticate, relay this authentication to the CA and receive a certificate for the server. If it is a domain controller, the domain can be taken over with it.
- mitigation:
  > - Enforce encryption with certutil -config "&lt;CA host>\&lt;CA name>" -setreg CA\InterfaceFlags +IF_ENFORCEENCRYPTICERTREQUEST and restart the Certificate Services service.
  > - Check that enrollment clients still work (Windows Server 2012 R2 and newer support the encrypted interface).
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Set IF_ENFORCEENCRYPTICERTREQUEST in the CA InterfaceFlags, then restart Certificate Services.
- collectionNote: The values are read from the CA configuration in the registry of the CA host (HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration). The Remote Registry service is needed for this.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-cs/certificate-template-concepts
  - https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/
- mitre:
  - T1649
  - T1557
- category: PKI
- postureWeight: 9.6

### AD-0102

- id: AD-0102
- title: Outdated trusts (usage and encryption)
- area: PG01
- areas:
  - PG01
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: The only trust is maintained, modern and uses AES.
- cvss: 8.0
- affected: 0
- moreDetails: 0
- risk: Trusts widen the blast radius of an attack: if a trusted environment is compromised, the attacker can reach this domain through it as well. Unused trusts or trusts without an owner are not monitored and therefore remain as an entry point. Without AES the trust uses weaker encryption (RC4) that is easier to attack. Unclear responsibilities delay containment during an incident.
- mitigation:
  > Step 1 — Establish governance for trusts
  > - Name a technical owner (directory services) and a business/application owner for every trust.
  > - Document for every trust its purpose and the resources used, the direction of authentication and the required trust attributes (selective authentication, SID filtering, TGT delegation).
  > Step 2 — Verify the actual usage
  > - Prove the usage through DC security logs, application configurations (service accounts, LDAP bind targets, SPNs) or the CMDB dependencies.
  > - Schedule trusts without confirmed usage for decommissioning.
  > Step 3 — Decommission unused trusts
  > - Agree the schedule with the stakeholders, remove routed name suffixes or conditional forwarders and delete the trust with supported tools.
  > - Afterwards watch for authentication failures that point to overlooked dependencies.
  > Step 4 — Maintain the trusts that are kept
  > - Verify regularly with netdom trust &lt;trusting> /domain:&lt;trusted> /verify and reset the trust secret in a maintenance window when needed (procedure matching type and direction, test authentication afterwards).
  > - Enable AES and confirm SID filtering, selective authentication and disabled TGT delegation again after every maintenance.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Remove trusts without a named owner or confirmed usage. Replace downlevel trusts by forest or external trusts. Enable AES for all remaining trusts (msDS-SupportedEncryptionTypes = 24).
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/plan/forest-design-models
  - https://learn.microsoft.com/windows-server/administration/windows-commands/netdom-trust
  - https://learn.microsoft.com/windows-server/identity/ad-ds/manage/component-updates/change-the-trust-password
- category: Trusts
- postureWeight: 8.0

### AD-0105

- id: AD-0105
- title: No remaining sIDHistory after migrations
- area: PG01
- areas:
  - PG01
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: No account carries sIDHistory entries of other domains.
- cvss: 8.2
- affected: 0
- moreDetails: 0
- risk:
  > sIDHistory is an attribute in which an account keeps its old SIDs after a migration so that old permissions are preserved.
  > Primary tier impact: Tier 0 / Tier 1 (privilege escalation across boundaries)
  > - Privilege carry-over: Residual elevated SIDs can keep privileged access alive unintentionally.
  > - Trust abuse potential: If trust hardening is weak, SID history can support cross-domain privilege injection patterns.
- mitigation:
  > - Establish an SID history lifecycle
  > - Treat SID history as temporary unless a documented exception exists.
  > - Implement a cleanup plan post-migration (remove SID history where no longer required).
  > - Constrain trust exposure
  > - Ensure SID filtering and selective authentication are configured appropriately for trusts (see AD-0101).
  > - Monitor and alert
  > - Alert on creation/modification of sIDHistory and on anomalous access patterns enabled by it.
  > - Use identity threat detection (e.g., Defender for Identity) to surface SID history risks.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Re-ACL resources to the current SIDs, then clear the attribute (Set-ADUser &lt;name> -Remove @{sidHistory=...}). Keep entries only for a documented, time-boxed migration.
  > See also AD-0104 (sIDHistory with SIDs of the own domain), AD-0317 (privileged SIDs in the SID history).
- references:
  - https://learn.microsoft.com/windows/win32/adschema/a-sidhistory
- category: Account Security
- postureWeight: 8.2

### AD-0111

- id: AD-0111
- title: Kerberos armoring (FAST) enabled
- area: PG01
- areas:
  - PG01
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: Kerberos armoring is enabled on the KDCs and on the clients.
- cvss: 7.4
- affected: 0
- details:
  - KDC armoring support (EnableCbacAndArmor) = 1 via GPO 'Default Domain Controllers Policy' (OU=Domain Controllers)
  - Client armoring support (EnableCbacAndArmor) = 1 via GPO 'Default Domain Policy' (DC=lab)
  - KDC armoring level (CbacAndArmorLevel) = 1 via GPO 'Default Domain Controllers Policy' (OU=Domain Controllers)
- moreDetails: 0
- risk: Kerberos armoring (FAST) builds a protected channel around Kerberos authentication. Without it an attacker close to the network can capture the pre-authentication and attack it offline or tamper with requests. This affects above all Tier 0 accounts and servers in networks where attackers can gain network access. The resilience of the identity layer drops, although the feature is already part of Windows.
- mitigation:
  > Step 1 — Readiness assessment
  > - Confirm domain/forest functional levels and DC OS versions meet prerequisites for your intended armoring deployment scope.
  > - Identify client populations:
  > - Modern Windows clients (good candidates).
  > - Legacy clients (plan staged or excluded deployment with compensating controls).
  > - Confirm Kerberos encryption posture:
  > - Ensure AES support is in place; address RC4/DES before broad enforcement where feasible.
  > Step 2 — Stage policies: enable support before enforcement
  > - Create a dedicated GPO for Kerberos armoring settings.
  > - Apply to a pilot OU with modern clients and a controlled set of servers.
  > - Configure:
  > - KDC support policy on DCs (Domain Controllers OU scope).
  > - Kerberos client support policy on endpoints/servers in the pilot scope.
  > Step 3 — Validate pilot
  > - Confirm authentication success for:
  > - Interactive sign-in.
  > - File/service access (Kerberos tickets issued and accepted).
  > - Monitor DC logs for Kerberos-related errors during the pilot window.
  > - If issues arise:
  > - Identify specific client/app limitations.
  > - Adjust scope rather than disabling globally.
  > Step 4 — Expand scope
  > - Roll out by OU/site in waves:
  > - Tier 1 servers and admin workstations.
  > - Tier 2 endpoints.
  > - Tier 0 management hosts/PAWs (after validation).
  > - Maintain an exception register for hosts that cannot support armoring yet.
  > Step 5 — Maintain and monitor
  > - Keep policy settings under configuration management and alert on drift.
  > - Combine with ongoing Kerberos hygiene:
  > - AES-only roadmap.
  > - krbtgt rotation processes.
  > - Delegation hardening and monitoring.
  > Rollback considerations
  > - Roll back by OU/site if a compatibility issue is discovered, and remediate the specific legacy dependency before reintroducing armoring.
- remediation: Keep armoring enabled on KDCs and clients. After a successful validation raise the KDC setting to “Always provide claims” or “Fail unarmored authentication requests” and check the compatibility of older clients while doing so.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/manage/how-to-configure-protected-accounts
  - https://learn.microsoft.com/windows-server/security/kerberos/kerberos-armoring-overview
  - https://learn.microsoft.com/windows/client-management/mdm/policy-csp-admx-kdc
  - https://learn.microsoft.com/windows-server/security/kerberos/whats-new-in-kerberos-authentication
- category: Domain Configuration
- postureWeight: 7.4

#### table

| Finding |
| --- |
| KDC armoring support (EnableCbacAndArmor) = 1 via GPO 'Default Domain Controllers Policy' (OU=Domain Controllers) |
| Client armoring support (EnableCbacAndArmor) = 1 via GPO 'Default Domain Policy' (DC=lab) |
| KDC armoring level (CbacAndArmorLevel) = 1 via GPO 'Default Domain Controllers Policy' (OU=Domain Controllers) |

- more: 0

### AD-0209

- id: AD-0209
- title: No passwords in the attributes “description” or “info”
- area: PG02
- areas:
  - PG02
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: No description or info attribute of an account reads like a password.
- cvss: 8.1
- affected: 0
- moreDetails: 0
- risk: The attributes “description” and “info” are readable for every authenticated user. If a password is stored there, for example an initial password, every domain user can read it and take over the account. For service and administrator accounts this quickly leads to privilege escalation.
- mitigation:
  > - Change the password of every listed account and clear the attribute.
  > - Keep initial passwords out of the directory: hand them over in a password manager or let the user set the first password at the first logon.
  > - Use group managed service accounts for services so that nobody has to note a password.
  > - Add a review of description and info to the joiner and mover process.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Change the password of each listed account, clear the attribute and hand over initial passwords outside the directory.
  > See also AD-0210 (retrievable passwords in directory attributes and GPP), AD-0905 (GPP passwords (cpassword) in SYSVOL).
- collectionNote: Only the names of the attributes that look like a password (for example “password: Welcome1”) are evaluated. The text itself is never stored or shown.
- references:
  - https://attack.mitre.org/techniques/T1552/
- mitre:
  - T1552
  - T1087.002
- category: Account Security
- postureWeight: 8.1

### AD-0211

- id: AD-0211
- title: No pre-created computer accounts with a guessable password
- area: PG02
- areas:
  - PG02
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: No pre-created computer account that has never signed in has the flag "no password required".
- cvss: 7.5
- affected: 0
- moreDetails: 0
- risk: Pre-created (pre-staged) computer accounts often have a guessable password, usually the computer name. An attacker can authenticate as the computer with it, take over the account and advance further through the trust relationships of the computer.
- mitigation:
  > - Reset the password of every listed account to a long random value (Set-ADAccountPassword -Reset) or delete the account when the computer no longer exists.
  > - Join computers with a non-privileged account that has the right to join, instead of pre-creating accounts with the pre-Windows 2000 option.
  > - Remove PASSWD_NOTREQD from the other accounts (Set-ADComputer -PasswordNotRequired $false).
  > - Prevent users from creating accounts by setting ms-DS-MachineAccountQuota to 0.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Reset the password of each listed account to a random value or delete the account, join computers with a delegated joining account, and remove PASSWD_NOTREQD.
  > See also AD-0207 (flag PASSWD_NOTREQD on all enabled accounts).
- collectionNote: A pre-created account has PASSWD_NOTREQD (0x20) set and has never been used for a logon. Joined computers always carry a logon timestamp and a machine-generated password. The check cannot test the password, which would mean authenticating as the computer; the combination of the flag and a missing logon is what identifies the candidates.
- references:
  - https://learn.microsoft.com/troubleshoot/windows-server/identity/useraccountcontrol-manipulate-account-properties
- mitre:
  - T1078.002
  - T1110.001
- category: Account Security
- postureWeight: 7.5

### AD-0305

- id: AD-0305
- title: Nested Groups in Privileged Groups
- area: PG03
- areas:
  - PG03
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: No unexpected group nesting in privileged groups.
- cvss: 8.5
- affected: 0
- moreDetails: 0
- risk: Members of a nested group inherit all rights of the privileged group without being listed there. Whoever may manage the subgroup or add members to it can thereby obtain Tier 0 rights indirectly. The actual membership is hard to oversee, and tier boundaries blur.
- mitigation:
  > - Flatten privileged groups where possible:
  > - Prefer direct, named user membership for Tier-0 groups.
  > - If a nested group is required, it should be a tightly controlled “role group” with small scope, documented purpose, and strong change control.
  > - Separate roles by tier:
  > - Create tier-specific admin role groups (Tier-0 AD admins, Tier-1 server admins, Tier-2 workstation admins).
  > - Ensure tier-specific groups are not nested into higher tiers.
  > - Implement governance:
  > - Require approval workflows for privileged membership changes (ticketing, peer review).
  > - Run scheduled access reviews and immediately remove stale members.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Replace nested groups by direct, individually approved members, or reduce the nested group to a Tier 0 group whose owners and managers are Tier 0 as well. Review membership regularly.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/implementing-least-privilege-administrative-models
- category: Privileged Access
- postureWeight: 8.5

### AD-0306

- id: AD-0306
- title: Stale or Disabled Accounts in Privileged Groups
- area: PG03
- areas:
  - PG03
  - PG04
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: All effective members of privileged groups are enabled and recently active.
- cvss: 8.7
- affected: 0
- moreDetails: 0
- risk: Privileged groups such as Domain Admins or Administrators grant far-reaching rights. Members that are disabled, orphaned (no longer resolvable) or unused for a long time are no longer maintained and monitored. An attacker can take over or re-enable such accounts unnoticed and keeps privileged access through them for good. “Disabled” is no security boundary, because accounts can be enabled again with the corresponding rights.
- mitigation:
  > - Immediate clean-up:
  > - Remove stale identities from privileged groups first; do not rely on “disabled” as a security boundary.
  > - Establish a privileged identity lifecycle:
  > - Time-bound privileged elevation (e.g., via PIM/JIT where available).
  > - Mandatory periodic re-approval for privileged membership.
  > - Improve offboarding controls:
  > - Automate removal from privileged groups during offboarding.
  > - Ensure break-glass accounts are documented separately and monitored, not mixed with normal users.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Remove disabled, orphaned and members unused for more than 90 days from all privileged groups. Then introduce a recurring access review (recertification) of the privileged groups.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory
- category: Privileged Access
- postureWeight: 8.7

### AD-0307

- id: AD-0307
- title: No computer accounts in privileged groups
- area: PG03
- areas:
  - PG03
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: No computer account is a direct member of a privileged group.
- cvss: 7.8
- affected: 0
- moreDetails: 0
- risk: A computer account in a privileged group gives the computer the rights of the group. Whoever takes over the machine, for example as local administrator or SYSTEM, can abuse its computer account and gains privileged access in the domain.
- mitigation:
  > - Remove the computer accounts from the group and grant the rights the software needs on the objects it uses instead.
  > - Where the group is needed, use a group managed service account that only the Tier 0 hosts may retrieve.
  > - Treat the machine as Tier 0 for as long as it stays in the group.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Remove the computer accounts from the privileged groups, or replace them by managed service accounts that only Tier 0 hosts may use.
- collectionNote: Direct members are evaluated. Group managed service accounts are left out, because AD-0808 assesses who may retrieve their password.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-b--privileged-accounts-and-groups-in-active-directory
- mitre:
  - T1078.002
  - T1098
- category: Privileged Access
- postureWeight: 7.8

### AD-0310

- id: AD-0310
- title: Foreign Principals in Privileged Groups
- area: PG03
- areas:
  - PG03
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: No privileged group has members from other domains or forests.
- cvss: 7.5
- affected: 0
- moreDetails: 0
- risk: Foreign security principals are accounts of other domains or forests that are members of a privileged group of this domain. The security of this group therefore depends on the protection of the foreign domain: if an account is compromised there, the attacker gains privileged rights here, in the worst case up to Tier 0. In addition the membership is hard to trace from here, because the names cannot be resolved without access to the other domain.
- mitigation: Review every foreign member: remove those that are no longer needed, replace direct memberships by dedicated administrative accounts in this domain, and make sure the other domain is protected to the same standard (SID filtering, selective authentication, Tier 0 separation).
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Remove foreign members from privileged groups or move the administration to accounts of this domain.
- collectionNote: Foreign security principals are the objects in CN=ForeignSecurityPrincipals. The number per group comes from the membership of the privileged groups.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory
- mitre:
  - T1078.002
  - T1199
- category: Privileged Access
- postureWeight: 7.5

### AD-0311

- id: AD-0311
- title: No hidden group membership through the primary group
- area: PG03
- areas:
  - PG03
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: Every account uses its default primary group.
- cvss: 7.2
- affected: 0
- moreDetails: 0
- risk: The primary group of an account (primaryGroupID) is not shown in the member list of a group. If a privileged group is set as the primary group, the account receives its rights without appearing in the group. This is a hidden way to keep privileged rights.
- mitigation:
  > - Set the primary group of every listed account back to Domain Users (513) for people or Domain Computers (515) for machines, after adding the account to the group explicitly where the access is needed.
  > - Include primaryGroupID in privileged-account reviews and add its change to monitoring (event 5136 for primaryGroupID).
  > - Resolve effective membership with a tool that reads the token groups instead of the member attribute.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Reset the primary group of the listed accounts to the default and grant any needed access through an explicit group membership.
- collectionNote: Accounts whose primary group was not collected are ignored. For people 513 (Domain Users) and for guests 514 are expected; computers use 515, domain controllers 516 and read-only domain controllers 521.
- references:
  - https://learn.microsoft.com/windows/win32/adschema/a-primarygroupid
- category: Privileged Access
- postureWeight: 7.2

### AD-0313

- id: AD-0313
- title: Too Many Privileged Accounts or Old Administrator Passwords
- area: PG03
- areas:
  - PG03
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: 4 enabled accounts hold Tier 0 membership and their passwords changed within a year.
- cvss: 7.5
- affected: 0
- moreDetails: 0
- risk: Every permanently privileged account is an additional target: if its credentials are stolen, domain rights are reached. The more such accounts exist, the larger the attack surface. Old administrator passwords increase the probability that they have already leaked, been cracked or are stored in legacy systems.
- mitigation:
  > - List the enabled members of Domain Admins, Enterprise Admins, Schema Admins and Administrators and have an owner confirm each one.
  > - Remove accounts that do not need permanent membership; use time-limited elevation for occasional tasks.
  > - Rotate administrator passwords at least yearly (immediately after staff changes) and prefer long random passphrases kept in a vault.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Reduce permanent Tier 0 membership to the smallest set that can run the domain and rotate the passwords of the accounts that remain.
  > See also AD-0301 (members of the group Domain Admins), AD-1103 (Tier 0 accounts without just-in-time or PAW protection), AD-0312 (built-in administrator account (RID 500)).
- collectionNote: Membership is counted through nested groups. Disabled accounts are handled separately in AD-0306 and AD-0502. Enabled service accounts are counted, but excluded from the password age test.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory
- category: Privileged Access
- postureWeight: 7.5

### AD-0317

- id: AD-0317
- title: No privileged SIDs in the SID history
- area: PG03
- areas:
  - PG03
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: No account carries a privileged SID in its sIDHistory.
- cvss: 8.8
- affected: 0
- moreDetails: 0
- risk: sIDHistory is an attribute in which an account keeps old SIDs after a migration. If it contains a privileged SID (for example Domain Admins, Enterprise Admins), the account receives its rights without being a member of the group. The rights are not visible in the groups and are also honoured from foreign domains if the trust does not filter SIDs. This is a well-known way of hidden persistence.
- mitigation:
  > - Clear the sIDHistory of every listed account (Set-ADUser -Clear sIDHistory) after confirming that nothing depends on it.
  > - Add the attribute to monitoring: any change to sIDHistory outside a migration project is an alert.
  > - Review who can write sIDHistory; the right is normally reserved for the migration account.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Clear the privileged SIDs from the sIDHistory of the listed accounts and investigate who put them there.
  > See also AD-0104 (sIDHistory with SIDs of the own domain), AD-0105 (sIDHistory with SIDs of foreign domains after migrations).
- collectionNote: The built-in groups with administrative power and the well-known privileged RIDs (500, 502, 512, 516, 518–521, 526, 527) of every domain are checked.
- references:
  - https://learn.microsoft.com/windows/win32/adschema/a-sidhistory
- category: Account Security
- postureWeight: 8.8

### AD-0319

- id: AD-0319
- title: Operator groups protected by AdminSDHolder
- area: PG03
- areas:
  - PG03
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: No operator group is exempt from AdminSDHolder protection.
- cvss: 7.2
- affected: 0
- moreDetails: 0
- risk: The process AdminSDHolder/SDProp protects members of privileged groups against permission changes. Through the 16th character of dSHeuristics the operator groups can be excluded from it. Their members can then be changed through delegated or inherited permissions, which allows privilege escalation.
- mitigation:
  > - Read dSHeuristics from CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration.
  > - Set the 16th character back to 0 (or remove the attribute if no other flag is needed).
  > - Run SDProp (RunProtectAdminGroupsTask) and review the permissions of the operator group members, then empty the groups where possible.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Reset the AdminSDExMask character of dSHeuristics to 0 and force SDProp to reapply the protection.
  > See also AD-0302 (members of the operator groups), AD-0303 (members of Backup Operators).
- collectionNote: The 16th character of dSHeuristics is a hexadecimal digit: bit 1 Account Operators, 2 Server Operators, 4 Print Operators, 8 Backup Operators. A missing or shorter attribute means no exclusion.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory
- category: Domain Configuration
- postureWeight: 7.2

### AD-0320

- id: AD-0320
- title: Entra Connect Synchronisation Accounts Over-Privileged or Unmanaged
- area: PG03
- areas:
  - PG03
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: The synchronisation account holds no privileged group membership and no rights beyond directory synchronisation.
- cvss: 8.5
- affected: 0
- moreDetails: 0
- risk: The account MSOL_… synchronises identities between Active Directory and Entra ID. It holds far-reaching rights in the domain (replication, password and attribute write rights). Whoever takes over the account or the Connect server can read password hashes, change accounts and, through the synchronisation, also control Entra ID. A password unchanged for a long time extends the window for abuse.
- mitigation:
  > - Treat the sync server as privileged infrastructure:
  > - Place it in an appropriate tier (commonly Tier 0/1) with strict admin access from hardened admin endpoints only.
  > - Enforce least privilege for connector accounts:
  > - Ensure the AD connector has only the rights required for directory synchronization (avoid broad or full admin rights).
  > - Hardening and monitoring:
  > - Apply server hardening baselines, strong EDR, and credential theft mitigations.
  > - Monitor configuration changes to sync rules and connectors as privileged changes.
  > - Operational resilience:
  > - Use staging mode for redundancy and controlled failover.
  > - Document recovery procedures and secure backups of configuration.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Treat the account and the Connect server like Tier 0: (1) Remove the account from privileged groups and restrict its rights to what is needed (directory replication and the password and attribute write rights of the enabled features). (2) Rotate the connector password with the Entra Connect cmdlets. (3) Delete accounts of decommissioned Connect servers. (4) Restrict the sign-in locations and monitor the usage.
- references:
  - https://learn.microsoft.com/entra/identity/hybrid/connect/reference-connect-accounts-permissions
- category: Privileged Access
- postureWeight: 8.5

### AD-0403

- id: AD-0403
- title: Dormant Domain Controller Accounts
- area: PG04
- areas:
  - PG04
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: All 2 domain controller accounts logged on within 45 days and changed their password within 90 days.
- cvss: 7.2
- affected: 0
- moreDetails: 0
- risk: Domain controller accounts that are no longer used or whose machine password does not rotate point to decommissioned domain controllers or domain controllers that no longer replicate. Orphaned DC objects remain as trusted Tier 0 accounts. Whoever knows their password can impersonate a domain controller and inject changes into the directory.
- mitigation:
  > - Confirm with the owner whether the controller is still needed. If not, demote it or run a metadata cleanup and delete the account.
  > - For a controller that is running, check replication (repadmin /replsummary) and reset the machine password with netdom resetpwd.
  > - Keep a list of expected domain controllers and compare it with the directory regularly.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Remove domain controllers that no longer exist (metadata cleanup) and repair the secure channel of those that are still running.
- collectionNote: The last sign-in comes from lastLogonTimestamp (accuracy about 14 days, threshold 45 days). Read-only domain controllers are included.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/deploy/ad-ds-metadata-cleanup
- category: Operations
- postureWeight: 7.2

### AD-0503

- id: AD-0503
- title: No Duplicate SPNs
- area: PG05
- areas:
  - PG05
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: No duplicate SPNs found.
- cvss: 7.7
- affected: 0
- moreDetails: 0
- risk: Kerberos cannot decide which key belongs to a duplicate SPN. Logons to the service fail or fall back to the weaker NTLM. An attacker who can write SPNs can use the same effect to disturb a service on purpose.
- mitigation: Find out which account runs the service, remove the SPN from all other accounts (setspn -D) and register new SPNs only with setspn -S, which refuses duplicates.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Remove the SPN from every account except the one that runs the service (setspn -D) and register new SPNs with the duplicate check (setspn -S).
  > See also AD-0505 (duplicate computer objects).
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/manage/component-updates/spn-and-upn-uniqueness
  - https://learn.microsoft.com/windows-server/administration/windows-commands/setspn
  - https://learn.microsoft.com/windows-server/identity/ad-ds/manage/how-to-configure-spn
- category: Operations
- postureWeight: 7.7

### AD-0602

- id: AD-0602
- title: Patch management of the domain controllers (update source and WSUS security)
- area: PG06
- areas:
  - PG06
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: Domain controllers use the update server https://wsus.lab.local:8531 over a protected channel by GPO 'Default Domain Controllers Policy' (OU=Domain Controllers).
- cvss: 8.1
- affected: 0
- details:
  - Installed updates are not readable from the directory; verify patch compliance with the update management tool.
- moreDetails: 0
- risk:
  > - Security impact: Increased probability of DC remote code execution or privilege escalation via known vulnerabilities.
  > - Tier 0 impact: Direct forest compromise potential.
  > - Business impact: Major outages and incident recovery cost if DCs are exploited.
- mitigation:
  > - Establish a DC patching policy with explicit timelines
  > - Define categories (critical/security vs feature).
  > - Set maximum deployment windows (e.g., critical security updates to DCs within X days).
  > - Implement staged rollout
  > - Ring 0: lab/staging DCs or representative test servers.
  > - Ring 1: non-critical production servers.
  > - Ring 2: production DCs (Tier 0) with change window and rollback plan.
  > - Document emergency patch procedure for actively exploited vulnerabilities.
  > - Secure WSUS (if used)
  > - Enforce HTTPS for WSUS communications and management endpoints.
  > - Issue and manage WSUS TLS certificates via enterprise PKI with appropriate lifecycle controls.
  > - Lock down WSUS administration:
  > - Limit who can approve updates.
  > - Separate WSUS admin from Domain Admin wherever possible.
  > - Apply Windows/IIS hardening baselines to the WSUS host.
  > - Verify code-signing and update integrity controls
  > - Ensure update content is validated and not served from insecure channels.
  > - Avoid proxying updates through systems that can be modified by untrusted users.
  > - Operationalize compliance reporting
  > - Produce evidence-based reporting for:
  > - Missing security updates on DCs.
  > - Failed update installations.
  > - Reboot pending status.
  > - Alert on deviations from policy.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Point domain controllers at a WSUS server over HTTPS (https://server:8531) with a certificate from the enterprise PKI, never disable automatic updates, patch domain controllers within a defined window after a test ring and monitor patch compliance with the update management tool (WSUS, Configuration Manager or Intune).
- references:
  - https://learn.microsoft.com/windows-server/administration/windows-server-update-services/deploy/2-configure-wsus
  - https://csrc.nist.gov/publications/detail/sp/800-40/rev-4/final
- category: Operations
- postureWeight: 8.1

#### table

| Finding |
| --- |
| Installed updates are not readable from the directory; verify patch compliance with the update management tool. |

- more: 0

### AD-0606

- id: AD-0606
- title: NTLM Restriction Program Not Implemented
- area: PG06
- areas:
  - PG06
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: NTLM usage is audited and restricted on the domain controllers.
- cvss: 7.5
- affected: 0
- details:
  - Audit incoming NTLM traffic = 2 via GPO 'Default Domain Controllers Policy' (OU=Domain Controllers)
  - Audit NTLM authentication in this domain: not configured by Group Policy
  - Restrict incoming NTLM traffic = 1 via GPO 'Default Domain Controllers Policy' (OU=Domain Controllers)
  - Restrict outgoing NTLM traffic to remote servers: not configured by Group Policy
- moreDetails: 0
- risk: NTLM is an outdated authentication method that can be relayed (NTLM relay) and abused through pass-the-hash. Without auditing and restriction it is unknown which systems use NTLM. Attackers can intercept and relay sign-ins of privileged accounts. This can lead up to the compromise of the forest and ease the spread of ransomware.
- mitigation:
  > - Establish an NTLM reduction program
  > - Define a target state: “NTLM only by explicit exception; no NTLM to Tier 0 paths.”
  > - Enable auditing first
  > - Turn on domain-level NTLM auditing to build a dependency inventory.
  > - Centralize results and map usage by app/host/user.
  > - Constrain outgoing NTLM
  > - Restrict outgoing NTLM to explicitly approved servers only.
  > - Maintain a tightly controlled exception list with ownership and review cadence.
  > - Progressively restrict incoming NTLM
  > - Move from permissive → audit → deny for inbound NTLM where feasible, with staged enforcement per tier/OU.
  > - Replace dependencies
  > - Migrate apps to Kerberos, modern auth, or certificate-based auth; fix SPNs and DNS to reduce “Kerberos fails → NTLM fallback”.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Phase 1: enable 'Restrict NTLM: Audit incoming NTLM traffic' and 'Audit NTLM authentication in this domain' on the domain controllers and review the NTLM operational log. Phase 2: add exceptions for the remaining dependencies. Phase 3: set 'Restrict NTLM: Incoming NTLM traffic' to deny (domain accounts first, then all) and restrict outgoing NTLM.
  > See also AD-0605 (LAN Manager authentication level), AD-0610 (Group Policies that enable legacy protocols).
- references:
  - https://learn.microsoft.com/windows-server/security/kerberos/ntlm-overview
  - https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-incoming-ntlm-traffic
  - https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-outgoing-ntlm-traffic-to-remote-servers
  - https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/network-security-restrict-ntlm-audit-ntlm-authentication-in-this-domain
  - https://attack.mitre.org/techniques/T1557/001/
- mitre:
  - T1557.001
- category: Infrastructure Security
- postureWeight: 7.5

#### table

| Object | Finding |
| --- | --- |
|  | Audit incoming NTLM traffic = 2 via GPO 'Default Domain Controllers Policy' (OU=Domain Controllers) |
| Audit NTLM authentication in this domain | not configured by Group Policy |
|  | Restrict incoming NTLM traffic = 1 via GPO 'Default Domain Controllers Policy' (OU=Domain Controllers) |
| Restrict outgoing NTLM traffic to remote servers | not configured by Group Policy |

- more: 0

### AD-0612

- id: AD-0612
- title: Legacy TLS Versions on LDAPS and Certificate Services Endpoints
- area: PG06
- areas:
  - PG06
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: None of the 2 probed endpoints accepts TLS 1.0 or 1.1 (protocol versions the assessing host cannot offer are reported separately).
- cvss: 7.4
- affected: 0
- moreDetails: 0
- risk: TLS 1.0 and 1.1 are considered outdated and insecure. If LDAPS or CA endpoints accept these versions, an attacker in the network can downgrade the connection to a weak version and read or modify credentials or directory data. Domain controllers and PKI services are affected, that is Tier 0 systems.
- mitigation:
  > Step 1 — Inventory and dependency discovery
  > - Identify all Schannel-backed endpoints in scope:
  > - LDAPS endpoints (636) if used.
  > - AD CS web enrollment (IIS) and CEP/CES endpoints.
  > - Identify client populations and compatibility needs:
  > - Legacy OS, embedded devices, third-party systems.
  > - Establish a rollback plan:
  > - Registry changes may require service restart or reboot to fully apply.
  > Step 2 — Stage TLS hardening (pilot first)
  > - In a pilot OU/site/environment:
  > - Disable TLS 1.0 and TLS 1.1 for Schannel server and client roles where compatible.
  > - Ensure TLS 1.2 remains enabled; enable TLS 1.3 where supported and appropriate.
  > - Restart affected services (and reboot if required) to ensure new credential handles are acquired.
  > - Validate:
  > - LDAPS binds (if used).
  > - Certificate enrollment flows.
  > - Any dependent application connectivity.
  > Step 3 — Roll out to AD CS and directory servers with controlled sequencing
  > - Apply to AD CS endpoints first if they are more isolated and easier to test, or to a subset of servers where you can validate quickly.
  > - Expand in waves:
  > - AD CS enrollment servers (web enrollment / CEP/CES).
  > - LDAPS endpoints (DCs) where LDAPS is operationally required.
  > - For each wave:
  > - Validate with representative clients.
  > - Monitor TLS negotiation errors and application failures.
  > Step 4 — Combine with cipher suite governance
  > - Manage cipher suite order using supported Windows mechanisms (security baseline alignment).
  > - Avoid enabling weak ciphers for “quick fixes”; instead, modernize the client dependency.
  > Step 5 — Monitoring and continuous assurance
  > - Track TLS protocol usage at the endpoint:
  > - Prefer telemetry at load balancers/IIS logs or equivalent where available.
  > - Alert on:
  > - Re-enablement of TLS 1.0/1.1.
  > - Unexpected endpoints exposed to untrusted networks.
  > Rollback considerations
  > - If a critical legacy dependency breaks, roll back only for the required endpoint while you implement a modernization plan (update client, add a compatibility proxy in a controlled segment, or replace the dependency). Re-enabling TLS 1.0/1.1 broadly is not an acceptable steady-state.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Disable TLS 1.0 and TLS 1.1 (and SSL 3.0) in the SCHANNEL protocol settings of the domain controllers and CA hosts (Group Policy or registry under HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols), keep TLS 1.2 enabled and test dependent clients first with the Schannel logging events.
  > See also AD-0610 (Group Policies that enable legacy protocols).
- references:
  - https://learn.microsoft.com/windows-server/security/tls/tls-registry-settings
  - https://learn.microsoft.com/windows/win32/secauthn/tls-10-11-deprecation-in-windows
  - https://support.microsoft.com/en-us/topic/kb5017811-manage-transport-layer-security-tls-1-0-and-1-1-after-default-behavior-change-on-september-20-2022-e95b1b47-9c7c-4d64-9baf-610604a64c3e
- category: Infrastructure Security
- postureWeight: 7.4

### AD-0618

- id: AD-0618
- title: LSASS Protections Not Enforced by Policy
- area: PG06
- areas:
  - PG06
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: LSA protection and Credential Guard are enabled domain-wide.
- cvss: 8.8
- affected: 0
- moreDetails: 0
- risk: LSASS is the Windows process in which credentials reside in memory. Without LSA protection (RunAsPPL) and Credential Guard, attackers with administrator rights can read password hashes and tickets and take over privileged accounts with them. This is particularly critical on administrative workstations and management servers (Tier 0–1).
- mitigation:
  > - Implement a dedicated admin workstation model:
  > - Tier-0 administration must occur only from hardened PAWs/SAWs.
  > - Block Tier-0 admin logons from standard endpoints via GPO/user rights.
  > - Enable credential isolation controls:
  > - Credential Guard where supported.
  > - LSASS protection (RunAsPPL) and attack surface reduction controls.
  > - Reduce token exposure:
  > - Enforce “Restricted Admin” / Remote Credential Guard where applicable for RDP-based administration.
  > - Minimize persistent privileged sessions; prefer JIT elevation and task-based access.
  > - Detect and respond:
  > - Alert on credential dumping indicators, suspicious access to LSASS, and unexpected admin logons outside Tier-0 endpoints.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Enable 'Configure LSASS to run as a protected process' (RunAsPPL = 1 or 2) and Credential Guard ('Turn On Virtualization Based Security', Credential Guard configuration) on all supported computers, starting with administrative workstations and servers, and make sure WDigest UseLogonCredential is 0.
- references:
  - https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection
- category: Group Policy
- postureWeight: 8.8

### AD-0701

- id: AD-0701
- title: No unconstrained Kerberos delegation (TRUSTED_FOR_DELEGATION, user accounts)
- area: PG07
- areas:
  - PG07
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: No user account with unconstrained delegation was found.
- cvss: 8.5
- affected: 0
- moreDetails: 0
- risk:
  > Security impact: Ticket theft, credential replay (Pass-the-Ticket), lateral movement, potential privilege escalation.
  > Tier implications:
  > - Tier 0: Unconstrained delegation on or accessed by Tier 0 is a critical path to forest compromise.
  > - Tier 1/2: Enables lateral movement; can escalate to Tier 0 via credential harvesting.
  > Business impact: Full domain compromise, data breach, service disruption, ransomware propagation.
- mitigation:
  > - Inventory and tier analysis
  > - Enumerate all unconstrained delegation objects.
  > - Determine if any Tier 0 accounts ever authenticate to these hosts (explicitly forbidden in a Tiering model).
  > - Disable unconstrained delegation
  > - For computers: clear “Trust this computer for delegation to any service (Kerberos only)”.
  > - For service accounts: clear “Trust this user for delegation to any service (Kerberos only)”.
  > PowerShell examples:
  > # Disable unconstrained delegation on a computer
  > Set-ADComputer -Identity &lt;ComputerName> -TrustedForDelegation $false
  > # For user/service accounts, use Set-ADAccountControl where applicable
  > Set-ADAccountControl -Identity &lt;SamAccountName> -TrustedForDelegation $false
  > - Replace with constrained delegation (KCD) or resource-based constrained delegation (RBCD)
  > - If delegation is required, move to constrained patterns with explicit service scoping.
  > - Apply least-privilege principals, per-service constraints, and Tier boundary compliance.
  > - Prevent privileged delegation exposure
  > - Mark Tier 0 accounts as “Account is sensitive and cannot be delegated” where operationally feasible.
  > - Ensure Tier 0 logons only occur on Tier 0 systems (PAWs/secure admin hosts).
  > - Monitoring
  > - Monitor for changes to delegation-related flags and attributes (Directory Service Changes auditing).
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Remove unconstrained delegation from service accounts. Where delegation is required, use constrained delegation or resource-based constrained delegation with minimal scope. Harden Tier 0 accounts by prohibiting delegation.
  > See also AD-0702 (constrained and resource-based delegation of user accounts), AD-0703 (delegation of computer accounts), AD-0704 (privileged accounts that can be delegated).
- references:
  - https://learn.microsoft.com/windows-server/security/kerberos/kerberos-constrained-delegation-overview
  - https://attack.mitre.org/techniques/T1558/
  - https://attack.mitre.org/techniques/T1550/003/
  - https://learn.microsoft.com/windows-server/security/kerberos/kerberos-delegation-overview
- mitre:
  - T1558
  - T1550.003
- category: Account Security
- postureWeight: 8.5

### AD-0805

- id: AD-0805
- title: Domain controller objects controlled by Tier 0 principals only
- area: PG08
- areas:
  - PG08
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: The 2 domain controller objects are owned and controlled by Tier 0 principals only.
- cvss: 8.8
- affected: 0
- moreDetails: 0
- risk: Whoever owns or controls a domain controller object can change its attributes and permissions, for example add resource-based delegation or reset the account, and thereby take over the domain controller.
- mitigation:
  > - Take ownership of the listed objects with a Tier 0 group (for example Domain Admins) and remove the explicit entries of other principals.
  > - Promote domain controllers with a Tier 0 account so that the owner is an administrator group.
  > - Review the permissions of the Domain Controllers OU for inherited delegations (AD-0804).
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Make Domain Admins the owner of every domain controller object and remove explicit rights of non-Tier-0 principals.
- collectionNote: Only explicit entries and the owner are evaluated. Rights inherited from the OU Domain Controllers belong to the check of OU delegation (AD-0804). Self rights and read access are ignored.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/best-practices-for-securing-active-directory
- category: Privileged Access
- postureWeight: 8.8

### AD-0808

- id: AD-0808
- title: LAPS and gMSA passwords readable by authorised principals only
- area: PG08
- areas:
  - PG08
  - PG05
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: No unexpected principal can read the LAPS passwords or retrieve the password of a privileged managed service account.
- cvss: 8.1
- affected: 0
- moreDetails: 0
- risk: LAPS passwords (local administrator passwords) and gMSA passwords (passwords of group managed service accounts) are stored in the directory. Whoever may read them can sign in as local administrator of the corresponding computers or as the service account. If the read rights are too broad, an attacker with a single account quickly becomes administrator on many systems, with privileged gMSAs up to Tier 0.
- mitigation:
  > - Grant the LAPS read right per OU to a small, named group of administrators who work at the tier of that OU (Set-LapsADReadPasswordPermission or Set-AdmPwdReadPasswordPermission), never to Authenticated Users, Domain Users or Domain Computers.
  > - Remove the entries that are set on the domain root or on a Tier 0 OU.
  > - Keep gMSAs out of privileged groups; where one must be in, limit msDS-GroupMSAMembership to the Tier 0 hosts that run the service (Set-ADServiceAccount -PrincipalsAllowedToRetrieveManagedPassword).
  > - Re-run the check after every change of the delegation.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Limit the LAPS read right to named administrators of the same tier, remove it from the domain root and from broad groups, and restrict the password readers of every privileged gMSA to the Tier 0 hosts that run it.
- collectionNote: The LAPS attributes are confidential: reading them needs the extended right CONTROL_ACCESS together with read access to the attribute. Delegations therefore appear as entries whose object type is the schema GUID of the attribute (or as all extended rights). The readers of a gMSA password are the access control list of msDS-GroupMSAMembership.
- references:
  - https://learn.microsoft.com/windows-server/identity/laps/laps-concepts-overview
  - https://learn.microsoft.com/windows-server/security/group-managed-service-accounts/group-managed-service-accounts-overview
- mitre:
  - T1555
  - T1078.002
- category: Privileged Access
- postureWeight: 8.1

### AD-0907

- id: AD-0907
- title: AlwaysInstallElevated not enabled
- area: PG09
- areas:
  - PG09
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: AlwaysInstallElevated is not enabled by Group Policy.
- cvss: 7.8
- affected: 0
- moreDetails: 0
- risk: If AlwaysInstallElevated is enabled, Windows Installer installs every MSI package with SYSTEM rights, even when an ordinary user starts it. An attacker thereby turns ordinary code execution into code with SYSTEM rights on the endpoint, can read credentials and move on.
- mitigation:
  > - Disable AlwaysInstallElevated in both scopes
  > - Ensure GPO sets the policy to Disabled for both Computer and User configuration.
  > - Constrain software installation pathways
  > - Use managed deployment and disable ad-hoc MSI elevation patterns.
  > - Use application control (AppLocker / WDAC) and restrict MSI execution where appropriate.
  > - Detect and respond
  > - Alert on new AlwaysInstallElevated enablement and on unexpected MSI execution patterns in user contexts.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Set 'Always install with elevated privileges' to Disabled (or Not configured) in both the Computer and the User configuration of every GPO and remove the settings from legacy GPOs.
- references:
  - https://learn.microsoft.com/windows/win32/msi/alwaysinstallelevated
- category: Group Policy
- postureWeight: 7.8

### AD-0909

- id: AD-0909
- title: WinRM / PowerShell Remoting Without Strong Constraints
- area: PG09
- areas:
  - PG09
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: WinRM policies enforce encrypted transport and restricted listeners.
- cvss: 8.5
- affected: 0
- moreDetails: 0
- risk: WinRM is the service behind PowerShell remoting. Without a policy the default values apply: on servers the listeners listen on all addresses the firewall allows. An attacker with stolen credentials can run commands on servers through it and move laterally in the network. Unencrypted traffic and basic authentication make it easier to harvest the credentials.
- mitigation:
  > - Constrain WinRM by tier:
  > - Limit management to dedicated admin endpoints; block WinRM reachability from lower tiers.
  > - Harden transport and authentication:
  > - Prefer HTTPS listeners where feasible and ensure certificate trust is correct.
  > - Avoid broad “trusted hosts” patterns; they often indicate weak trust boundaries.
  > - Apply JEA for high-risk administration:
  > - Use constrained endpoints for routine tasks so admins do not need full interactive shells everywhere.
  > - Enable high-fidelity logging:
  > - Script Block Logging, Module Logging, and transcription (where appropriate).
  > - Centralize and alert on suspicious remoting patterns (new sources, unusual commands, high-frequency execution).
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: (1) Control WinRM through Group Policy: disable “Allow unencrypted traffic” and “Allow Basic authentication” for service and client, avoid wildcard TrustedHosts. (2) Restrict the listeners to management networks (listener filter, firewall rules) and use HTTPS listeners where Kerberos is not available. (3) Limit access with Just Enough Administration and enable PowerShell script block and module logging.
- references:
  - https://learn.microsoft.com/powershell/scripting/learn/remoting/winrmsecurity
- category: Group Policy
- postureWeight: 8.5

### AD-0910

- id: AD-0910
- title: Remote Desktop policy does not weaken authentication
- area: PG09
- areas:
  - PG09
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: No Group Policy weakens Remote Desktop authentication or encryption, and Remote Desktop is not enabled on domain controllers by policy.
- cvss: 7.5
- affected: 0
- moreDetails: 0
- risk: Remote Desktop (RDP) is a common attack path. If a policy weakens network level authentication (NLA) or the encryption, attackers can intercept sign-ins or connect to the sign-in screen without prior authentication. On domain controllers RDP is in addition a direct Tier 0 access.
- mitigation:
  > - Require network level authentication (*Require user authentication for remote connections*).
  > - Set *Require use of specific security layer* to SSL (TLS) and *Set client connection encryption level* to High.
  > - Do not enable Remote Desktop on domain controllers through Group Policy; manage them from Tier 0 administration hosts and allow RDP only from those.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Remove the GPO settings that disable network level authentication or lower the security layer and encryption level, and keep Remote Desktop switched off on domain controllers unless a Tier 0 jump host needs it.
  > See also AD-1104 (missing RDP hardening on administrative targets).
- collectionNote: The checks look at settings that Group Policy enforces. A value that no GPO sets leaves the operating system default in place, which on current Windows versions already requires network level authentication and negotiates TLS.
- references:
  - https://learn.microsoft.com/windows-server/remote/remote-desktop-services/clients/remote-desktop-allow-access
- category: Group Policy
- postureWeight: 7.5

### AD-0912

- id: AD-0912
- title: No weak credential security options enabled
- area: PG09
- areas:
  - PG09
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: No policy allows blank passwords on the network, LAN Manager hash storage or automatic recovery console logon.
- cvss: 7.5
- affected: 0
- moreDetails: 0
- risk: Blank passwords on the network, stored LAN Manager hashes and the automatic sign-in to the recovery console lower the protection of credentials considerably. LM hashes can be cracked in a short time, blank passwords allow sign-in without a secret, and the automatic sign-in to the recovery console gives local administrator access.
- mitigation:
  > - Set *Accounts: Limit local account use of blank passwords to console logon only* to Enabled.
  > - Set *Network security: Do not store LAN Manager hash value on next password change* to Enabled and change the passwords that were stored before.
  > - Set *Recovery console: Allow automatic administrative logon* to Disabled.
  > - Remove the GPOs or GPO settings that configure the weak values.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Set the three Security Options to their secure values in the Default Domain Policy and the Default Domain Controllers Policy and delete conflicting settings from other GPOs.
  > See also AD-0904 (LM hashes and reversible encryption in the GPO evaluation), AD-0205 (reversible encryption in the domain policy, fine-grained policies and accounts).
- collectionNote: On current Windows versions the secure values are the default. A finding means that a Group Policy has deliberately weakened them.
- references:
  - https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/security-options
- category: Group Policy
- postureWeight: 7.5

### AD-0913

- id: AD-0913
- title: No dangerous user rights granted to broad groups
- area: PG09
- areas:
  - PG09
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: No Group Policy grants powerful privileges or domain controller logon to broad groups such as Everyone or Authenticated Users.
- cvss: 8.8
- affected: 0
- moreDetails: 0
- risk: Powerful user rights (for example log on locally, load drivers, back up and restore files, sign-in on domain controllers) are meant for administrators. If they are granted to broad groups, every domain user can use them. This allows privilege escalation up to takeover of domain controllers.
- mitigation:
  > - Remove Everyone, Authenticated Users, Users, Domain Users and Domain Computers from the listed rights.
  > - Grant privileged rights only to named administrative groups of the matching tier.
  > - Keep *Allow log on locally* and *Allow log on through Remote Desktop Services* on domain controllers limited to Administrators, and leave *Access Credential Manager as a trusted caller* empty.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Edit the listed GPOs under Computer Configuration > Windows Settings > Security Settings > Local Policies > User Rights Assignment and replace the broad groups by the administrative groups that need the right.
- collectionNote: The rights are read from the security templates of the GPOs. A right that a GPO defines replaces the list of policies with lower precedence. The effective value for domain controllers results from the links of the domain and of the OU Domain Controllers.
- references:
  - https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/user-rights-assignment
- category: Group Policy
- postureWeight: 8.8

### AD-0914

- id: AD-0914
- title: No broad accounts (“Everyone” and the like) in local privileged groups
- area: PG09
- areas:
  - PG09
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: No restricted group adds broad groups such as Everyone or Authenticated Users to local administrative or remote access groups.
- cvss: 8.8
- affected: 0
- moreDetails: 0
- risk: Through “Restricted Groups” in GPOs accounts can be added to local administrator or remote access groups. If a broad account is added there, all domain users become local administrators or may sign in remotely, on every computer the GPO applies to.
- mitigation:
  > - Replace the broad account in the restricted group by the named administrative group that needs the access.
  > - Prefer the *Local users and groups* preference with *Update* over restricted groups with *Members*, so that a policy adds instead of replaces.
  > - Review which computers the GPO applies to and remove the broad access from servers and domain controllers first.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Edit the listed GPOs under Computer Configuration > Windows Settings > Security Settings > Restricted Groups and remove broad groups such as Everyone or Authenticated Users from the members.
- collectionNote: Restricted groups come from the security templates of the GPOs. The finding lists every linked GPO that adds a broad account, with the containers it is linked to.
- references:
  - https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/restricted-groups
- category: Group Policy
- postureWeight: 8.8

### AD-0916

- id: AD-0916
- title: Restriction and logging of script engines
- area: PG09
- areas:
  - PG09
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: PowerShell logging is in place; egress and application control are not visible in Group Policy.
- cvss: 8.0
- affected: 0
- details:
  - No AppLocker or WDAC policy was found in the linked GPOs (it may be deployed another way).
  - Not assessed: outbound internet access of script engines (firewall and proxy rules are not part of the Group Policy evaluation); application control (WDAC/AppLocker).
- moreDetails: 0
- risk:
  > - Security impact: Enables fast payload staging and command execution, reducing attacker cost and detection time.
  > - Tier impact: Tier 0/1 assets with internet egress materially increase the chance of full directory compromise.
  > - Business impact: Higher probability of ransomware staging and data exfiltration.
- mitigation:
  > - Implement network egress control by tier
  > - Tier 0: deny direct internet access by default; allow only explicitly required update endpoints through controlled paths.
  > - Tier 1: severely restrict; prefer proxy with authentication and allowlists.
  > - Tier 2: restrict per business need; enforce allowlists where feasible.
  > - Block script engines from direct internet access
  > - Use Windows Firewall (host-based) and/or proxy enforcement to deny outbound to internet for:
  > - PowerShell (powershell.exe, pwsh.exe)
  > - Windows Script Host (wscript.exe, cscript.exe)
  > - MSHTA (mshta.exe)
  > - Implement as a staged policy:
  > - Start with audit/monitor-only where possible.
  > - Apply allowlists for required administrative endpoints (e.g., internal package repositories).
  > - Enforce denies broadly once validated.
  > - Deploy application control
  > - Prefer WDAC/App Control on servers and administrative endpoints to restrict script and binary execution to trusted code.
  > - Where WDAC is not yet feasible, implement AppLocker with:
  > - Script rules restricting execution locations and publishers.
  > - Explicit deny rules for user-writable paths.
  > - Combine with least privilege: do not rely on admin rights as a “control.”
  > - Enable PowerShell logging to support detection
  > - Enable Script Block Logging and protect logs (central forwarding).
  > - Use Protected Event Logging where policy requires protection of sensitive script content.
  > - Operational hardening
  > - Maintain a standard “admin tooling distribution” path (signed scripts, controlled repositories).
  > - Prohibit ad-hoc internet downloads on administrative hosts via policy and monitoring.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Block outbound internet access for Tier 0/1 script engines via firewall/proxy, enforce WDAC/AppLocker for scripts, and enable PowerShell logging with Protected Event Logging.
- references:
  - https://learn.microsoft.com/windows/security/application-security/application-control/app-control-for-business/applocker/applocker-overview
  - https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_logging
  - https://learn.microsoft.com/defender-endpoint/enable-network-protection
- category: Operations
- postureWeight: 8.0

#### table

| Object | Finding |
| --- | --- |
|  | No AppLocker or WDAC policy was found in the linked GPOs (it may be deployed another way). |
| Not assessed | outbound internet access of script engines (firewall and proxy rules are not part of the Group Policy evaluation); application control (WDAC/AppLocker). |

- more: 0

### AD-0919

- id: AD-0919
- title: GPO Scripts, Tasks and Packages That Can Be Changed or Carry Passwords
- area: PG09
- areas:
  - PG09
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: The 0 scripts, tasks, file copies and packages in the GPOs cannot be changed by non-administrators and carry no password.
- cvss: 8.4
- affected: 0
- moreDetails: 0
- risk: GPOs distribute scripts, scheduled tasks and software packages to computers and users. Whoever can change the files a GPO refers to runs code on all systems the GPO applies to, possibly with SYSTEM rights. Passwords in scripts or command lines are readable for everyone with access to SYSVOL.
- mitigation:
  > - Remove the write permission of every principal outside Domain Admins, Administrators and SYSTEM from the listed files, and from the folder they are in.
  > - Keep scripts and packages in the policy folder of the GPO in SYSVOL, or on a file server share that only Tier 0 administrators can change when the GPO is linked to Tier 0 targets.
  > - Remove passwords from scripts and command lines: use group managed service accounts, machine accounts or a secret store instead, and change every password that was exposed.
  > - Do not run code from servers outside the domain.
  > - Remove scripts and tasks that point to files that no longer exist.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Make every referenced file writable for Tier 0 administrators only, keep it in SYSVOL or on a protected share, and remove passwords from scripts and command lines.
- collectionNote: The targets are resolved from the policy files in SYSVOL. The ACL of a target is read with the rights of the assessing account. A target on a local drive of the applying computer cannot be checked.
- references:
  - https://learn.microsoft.com/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc753404(v=ws.10)
- mitre:
  - T1484.001
  - T1037.001
  - T1053.005
  - T1552.001
- category: Group Policy
- postureWeight: 8.4

### AD-1002

- id: AD-1002
- title: Current signature algorithms in the PKI
- area: PG10
- areas:
  - PG10
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: The CA certificates (3) and the CAs (1) use current signature algorithms.
- cvss: 7.4
- affected: 0
- moreDetails: 0
- risk: An attacker with enough computing power can create a second certificate for an outdated signature and pass it off as real. Modern software also rejects SHA-1 signatures, so services can fail.
- mitigation:
  > - Switch the CA to SHA-256 or better: certutil -setreg CA\csp\CNGHashAlgorithm SHA256, then restart the Certificate Services service. A CA with an older CSP has to move to a key storage provider first.
  > - Renew the certificate of the subordinate CA, so that it gets a SHA-256 signature.
  > - Issue certificates with a SHA-1 signature again and revoke the old ones.
  > - Replace a root certificate with SHA-1 at the next planned renewal.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Sign with SHA-256 or better: change the hash algorithm of the CAs and renew the CA certificates that carry an outdated signature.
- collectionNote: The CA certificates are read from the PKI containers in the Configuration partition, the hash for new certificates from the CSP key of the CA configuration on the CA host. SHA-1 on a self-signed root only warns, because trust in a root comes from its place in the store and not from its signature.
- references:
  - https://www.bsi.bund.de/dok/TR-02102
- mitre:
  - T1649
- category: PKI
- postureWeight: 7.4

### AD-1006

- id: AD-1006
- title: CA Signing Key Not Protected by Hardware
- area: PG10
- areas:
  - PG10
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: The signing key of the CA is not in a Microsoft software provider and the CA does not run on a domain controller.
- cvss: 8.0
- affected: 0
- moreDetails: 0
- risk: The signing key of the CA is the trust anchor of the PKI. If it is stored in software, a local administrator of the CA server can export it and issue any certificate with it. A compromise invalidates the trust in authentication and code signing and requires an extensive reissuance.
- mitigation:
  > - Treat AD CS as Tier 0
  > - Restrict administration to Tier 0 workflows (PAW/SAW, change control, logging).
  > - Protect CA private keys to a higher bar
  > - Prefer HSM-backed key protection for high-trust CAs.
  > - If HSM is not available, enforce strong OS hardening, credential isolation, and restricted admin paths.
  > - Secure CA backups
  > - Use supported backup mechanisms (e.g., CA role service backup / system state where appropriate).
  > - Store backups encrypted; restrict access to a minimal set of PKI administrators.
  > - Keep at least one copy offline/immutable to reduce ransomware impact.
  > - Use an offline root CA architecture where feasible
  > - Operate the root CA offline and perform subordinate issuance through controlled ceremonies.
  > - Separate PKI roles (CA admins, certificate managers, auditors) with least privilege.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Move the CA signing key to a hardware security module or a TPM-backed provider (Microsoft Platform Crypto Provider, Smart Card Key Storage Provider or the HSM vendor's provider), run the CA on a dedicated Tier 0 server and not on a domain controller, and keep the CA certificate and key backups offline and encrypted.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-cs/active-directory-certificate-services-overview
- category: PKI
- postureWeight: 8.0

### PKI-ESC8

- id: PKI-ESC8
- title: CA web enrollment not reachable over HTTP or without Extended Protection (ESC8)
- area: PG10
- areas:
  - PG10
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: The CA does not run a web enrollment site.
- cvss: 8.6
- affected: 0
- moreDetails: 0
- risk: The web enrollment of the CA (certsrv) is a common target of NTLM relay attacks (ESC8). If it is reachable over HTTP or without Extended Protection, an attacker can relay a coerced authentication, for example of a domain controller, to the CA and have a certificate issued for that account. The domain can be taken over with it.
- mitigation:
  > - Remove the Certification Authority Web Enrollment role and the enrollment web services when they are not needed.
  > - Otherwise disable HTTP on the site (require SSL) and publish it over HTTPS only.
  > - Enable Extended Protection for Authentication with the setting Required in IIS for the CertSrv application and disable NTLM where Kerberos suffices.
  > - Reduce the coercion paths: disable the Print Spooler on domain controllers and apply the RPC filter and patch guidance for MS-EFSRPC.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Remove web enrollment or serve it only over HTTPS with Extended Protection for Authentication set to Required.
- collectionNote: The site is requested without credentials on http://&lt;host>/certsrv/ and https://&lt;host>/certsrv/. A 401 answer lists the authentication schemes; a redirect from HTTP to HTTPS, a 403 or a 404 mean the protocol is not served. Whether Extended Protection is required cannot be seen without credentials, so HTTPS with NTLM or Negotiate is reported as a warning to verify.
- references:
  - https://support.microsoft.com/topic/kb5005413-mitigating-ntlm-relay-attacks-on-active-directory-certificate-services-ad-cs-3612b773-4043-4aa9-b23d-b87910cd3429
- mitre:
  - T1557
  - T1649
- category: PKI
- postureWeight: 8.6

### PKI-ESC9

- id: PKI-ESC9
- title: Authentication templates contain the security extension (ESC9)
- area: PG10
- areas:
  - PG10
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: No published authentication template leaves out the security extension (templates read: 4).
- cvss: 8.1
- affected: 0
- moreDetails: 0
- risk: An attacker with write access to one account can use it to obtain a certificate that a domain controller assigns to another account, for example to an administrator.
- mitigation:
  > - Remove the flag from the template: certutil -dstemplate &lt;template> msPKI-Enrollment-Flag -0x00080000.
  > - Issue the certificates of the template again.
  > - Set StrongCertificateBindingEnforcement to 2 on all domain controllers (see PKI-ESC10).
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Remove the flag CT_FLAG_NO_SECURITY_EXTENSION from the templates, issue their certificates again and enforce strong certificate binding on the domain controllers.
  > See also PKI-ESC10 (weak certificate mapping on domain controllers), PKI-ESC16 (security extension of the CA).
- collectionNote: The flag is bit 0x80000 of msPKI-Enrollment-Flag. Only published templates that allow authentication and that somebody outside Tier 0 may enroll in are reported.
- references:
  - https://support.microsoft.com/topic/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers-ad2c23b0-15d8-4340-a468-4d4f3b188f16
- mitre:
  - T1649
- category: PKI
- postureWeight: 8.1

### PKI-ESC10

- id: PKI-ESC10
- title: Domain Controllers Accept Weak Certificate Mapping (ESC10)
- area: PG10
- areas:
  - PG10
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: All 2 readable domain controllers enforce strong certificate mapping.
- cvss: 7.5
- affected: 0
- moreDetails: 0
- risk: Certificate based logon maps a certificate to an account by name unless the certificate carries the SID security extension. With compatibility mode (1) or disabled enforcement (0) the KDC accepts weak mappings; Schannel with the UPN method does the same for LDAPS and other TLS logons. An attacker who can change the UPN of one account (GenericWrite) can then request a certificate for it and authenticate as another account (ESC10, case 1 and 2).
- mitigation: Set StrongCertificateBindingEnforcement=2 on all domain controllers, remove the UPN bit (0x4) from the Schannel CertificateMappingMethods value, make sure all CAs add the security extension and re-issue certificates that were created without it. Verify with Event IDs 39 to 41 of the Kerberos-Key-Distribution-Center log.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Set StrongCertificateBindingEnforcement to 2 (full enforcement) on all domain controllers, remove the UPN mapping bit (0x4) from CertificateMappingMethods and make sure every certification authority adds the security extension (see ESC9 and ESC16).
  > See also PKI-ESC9 and PKI-ESC16 (security extension).
- references:
  - https://support.microsoft.com/topic/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers-ad2c23b0-15d8-4340-a468-4d4f3b188f16
- mitre:
  - T1649
- category: PKI
- postureWeight: 7.5

### PKI-ESC13

- id: PKI-ESC13
- title: No issuance policy linked to a group open for enrollment (ESC13)
- area: PG10
- areas:
  - PG10
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: No issuance policy is linked to a group.
- cvss: 8.1
- affected: 0
- moreDetails: 0
- risk: When a certificate with an issuance policy OID that is linked to a universal group is used for Kerberos or Schannel authentication, the domain controller adds that group to the access token. A template that adds such a policy, allows authentication and is open for enrollment therefore lets any enrollee obtain the group's rights without being a member (ESC13).
- mitigation: Remove group links from policies that are not intended to grant membership, never link a policy to a privileged group, limit enrollment in templates with linked policies, require manager approval for them and monitor certificate requests for these templates.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Remove the group link (msDS-OIDToGroupLink) from issuance policies that are not meant to grant membership, never link a policy to a privileged group, restrict enrollment in templates with linked policies to the intended principals and require manager approval or authorized signatures for them.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-cs/certificate-template-concepts
- mitre:
  - T1649
- category: PKI
- postureWeight: 8.1

### PKI-ESC14

- id: PKI-ESC14
- title: No weak explicit certificate mappings on accounts (ESC14)
- area: PG10
- areas:
  - PG10
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: No account has an explicit certificate mapping.
- cvss: 7.2
- affected: 0
- moreDetails: 0
- risk: A weak mapping such as X509:&lt;RFC822>user@contoso.com matches every certificate that carries this e-mail name. An attacker who can set the mail attribute of one account, or who obtains a certificate with that name, can authenticate as the mapped account. On privileged accounts this is an escalation path (ESC14, scenarios A to D). The assessment reads the mappings only; the write permissions on the mapping attribute are covered by the ACL checks.
- mitigation: Replace weak mappings by X509:&lt;I>..&lt;SR>, X509:&lt;SKI> or X509:&lt;SHA1-PUKEY>, remove unused mappings and restrict write access to altSecurityIdentities, mail and userPrincipalName to Tier 0.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Replace weak mappings by strong ones (X509:&lt;I>…&lt;SR>, X509:&lt;SKI> or X509:&lt;SHA1-PUKEY>), remove mappings that are no longer used and restrict write access to altSecurityIdentities (and to mail and userPrincipalName) to Tier 0.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-cs/certificate-template-concepts
- mitre:
  - T1649
- category: PKI
- postureWeight: 7.2

### PKI-ESC15

- id: PKI-ESC15
- title: No schema version 1 templates with a requester-supplied name (ESC15)
- area: PG10
- areas:
  - PG10
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: No published version 1 template combines a requester-supplied subject with open enrollment.
- cvss: 8.1
- affected: 0
- moreDetails: 0
- risk: Version 1 templates ignore the application policy of the request. Before the fix for CVE-2024-49019, a requester could submit a request for a version 1 template with an arbitrary application policy, for example Client Authentication or Certificate Request Agent, and receive a certificate that authenticates as any account whose name was supplied in the request (ESC15). The CA patch level cannot be read by the assessment, so the finding marks the exposure and the patch must be verified.
- mitigation: Install the November 2024 or later updates on all CAs, replace version 1 templates by version 2 or later, turn off Supply in the request and unpublish version 1 templates that are not needed.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Install the November 2024 (or later) updates on all certification authorities, replace version 1 templates by version 2 or later templates, disable "Supply in the request" and unpublish version 1 templates that are not needed (the built-in WebServer template is the usual candidate).
  > See also PKI-ESC1 to PKI-ESC3 (unsafe templates), PKI-ESC4 and PKI-ESC5 (rights on templates and PKI objects).
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-cs/certificate-template-concepts
- mitre:
  - T1649
- category: PKI
- postureWeight: 8.1

### PKI-ESC16

- id: PKI-ESC16
- title: CA adds the security extension to certificates (ESC16)
- area: PG10
- areas:
  - PG10
- status: pass
- raw: Pass
- label: Met
- severity: high
- severityRank: 3
- summary: The only readable CA does not disable the security extension.
- cvss: 8.1
- affected: 0
- moreDetails: 0
- risk: The security extension carries the SID of the account a certificate was issued for. Without it the domain controller has to map the certificate by name, which an attacker who can change the UPN or DNS name of one account can abuse to authenticate as another (ESC16, equivalent to ESC9 for every template of the CA). The list is read from HKLM\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\&lt;CA>\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy\DisableExtensionList.
- mitigation: Remove the OID from the DisableExtensionList, restart the CA service, re-issue certificates that were issued without the extension and enforce strong certificate binding on the domain controllers.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Remove 1.3.6.1.4.1.311.25.2 from the DisableExtensionList of the CA policy module (certutil -setreg policy\DisableExtensionList), restart the certification authority service and re-issue the certificates that were issued without the extension. Enforce strong certificate binding on the domain controllers.
  > See also PKI-ESC9 (templates without the security extension), PKI-ESC10 (weak certificate mapping on domain controllers).
- references:
  - https://support.microsoft.com/topic/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers-ad2c23b0-15d8-4340-a468-4d4f3b188f16
- mitre:
  - T1649
- category: PKI
- postureWeight: 8.1

### AD-0106

- id: AD-0106
- title: dSHeuristics without risky settings (anonymous access)
- area: PG01
- areas:
  - PG01
- status: pass
- raw: Pass
- label: Met
- severity: medium
- severityRank: 2
- summary: dSHeuristics is not set.
- cvss: 5.3
- affected: 0
- moreDetails: 0
- risk: dSHeuristics is a text attribute on the object “CN=Directory Service,CN=Windows NT,CN=Services” in the configuration partition. Every character position controls a forest-wide behaviour of the directory service. Among them are, for example, whether anonymous LDAP operations are allowed, how the uniqueness of UPN/SPN values is checked and which operator groups are excluded from the AdminSDHolder protection (16th character, see AD-0319). By default the attribute is not set. Risky values allow attackers to list users and groups without credentials and thereby prepare password spraying. A disabled uniqueness check allows duplicate UPN/SPN values with which services can be impersonated.
- mitigation:
  > - Read the attribute: (Get-ADObject "CN=Directory Service,CN=Windows NT,CN=Services,$((Get-ADRootDSE).configurationNamingContext)" -Properties dSHeuristics).dSHeuristics.
  > - Reset the offending positions to 0 (or clear the attribute when no other flag is needed).
  > - Document every non-default flag that must stay.
- remediation:
  > Leave the attribute unchanged and document every non-default flag that is set on purpose. If it deviates, reset the affected positions to 0.
  > See also AD-0613 (anonymous access and null sessions by policy), AD-0107 (members of the group “Pre-Windows 2000 Compatible Access”).
- references:
  - https://learn.microsoft.com/openspecs/windows_protocols/ms-adts/e5899be4-862e-496f-9a38-33950617d2c5
- category: Domain Configuration
- postureWeight: 5.3

### AD-0107

- id: AD-0107
- title: Pre-Windows 2000 Compatible Access Group Exposure
- area: PG01
- areas:
  - PG01
- status: pass
- raw: Pass
- label: Met
- severity: medium
- severityRank: 2
- summary: The group contains no Anonymous/Everyone or unexpected members.
- cvss: 4.3
- affected: 0
- moreDetails: 0
- risk:
  > The group “Pre-Windows 2000 Compatible Access” provides backward compatibility for NT 4 services. It has read access to the user, group and inetOrgPerson objects of the whole domain. Its members can therefore read the following values without further rights: account names (sAMAccountName, userPrincipalName, display name), group memberships (member/memberOf), free-text fields (description, info), account flags in userAccountControl (for example “password never expires”, “disabled”), timestamps (pwdLastSet, lastLogon), servicePrincipalName, adminCount and the permissions (security descriptor) of the objects. Confidential attributes such as passwords stay excluded.
  > From this an attacker can derive a target list for password spraying, Kerberoasting and AS-REP roasting and an overview of the privileged accounts. This is critical above all when “Anonymous Logon” or “Everyone” are members, because the enumeration is then possible without signing in. For authenticated accounts the membership usually adds no read access.
- mitigation:
  > - Review and minimize membership:
  > - Remove broad principals unless explicitly required and documented.
  > - Prefer modern application compatibility fixes:
  > - Update or reconfigure apps to use standard authenticated LDAP access and modern APIs.
  > - If an exception is unavoidable:
  > - Scope legacy access to a dedicated OU/partition where possible.
  > - Monitor directory queries from legacy systems for abnormal patterns.
  > - Improve recon resistance:
  > - Ensure privileged group and Tier-0 identity governance does not depend on obscurity, but reduce unnecessary exposure as part of “raise attacker cost.”
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Remove Anonymous Logon and Everyone from the group and review every other member. Keep Authenticated Users only while legacy applications need it.
  > See also AD-0106 (anonymous access through dSHeuristics), AD-0613 (anonymous access and null sessions by policy).
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-security-groups#pre-windows-2000-compatible-access
- category: Domain Configuration
- postureWeight: 4.3

### AD-0110

- id: AD-0110
- title: Kerberos ticket policy not weakened
- area: PG01
- areas:
  - PG01
- status: pass
- raw: Pass
- label: Met
- severity: medium
- severityRank: 2
- summary: The Kerberos policy is not weakened (no setting exceeds the Windows defaults).
- cvss: 5.4
- affected: 0
- moreDetails: 0
- risk: The Kerberos policy of the domain defines how long tickets are valid (default: TGT 10 hours, renewal 7 days, service tickets 600 minutes, clock skew at most 5 minutes). If the lifetimes are extended, a stolen ticket (pass-the-ticket) stays usable correspondingly longer. Disabled accounts, revoked group memberships and reset passwords only take effect when existing tickets expire. A long renewal period extends the window for ticket abuse further. A larger clock skew makes it easier to replay intercepted authentication messages. Without “Enforce user logon restrictions” changes to logon rights are not checked when a ticket is requested. In addition, longer lifetimes extend the waiting time between the two krbtgt rotations (see AD-0109).
- mitigation: Set the Kerberos policy in the Default Domain Policy to the Windows defaults or stricter: maximum ticket lifetime 10 hours, maximum renewal 7 days, maximum service ticket 600 minutes, maximum clock skew 5 minutes, and enable "Enforce user logon restrictions". Shorten the TGT lifetime for Tier 0 accounts with authentication policies.
- remediation: Keep the default values in the Default Domain Policy. For Tier 0 accounts shorten the TGT lifetime further through authentication policies.
- collectionNote: The values come from the section [Kerberos Policy] of the security templates (GptTmpl.inf). They apply only when they are set in a GPO linked to the domain root. Settings in GPOs linked elsewhere are ignored.
- references:
  - https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/kerberos-policy
- mitre:
  - T1558
- category: Domain Configuration
- postureWeight: 5.4

### AD-0112

- id: AD-0112
- title: Computer Accounts in the Default Computers Container
- area: PG01
- areas:
  - PG01
- status: pass
- raw: Pass
- label: Met
- severity: medium
- severityRank: 2
- summary: None of the 35 enabled member computers is in the default Computers container.
- cvss: 5.3
- affected: 0
- moreDetails: 0
- risk: The “Computers” container is the default location of newly joined computers. It is not an organizational unit, therefore no GPOs can be linked to it. For the computers in this container only domain-wide linked policies apply, no OU-specific ones. Security baselines, hardening, LAPS, firewall and Defender settings are not applied there. The systems stay unhardened, the security level is inconsistent, and tiering and delegation models do not take effect. Without redirection new computers end up in this container again (see AD-0113).
- mitigation: Move the computers to the matching OUs and redirect new computer accounts with redircmp.exe so that new joins land in a managed OU. Link the security baselines to those OUs.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Move the listed computers to managed OUs and run redircmp.exe &lt;OU> so that new computers are created there.
  > See also AD-0113: as long as the default containers are not redirected to OUs, new computers without an OU policy keep appearing. AD-0920 shows the coverage of the computers by baseline GPOs.
- collectionNote: The container is determined from the distinguished name of every enabled non-DC computer (CN=&lt;name>,CN=Computers,&lt;domain>). Computers without a collected distinguished name are not counted.
- references:
  - https://learn.microsoft.com/troubleshoot/windows-server/identity/redirect-users-computers-containers
- mitre:
  - T1484.001
- category: Domain Configuration
- postureWeight: 5.3

### AD-0113

- id: AD-0113
- title: New Accounts Land in Containers Without OU Policy
- area: PG01
- areas:
  - PG01
- status: pass
- raw: Pass
- label: Met
- severity: medium
- severityRank: 2
- summary: New computers and users are created in organizational units.
- cvss: 4.3
- affected: 0
- moreDetails: 0
- risk: By default new computer and user accounts are created in the containers CN=Computers and CN=Users. No GPOs can be linked to containers, therefore no OU-linked policies apply to these accounts. New systems and users stay unhardened, without a baseline and outside delegation and tiering models until they are moved manually. Computers that are already affected are shown by AD-0112.
- mitigation:
  > - Create OUs for new, unmanaged computers and users and link a restrictive baseline policy to them.
  > - Run redircmp &lt;OU DN> and redirusr &lt;OU DN>.
  > - Move the objects that are still in CN=Computers and CN=Users into the right OUs and review them regularly.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Redirect the default computer and user containers to OUs that carry a baseline policy.
  > See also AD-0112: the computers that already are in the container “Computers” receive no OU-linked GPOs. AD-0920 shows the coverage of the computers by baseline GPOs.
- collectionNote: The containers are read from the attribute wellKnownObjects of the domain object. Domain controllers and built-in accounts are not affected.
- references:
  - https://learn.microsoft.com/troubleshoot/windows-server/active-directory/redirect-users-computers-containers
- category: Domain Configuration
- postureWeight: 4.3

### AD-0212

- id: AD-0212
- title: Smart Card Accounts With a Static Password Hash
- area: PG02
- areas:
  - PG02
- status: pass
- raw: Pass
- label: Met
- severity: medium
- severityRank: 2
- summary: The only smart card account has a recent password or is rotated automatically.
- cvss: 6.5
- affected: 0
- moreDetails: 0
- risk: For accounts with the option “Smart card is required for interactive logon” Active Directory generates a random password. Its NTLM hash does not change by itself as long as the password does not expire. If the hash is stolen, it can be used through pass-the-hash without smart card and PIN. From domain functional level 2016 on the hash rotates automatically, provided the password of the account may expire.
- mitigation:
  > - Raise the domain functional level to Windows Server 2016 or later and remove *Password never expires* from smart card accounts, so that the hash is rotated automatically.
  > - Until then, rotate the password of smart card accounts by clearing and setting the smart card flag, at least every 180 days (for example in the card renewal process).
  > - For privileged accounts, also add them to the Protected Users group, which blocks NTLM for them.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Enable automatic NTLM secret rotation (domain functional level 2016 or later, no non-expiring passwords) or rotate the hash of smart card accounts on a schedule.
- collectionNote: The password date is read from pwdLastSet. Accounts whose password can be rotated automatically (functional level 2016 or later and a password that expires) are not reported.
- references:
  - https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/whats-new-in-credential-protection
- category: Account Security
- postureWeight: 6.5

### AD-0308

- id: AD-0308
- title: Group “Schema Admins” is empty
- area: PG03
- areas:
  - PG03
- status: pass
- raw: Pass
- label: Met
- severity: medium
- severityRank: 2
- summary: The Schema Admins group has no members, direct or through nested groups.
- cvss: 6.7
- affected: 0
- moreDetails: 0
- risk: A compromised schema administrator can plant attributes and default security descriptors that persist for the lifetime of the forest.
- mitigation:
  > - Remove all members from Schema Admins.
  > - For a schema change add one named administrator temporarily, perform the change under change control and remove the account afterwards.
  > - Alert on membership changes of the group.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Empty the group and add an administrator only for the duration of a schema change.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-b--privileged-accounts-and-groups-in-active-directory
- category: Privileged Access
- postureWeight: 6.7

### AD-0312

- id: AD-0312
- title: Built-in administrator account neglected or used in routine operation
- area: PG03
- areas:
  - PG03
- status: pass
- raw: Pass
- label: Met
- severity: medium
- severityRank: 2
- summary: The built-in Administrator (Administrator) is not in recent use and its password changed within a year.
- cvss: 5.9
- affected: 0
- moreDetails: 0
- risk: Because of its well-known identifier and default name, the built-in administrator account (RID 500) is the first target of attacks. If it is used in everyday work or its password is not changed for years, stolen credentials stay valid for good. In addition, sign-ins with this account cannot be attributed to a person.
- mitigation:
  > - Give every administrator a personal admin account and stop using the built-in Administrator for routine work.
  > - Set a long random password, store it in a vault and rotate it after each use and at least yearly.
  > - Alert on every logon of the account (event 4624 for RID 500) and consider keeping it disabled outside recovery windows.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Stop using the built-in Administrator for routine work, rotate its password and monitor every logon.
  > See also AD-0301 (members of the group Domain Admins), AD-0313 (number of accounts with Tier 0 membership), AD-1103 (Tier 0 accounts without just-in-time or PAW protection).
- collectionNote: The account is found by its well-known RID 500, so a renamed account is covered. Its last logon comes from lastLogonTimestamp, which is accurate to about 14 days.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-d--securing-built-in-administrator-accounts-in-active-directory
- category: Privileged Access
- postureWeight: 5.9

### AD-0405

- id: AD-0405
- title: Built-in guest account disabled
- area: PG04
- areas:
  - PG04
- status: pass
- raw: Pass
- label: Met
- severity: medium
- severityRank: 2
- summary: The Guest account is disabled.
- cvss: 5.3
- affected: 0
- moreDetails: 0
- risk: An enabled Guest account gives unauthenticated-style access with a shared identity and defeats accountability.
- mitigation:
  > - Identify the account by its well-known RID 501 (it may have been renamed).
  > - Disable it (Disable-ADAccount) and verify that no application depends on it.
  > - Remove it from every group other than Domain Guests and alert on any change of its enabled state.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Disable the Guest account and monitor its state.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/manage/understand-default-user-accounts
- category: Domain Configuration
- postureWeight: 5.3

### AD-0505

- id: AD-0505
- title: No Duplicate Computer Objects
- area: PG05
- areas:
  - PG05
- status: pass
- raw: Pass
- label: Met
- severity: medium
- severityRank: 2
- summary: No duplicate host names or conflict objects found.
- cvss: 4.3
- affected: 0
- moreDetails: 0
- risk: Old computer objects stay usable accounts of the domain with their rights and group memberships. They make it harder to assign logons to a device, and two accounts for one host name lead to logon and DNS errors.
- mitigation: Find out which object belongs to the running computer (last logon, DNS record). Disable the other one first and delete it after a waiting period. Correct replication errors before the cleanup.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Delete stale and conflict computer objects after verifying replication health, and clean up computer accounts when systems are reimaged or decommissioned.
  > See also AD-0503 (duplicate SPNs).
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/manage/component-updates/spn-and-upn-uniqueness
- category: Operations
- postureWeight: 4.3

### AD-0603

- id: AD-0603
- title: Domain Controller Replication Status
- area: PG06
- areas:
  - PG06
  - PG12
- status: pass
- raw: Pass
- label: Met
- severity: medium
- severityRank: 2
- summary: All domain controllers report healthy replication.
- cvss: 5.0
- affected: 0
- moreDetails: 0
- risk:
  > - Security impact: Delayed or failed propagation of disablement and privilege revocation; inconsistent policy and group state.
  > - Tier 0 impact: Weakens incident containment and identity integrity across the forest.
  > - Business impact: Authentication disruptions, inconsistent access control, recovery complications.
- mitigation:
  > - Baseline and monitor replication
  > - Establish daily/continuous monitoring for replication failures and latency.
  > - Treat replication failures as operational severity events, not “background noise.”
  > - Remediate foundational dependencies
  > - Validate:
  > - DNS health and DC locator functionality.
  > - Time synchronization (Kerberos dependencies).
  > - Site/subnet mappings and site link schedules/costs.
  > - Firewall rules for replication-related ports.
  > - Resolve persistent failures
  > - Use repadmin outputs to identify failing partners and error codes.
  > - Correct:
  > - Broken secure channels.
  > - Stale DNS records.
  > - Misconfigured site links or disabled inbound/outbound replication.
  > - Handle lingering objects and long-offline DCs correctly
  > - If a DC has been offline beyond tombstone lifetime, do not reintroduce it without following Microsoft-supported cleanup procedures.
  > - Use supported approaches (repadmin and documented cleanup guidance) to remove lingering objects and restore consistency.
  > - Perform metadata cleanup for decommissioned DCs
  > - Ensure removed DCs are cleaned from AD DS metadata to prevent replication and locator issues.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Review the replication partners for affected domain controllers using repadmin /showrepl. Resolve connectivity, DNS, or authentication issues, then force replication.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/manage/replication/monitor-active-directory-replication
  - https://learn.microsoft.com/windows-server/identity/ad-ds/manage/replication
  - https://learn.microsoft.com/troubleshoot/windows-server/active-directory/manually-remove-lingering-objects
- category: Domain Controller Health
- postureWeight: 5.0

### AD-0611

- id: AD-0611
- title: LDAPS Certificates on Domain Controllers
- area: PG06
- areas:
  - PG06
- status: pass
- raw: Pass
- label: Met
- severity: medium
- severityRank: 2
- summary: All 2 domain controllers answer on LDAPS with a valid, trusted certificate that matches the host name.
- cvss: 5.9
- affected: 0
- moreDetails: 0
- risk:
  > - Security impact: Increased exposure to credential interception and directory query manipulation when LDAP traverses untrusted segments.
  > - Tier implications: DCs are Tier 0; weak TLS posture on DCs increases the feasibility of interception attacks.
  > - Business impact: Data exposure, identity compromise, and operational fragility during security upgrades.
- mitigation:
  > - Deploy DC certificates for LDAPS
  > - Use enterprise PKI auto-enrollment or a trusted CA to issue DC certificates with Server Authentication EKU.
  > - Ensure proper SANs and chain trust on clients.
  > - Harden TLS posture
  > - Remove legacy protocols/ciphers per your baseline (align with BSI/NIST/Microsoft guidance as applicable).
  > - Validate across DC OS versions.
  > - Migrate applications to LDAPS
  > - Identify LDAP clients and move them to LDAPS where supported.
  > - Constrain plain LDAP to trusted network zones only (or block if feasible).
  > - Operational governance
  > - Treat DC certificate lifecycle as Tier 0 change control.
  > - Monitor for certificate expiration and failed LDAPS connections.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Enroll a domain controller (Kerberos Authentication or Domain Controller Authentication) certificate from the enterprise CA on every domain controller with a 3000-bit or stronger key and SHA-256, valid for the controller's DNS name, renew it before it expires and make sure the CA chain is trusted by clients. Then require LDAP signing and channel binding so that clear-text binds disappear.
- references:
  - https://learn.microsoft.com/troubleshoot/windows-server/active-directory/enable-ldap-over-ssl-3rd-certification-authority
  - https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/ldap-channel-binding-and-ldap-signing-requirements
- category: Infrastructure Security
- postureWeight: 5.9

### AD-0613

- id: AD-0613
- title: Anonymous access / null sessions not allowed
- area: PG06
- areas:
  - PG06
- status: pass
- raw: Pass
- label: Met
- severity: medium
- severityRank: 2
- summary: No policy permits anonymous access to the domain controllers.
- cvss: 5.3
- affected: 0
- moreDetails: 0
- risk: Anonymous connections (null sessions) allow listing users, groups and shares of a computer or domain controller without signing in. This lowers the effort of attackers during reconnaissance and raises the success rate of password spraying and targeted attacks.
- mitigation:
  > - Disable anonymous permission inheritance and access
  > - Ensure “Everyone permissions apply to anonymous users” is disabled.
  > - Restrict anonymous access to named pipes and shares per Microsoft guidance.
  > - Eliminate legacy null-session dependencies
  > - Identify and remediate legacy applications relying on anonymous SMB access.
  > - Apply compensating controls during remediation (network isolation, protocol restrictions).
  > - Monitor
  > - Alert on policy changes and unexpected anonymous access attempts.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Enable 'Network access: Do not allow anonymous enumeration of SAM accounts' and 'of SAM accounts and shares', disable 'Network access: Let Everyone permissions apply to anonymous users', enable 'Network access: Restrict anonymous access to Named Pipes and Shares' and empty the NullSessionPipes/NullSessionShares lists.
  > See also AD-0106 (anonymous access through dSHeuristics), AD-0107 (members of the group “Pre-Windows 2000 Compatible Access”).
- references:
  - https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/network-access-let-everyone-permissions-apply-to-anonymous-users
- category: Infrastructure Security
- postureWeight: 5.3

### AD-0616

- id: AD-0616
- title: WPAD and ISATAP Names Not Reserved in DNS
- area: PG06
- areas:
  - PG06
- status: pass
- raw: Pass
- label: Met
- severity: medium
- severityRank: 2
- summary: wpad and isatap are reserved with records that point to the loopback address.
- cvss: 5.9
- affected: 0
- moreDetails: 0
- risk: WPAD (Web Proxy Auto-Discovery) and ISATAP are names that Windows clients look up in DNS automatically. If no record exists, an attacker in the network can register these names and route the web traffic of the clients through their own proxy. Credentials can thus be intercepted and NTLM relay attacks carried out. Static records pointing to 127.0.0.1 and the active DNS global query block list prevent this.
- mitigation: Create static records for wpad and isatap that point to 127.0.0.1 (or to the real proxy under change control), remove the ability of Authenticated Users to create records in the zone where possible, keep the global query block list enabled and disable the WinHTTP auto-proxy service on servers.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Add static wpad and isatap records pointing to 127.0.0.1 (or to the approved proxy) in the domain zone and keep the DNS global query block list enabled.
  > See also AD-0615 (security of the DNS zones), AD-0622 (change auditing of the DNS zones), AD-0614 (LLMNR, NetBIOS and WPAD on the computers).
- collectionNote: The records are read from the AD-integrated zone of the domain (dnsNode objects). Records in other zones or on non-AD DNS servers are not visible. A tombstoned record counts as not present.
- references:
  - https://learn.microsoft.com/windows-server/networking/dns/dns-security
- mitre:
  - T1557
- category: Infrastructure Security
- postureWeight: 5.9

### AD-0617

- id: AD-0617
- title: Time Synchronization Not Hardened
- area: PG06
- areas:
  - PG06
- status: pass
- raw: Pass
- label: Met
- severity: medium
- severityRank: 2
- summary: The Windows Time policy follows the domain hierarchy and limits phase correction.
- cvss: 5.9
- affected: 0
- moreDetails: 0
- risk: Kerberos accepts only requests whose timestamp deviates from the server time by at most 5 minutes. A wrong or manipulated time source on the PDC emulator sets the clock of the whole domain wrong: sign-ins fail, ticket lifetimes shift, and timestamps in logs become useless. An attacker can manipulate time sources to keep tickets valid longer or to cover tracks.
- mitigation:
  > - Establish a correct domain time hierarchy:
  > - Configure the PDC emulator to use reliable, authorized upstream time sources.
  > - Ensure all other domain members sync from the domain hierarchy.
  > - Harden the time source:
  > - Restrict who can modify time configuration on the PDC emulator and DCs (Tier 0).
  > - Ensure network access to upstream NTP is restricted and monitored.
  > - Operational controls:
  > - Monitor drift and alert on time offset thresholds.
  > - Keep time services patched and ensure consistent configuration via GPO/baseline.
  > - Incident readiness:
  > - Include time validation as a standard step in authentication outage and security incident runbooks.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Configure the PDC emulator of the forest root domain with at least two reliable NTP sources, let all other domain controllers and members use the domain hierarchy (Type = NT5DS), and limit MaxPosPhaseCorrection/MaxNegPhaseCorrection (for example 3600 seconds) so that a faulty source cannot move the clock by hours.
- references:
  - https://learn.microsoft.com/windows-server/networking/windows-time-service/windows-time-service-tools-and-settings
- category: Domain Configuration
- postureWeight: 5.9

### AD-0619

- id: AD-0619
- title: Tier 0 Audit &amp; Logging Baseline
- area: PG06
- areas:
  - PG06
- status: pass
- raw: Pass
- label: Met
- severity: medium
- severityRank: 2
- summary: Tier 0 audit and logging baselines align with recommended controls.
- cvss: 4.8
- affected: 0
- moreDetails: 0
- risk:
  > - Tier 0 impact: High likelihood of undetected forest-level compromise actions (ACL changes, AdminSDHolder tampering, DC policy changes) and inability to reconstruct attacker activity.
  > - Tier 1/2 impact: Reduced detection fidelity for lateral movement, credential theft, and endpoint-to-DC pivots.
  > - Business impact: Incident response delays, uncertain scope, longer dwell time, higher recovery cost, and increased probability of missed persistence mechanisms.
- mitigation:
  > Step 1 — Establish a Tiered audit baseline
  > - Define separate baselines for Tier 0 (DCs, PKI, identity servers) vs. Tier 1/2.
  > - For Tier 0, require at minimum:
  > - Directory service change visibility (object create/modify/delete, ACL changes)
  > - Privileged group membership changes
  > - Authentication telemetry (Kerberos tickets, account logon failures)
  > - Policy change telemetry (audit policy, authentication policy changes)
  > Step 2 — Enforce Advanced Audit Policy subcategories
  > - In a Tier 0 DC baseline GPO, enable:
  > - Audit: Force audit policy subcategory settings … = Enabled
  > - Configure Advanced Audit Policy subcategories explicitly (Success/Failure as needed):
  > - Directory Service Access:
  > - Audit Directory Service Changes: Success
  > - Audit Directory Service Access: Failure (optional; noisy unless scoped via SACL)
  > - Account Management:
  > - Audit Security Group Management: Success
  > - Audit User Account Management: Success
  > - Audit Computer Account Management: Success
  > - Logon/Logoff:
  > - Audit Logon: Success/Failure
  > - Audit Special Logon: Success
  > - Account Logon:
  > - Audit Kerberos Authentication Service: Success/Failure
  > - Audit Kerberos Service Ticket Operations: Success/Failure (monitoring-dependent)
  > - Policy Change:
  > - Audit Audit Policy Change: Success
  > - Audit Authentication Policy Change: Success
  > - Audit Authorization Policy Change: Success
  > - Detailed Tracking:
  > - Audit Process Creation: Success
  > - System:
  > - Audit Security System Extension: Success
  > - Audit System Integrity: Success/Failure
  > Step 3 — Deploy SACLs for Directory Service Changes on Tier 0 objects
  > - Enable SACLs for write operations on:
  > - Domain root
  > - AdminSDHolder
  > - Privileged groups (Domain Admins, Enterprise Admins, Schema Admins, Administrators, etc.)
  > - Domain Controllers OU
  > - Critical service accounts (krbtgt, Microsoft Entra Connect accounts, federation accounts)
  > - AD CS configuration objects and templates (if present)
  > - Sequence:
  > - Start with a pilot SACL scope (AdminSDHolder + Domain Admins group), observe event volume.
  > - Expand iteratively to additional Tier 0 objects.
  > - Validation expectation:
  > - When a test change is made (e.g., add/remove a user from Domain Admins; modify a privileged group ACL), the DC emits corresponding directory service change events.
  > Step 4 — Enable PowerShell logging for Tier 0 administrative surfaces
  > - Enable Script Block Logging and Module Logging via GPO.
  > - Enable Transcription with an output directory that:
  > - Is centrally collected (SIEM/forwarder), or
  > - Is written to a secured share where only the endpoint can write and admins/SOC can read.
  > - If sensitive data exposure via logs is a concern:
  > - Implement Protected Event Logging for PowerShell per Microsoft guidance to protect log contents while retaining audit value.
  > - Ensure Microsoft-Windows-PowerShell/Operational is enabled where required and forwarded.
  > Step 5 — Capture process creation command lines
  > - Enable “Include command line in process creation events”.
  > - Ensure Audit Process Creation is enabled (Advanced Audit Policy).
  > - Forward Security logs to a central store and define retention based on incident response needs.
  > Step 6 — Operationalize: forward, retain, and alert
  > - Configure event forwarding/collection for DCs (WEF or SIEM agent).
  > - Implement detection content for:
  > - GPO modifications
  > - Privileged group membership changes
  > - AdminSDHolder modifications
  > - Unusual PowerShell (4104) on DCs and PAWs
  > - Validate storage and retention so incident responders can reliably access at least the last 30–90 days, aligned to organizational risk.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Enable advanced audit policy subcategories for Tier 0, deploy SACLs on privileged objects, and turn on PowerShell/script logging per Microsoft AD hardening guidance.
  > See also AD-0621 (logging of changes to Tier 0 objects (SACLs)), AD-0915 (PowerShell and command line logging), AD-0620 (audit gaps on domain controllers).
- references:
  - https://learn.microsoft.com/windows/security/threat-protection/auditing/advanced-security-audit-policy-settings
  - https://learn.microsoft.com/windows/security/threat-protection/auditing/audit-directory-service-changes
  - https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_logging
  - https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_logging_windows
  - https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_group_policy_settings
  - https://attack.mitre.org/techniques/T1562/
- category: Logging
- postureWeight: 4.8

### AD-0620

- id: AD-0620
- title: Audit gaps on domain controllers
- area: PG06
- areas:
  - PG06
- status: pass
- raw: Pass
- label: Met
- severity: medium
- severityRank: 2
- summary: The domain controller audit policy covers directory changes, account management, Kerberos and logon events and the Security log is large enough.
- cvss: 4.8
- affected: 0
- moreDetails: 0
- risk:
  > - Security impact: Reduced detection/forensics capability; adversary changes can persist undetected.
  > - Tier 0 impact: Inability to prove or contain Tier 0 modifications.
  > - Business impact: Longer dwell time, increased blast radius, higher recovery cost and uncertainty.
- mitigation:
  > - Define an AD telemetry baseline and retention requirement
  > - Identify minimum DC event coverage required for investigations (privileged group changes, DS changes, Kerberos anomalies).
  > - Set log retention goals and forwarding strategy (SIEM/central collector).
  > - Enable Advanced Audit Policy on DCs
  > - Configure a DC-specific GPO (linked to Domain Controllers OU) to enable required subcategories.
  > - Ensure “Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings” is configured as needed to avoid policy conflicts.
  > - Focus first on high-value audit streams:
  > - Directory Service Changes (e.g., object/ACL modifications)
  > - Account Management (e.g., group membership)
  > - Logon events for privileged accounts
  > - Implement change detection for Tier 0 objects
  > - Prioritize monitoring for changes to:
  > - Privileged group membership
  > - AdminSDHolder and protected groups
  > - GPO objects and SYSVOL
  > - Delegation attributes and ACLs on critical OUs and accounts
  > - Reduce reconnaissance exposure
  > - Evaluate and (where compatible) remove broad principals from legacy “compatibility” groups.
  > - For session enumeration, apply a controlled hardening approach (for example, NetCease) to reduce low-privileged visibility of logged-on sessions and shares on servers/DCs.
  > - Operationalize alerting
  > - Alert on:
  > - Privileged group membership changes.
  > - Directory object ACL changes on Tier 0 targets.
  > - GPO creation/modification/link changes.
  > - New service principals, delegation settings, and authentication policy changes.
  > - Validate log storage and forwarding
  > - Increase Security log size on DCs to reduce rollover.
  > - Ensure DC logs are forwarded centrally with integrity controls and access restrictions.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Link a GPO to the Domain Controllers OU that enables the Advanced Audit Policy subcategories listed above (Directory Service Changes and Security Group Management first), set "Audit: Force audit policy subcategory settings" so that they override the legacy categories, raise the maximum Security log size to at least 1 GB and forward the events to a central log collection (for example a SIEM).
  > See also AD-0621 (logging of changes to Tier 0 objects (SACLs)), AD-0619 (audit and logging baseline of the Tier 0 hosts), AD-0915 (PowerShell and command line logging).
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations
  - https://learn.microsoft.com/windows/security/threat-protection/auditing/advanced-security-audit-policy-settings
  - https://learn.microsoft.com/windows/security/threat-protection/auditing/advanced-audit-policy-configuration
  - https://www.powershellgallery.com/packages/NetCease/1.0.3
  - https://csrc.nist.gov/publications/detail/sp/800-92/final
- category: Logging
- postureWeight: 4.8

### AD-0621

- id: AD-0621
- title: Directory Service Changes Not Logged for Tier 0 Objects
- area: PG06
- areas:
  - PG06
- status: pass
- raw: Pass
- label: Met
- severity: medium
- severityRank: 2
- summary: Directory change auditing is enabled and the 4 sensitive objects log changes.
- cvss: 4.8
- affected: 0
- moreDetails: 0
- risk: SACLs (auditing entries) define which changes to directory objects are logged. Without logging of changes to Tier 0 objects (domain root, AdminSDHolder, privileged groups) manipulations such as ACL changes or new group members stay undetected. During an incident it cannot be traced what the attacker changed.
- mitigation:
  > - Implement Advanced Audit Policy via GPO with domain-wide consistency for DCs:
  > - Enable Directory Service Changes and ensure event volume is manageable via filtering and centralization rather than disabling logging.
  > - Centralize logs:
  > - Forward DC security logs to a central platform (SIEM) with appropriate retention (aligned to detection and forensics needs).
  > - Build Tier-0 detections:
  > - Alert on changes to privileged group membership, AdminSDHolder, delegation attributes, GPO changes, and newly created highly privileged accounts.
  > - Establish operational discipline:
  > - Treat privileged directory changes as change-controlled activities.
  > - Periodically validate that auditing is still active (GPO drift and “temporary” disablements are common).
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: (1) Enable the subcategory “Directory Service Changes” of the advanced audit policy (success) on all domain controllers. (2) Set auditing entries (SACL) for “Everyone” on the domain root, AdminSDHolder, privileged groups and the OU Domain Controllers: successful writes, WriteDACL and WriteOwner, inherited by descendants. (3) Forward the events 5136, 5137, 5138, 5139 and 5141 to the central log store.
  > See also AD-0619 (audit and logging baseline of the Tier 0 hosts), AD-0915 (PowerShell and command line logging), AD-0620 (audit gaps on domain controllers).
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations
- category: Logging
- postureWeight: 4.8

### AD-0622

- id: AD-0622
- title: AD-Integrated DNS Zones Without Change Auditing
- area: PG06
- areas:
  - PG06
- status: pass
- raw: Pass
- label: Met
- severity: medium
- severityRank: 2
- summary: DNS record changes are logged for the only AD-integrated zone.
- cvss: 5.9
- affected: 0
- moreDetails: 0
- risk: AD-integrated DNS zones are stored in the directory. Whoever changes records there can redirect names to systems of the attacker, for example domain controllers or file servers. Without auditing of the changes (events 5136, 5137, 5141) such manipulations go unnoticed.
- mitigation:
  > - Enable DNS logging appropriately:
  > - Configure DNS logging levels suitable for detection without overwhelming storage (start with sensitive zones/records).
  > - Define “sensitive DNS records”:
  > - AD locator records, management endpoints, PKI enrollment endpoints, jump hosts, monitoring and SIEM endpoints.
  > - Alert on changes:
  > - Trigger alerts for modifications to sensitive records and for unusual change volumes.
  > - Enforce governance:
  > - Require change tickets for DNS modifications impacting identity services.
  > - Response playbook:
  > - If sensitive records change unexpectedly, treat it as a potential credential interception setup and investigate authentication anomalies.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Enable Directory Service Changes (success) on the domain controllers and add a SACL to each AD-integrated DNS zone that logs successful writes, creation and deletion of child objects by Everyone, inherited to descendants. Alert on events 5136, 5137 and 5141 for dnsNode objects that were not created by the DHCP or DNS service accounts.
  > See also AD-0615 (security of the DNS zones), AD-0616 (WPAD and ISATAP records in DNS), AD-0614 (LLMNR, NetBIOS and WPAD on the computers).
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations
- category: Logging
- postureWeight: 5.9

### AD-0629

- id: AD-0629
- title: SYSVOL Replicates with DFSR
- area: PG06
- areas:
  - PG06
- status: pass
- raw: Pass
- label: Met
- severity: medium
- severityRank: 2
- summary: SYSVOL replicates via DFSR.
- cvss: 5.3
- affected: 0
- moreDetails: 0
- risk: When the old replication fails, the domain controllers distribute different versions of the Group Policies, and security settings do not reach all computers. New domain controllers with a current Windows Server version cannot be added until the migration is complete.
- mitigation: Check the replication, then migrate with dfsrmig step by step through the states Prepared, Redirected and Eliminated. Wait in each state until all domain controllers have reached it. After Eliminated there is no way back.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Migrate SYSVOL to DFSR (dfsrmig state Eliminated).
  > See also AD-0603 (replication health).
- references:
  - https://learn.microsoft.com/windows-server/storage/dfs-replication/migrate-sysvol-to-dfsr
- category: Infrastructure Security
- postureWeight: 5.3

### AD-0630

- id: AD-0630
- title: Current Functional Levels
- area: PG06
- areas:
  - PG06
- status: pass
- raw: Pass
- label: Met
- severity: medium
- severityRank: 2
- summary: The domain and forest functional levels are current.
- cvss: 6.5
- affected: 0
- moreDetails: 0
- risk: Protective features are missing as long as the level is too low, for example the Protected Users group and authentication policies. Stolen credentials of administrators are then easier to use.
- mitigation: Check that all domain controllers run a suitable Windows Server version and that the replication works. Raise the domain functional level first and then the forest functional level.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Replace domain controllers that block a higher level, then raise the domain functional level and the forest functional level.
  > See also AD-0601 (operating systems of the domain controllers).
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/active-directory-functional-levels
- category: Operations
- postureWeight: 6.5

### AD-0904

- id: AD-0904
- title: No legacy credential storage (LM hash, reversible encryption)
- area: PG09
- areas:
  - PG09
- status: pass
- raw: Pass
- label: Met
- severity: medium
- severityRank: 2
- summary: LM hashes are disabled and no accounts permit reversible encryption.
- cvss: 6.5
- affected: 0
- moreDetails: 0
- risk:
  > - Tier 0 impact: Elevated risk that any compromise involving NTDS.dit access or replication yields faster credential recovery for privileged accounts, enabling rapid domain dominance.
  > - Tier 1/2 impact: Increased success rate for password cracking and credential reuse across systems, enabling lateral movement and ransomware spread.
  > - Business impact: Shorter attacker time-to-impact; higher probability of full environment compromise following initial foothold.
- mitigation:
  > Step 1 — Inventory dependencies before enforcement
  > - Identify any systems that require:
  > - LM/NTLMv1 compatibility, or
  > - Reversible encryption (legacy CHAP/IAS/RRAS scenarios)
  > - Where dependencies exist, define a migration plan:
  > - Upgrade applications/protocols to modern authentication.
  > - Isolate legacy systems in a containment zone until decommissioned.
  > Step 2 — Disable reversible password storage (domain-wide)
  > - In the Default Domain Policy (or a dedicated password policy GPO), set:
  > - Store passwords using reversible encryption = Disabled
  > - Confirm the effective domain password policy reflects reversible encryption being disabled.
  > Step 3 — Remove account-level reversible encryption allowances
  > - Identify accounts with ENCRYPTED_TEXT_PASSWORD_ALLOWED.
  > - For each account:
  > - Remove the flag (via ADUC attribute editor or scripted correction).
  > - Perform a forced password change (service accounts must be coordinated with application owners).
  > - For service accounts:
  > - Prefer migration to gMSA to eliminate static password storage and operational password resets.
  > Step 4 — Prevent LM hash storage and purge legacy hashes
  > - Set:
  > - Network security: Do not store LAN Manager hash value on next password change = Enabled
  > - Plan a staged credential rotation:
  > - Tier 0 accounts first (Domain Admins, service principals, krbtgt handled separately by its own check).
  > - Tier 1 service accounts and admins.
  > - Tier 2 user accounts.
  > - After rotation, verify no systems require LM/NTLMv1; if they do, treat that as a separate “weak protocol usage” finding requiring remediation.
  > Step 5 — Validate operational and security outcomes
  > - Validate application authentication continues for all dependent services.
  > - Confirm that password changes have been executed for accounts previously storing reversible/LM material.
  > - Update security monitoring to alert on attempts to re-enable these settings.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Enable 'Do not store LM hash' on all systems, disable reversible encryption in the domain policy, and reset any accounts still marked for reversible storage.
  > See also AD-0205 (reversible encryption in the domain policy, fine-grained policies and accounts), AD-0912 (weak credential security options, among them LM hashes).
- references:
  - https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/store-passwords-using-reversible-encryption
  - https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/network-security-do-not-store-lan-manager-hash-value-on-next-password-change
  - https://attack.mitre.org/techniques/T1003/
- category: Group Policy
- postureWeight: 6.5

### AD-0908

- id: AD-0908
- title: Attack Surface Reduction Rules Not Enforced
- area: PG09
- areas:
  - PG09
- status: pass
- raw: Pass
- label: Met
- severity: medium
- severityRank: 2
- summary: The attack surface reduction rules for LSASS credential theft, PsExec/WMI process creation and vulnerable drivers are set to block.
- cvss: 5.3
- affected: 0
- moreDetails: 0
- risk: Attack surface reduction (ASR) rules block typical attack techniques, for example reading credentials from LSASS, process starts through PsExec and WMI or loading vulnerable drivers. If they are not in block mode, these techniques remain possible on the endpoints.
- mitigation:
  > - Roll out the rules in audit mode and review the events for a few weeks.
  > - Switch *Block credential stealing from the Windows local security authority subsystem*, *Block process creations originating from PSExec and WMI commands* and *Block abuse of exploited vulnerable signed drivers* to block, with documented exclusions.
  > - Deploy through Group Policy, Intune or Defender for Endpoint and monitor the rule events centrally.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Configure the attack surface reduction rules through Group Policy (or the endpoint management tool that owns Defender) and set at least the LSASS credential theft rule to block.
- collectionNote: The rules are only visible here when a Group Policy sets them. If Defender is managed with Intune or Defender for Endpoint, the state appears as not configured. Check there before acting on this finding.
- references:
  - https://learn.microsoft.com/defender-endpoint/attack-surface-reduction-rules-reference
- category: Group Policy
- postureWeight: 5.3

### AD-0911

- id: AD-0911
- title: Secure channel and machine password policy not weakened
- area: PG09
- areas:
  - PG09
- status: pass
- raw: Pass
- label: Met
- severity: medium
- severityRank: 2
- summary: No policy disables machine account password changes or weakens the secure channel.
- cvss: 6.5
- affected: 0
- moreDetails: 0
- risk: Machine account passwords are long random secrets, so their rotation is an additional layer of protection against stolen credentials rather than against guessing. Disabling it turns a one-time theft into permanent access to the machine identity.
- mitigation:
  > - Remove *Domain member: Disable machine account password changes* and *Domain controller: Refuse machine account password changes* from every GPO.
  > - Keep *Digitally sign secure channel data* and *Digitally encrypt secure channel data* enabled and require strong session keys.
  > - Leave the maximum machine account password age at the default of 30 days or set it to at most 90 days.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Remove the policies that stop machine account password changes, restore signing and sealing of the secure channel and reset the passwords of machines that have not rotated them.
- references:
  - https://learn.microsoft.com/windows/security/threat-protection/security-policy-settings/domain-member-disable-machine-account-password-changes
- category: Group Policy
- postureWeight: 6.5

### AD-0915

- id: AD-0915
- title: PowerShell and Command Line Logging Not Enforced
- area: PG09
- areas:
  - PG09
- status: pass
- raw: Pass
- label: Met
- severity: medium
- severityRank: 2
- summary: Script block logging, module logging and command line capture are enforced for domain controllers and members.
- cvss: 5.3
- affected: 0
- moreDetails: 0
- risk: Script block logging records the code that PowerShell actually runs after deobfuscation. The command line of a process creation event shows the arguments of started programs. Without both, attacks with PowerShell and built-in tools can hardly be traced, and detection rules in the SIEM do not trigger.
- mitigation:
  > - Enable *Turn on PowerShell Script Block Logging* and *Turn on Module Logging* for the whole domain.
  > - Enable *Include command line in process creation events* (Administrative Templates > System > Audit Process Creation) and the Process Creation audit subcategory.
  > - Forward the PowerShell Operational and Security logs to a central collector and size them for the volume.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Create a GPO linked to the domain that enables script block logging, module logging and command line capture, and forward the resulting events to a central log collector.
  > See also AD-0621 (logging of changes to Tier 0 objects (SACLs)), AD-0619 (audit and logging baseline of the Tier 0 hosts), AD-0620 (audit gaps on domain controllers).
- collectionNote: Both are policy settings and are evaluated from the effective Group Policy of the domain controllers and of the domain root.
- references:
  - https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_logging_windows
- category: Logging
- postureWeight: 5.3

### AD-0917

- id: AD-0917
- title: All GPOs can be read and applied by their targets
- area: PG09
- areas:
  - PG09
- status: pass
- raw: Pass
- label: Met
- severity: medium
- severityRank: 2
- summary: All 4 GPOs can be read by Authenticated Users or Domain Computers and applied by the intended computers or users.
- cvss: 4.3
- affected: 0
- moreDetails: 0
- risk: GPOs only take effect when the affected accounts may read and apply them. If the rights “Read” or “Apply group policy” are missing, security settings are silently not applied without any error standing out. The systems stay unhardened.
- mitigation:
  > - Give Authenticated Users (or at least Domain Computers) the Read permission on every GPO; remove only 'Apply group policy' for a security filter.
  > - Add the filter group with Read and Apply group policy to a GPO that was filtered.
  > - Delete a GPO that is linked but meant for nobody.
  > - Check the result with the Group Policy Results wizard on a target computer.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Grant Authenticated Users or Domain Computers the Read permission on every GPO and the right to apply to the group the GPO is meant for.
- collectionNote: The permissions are those of the group policy container in Active Directory. 'Read' is any permission that includes it (Edit settings and Edit settings, delete, modify security included); 'Apply group policy' is the extended right edacfd8f-ffb3-11d1-b41d-00a0c968f939. A GPO counts as linked when an enabled link in the domain, an OU or a site points to it.
- references:
  - https://learn.microsoft.com/troubleshoot/windows-server/group-policy/apply-group-policy-using-security-group-filtering
- mitre:
  - T1484.001
- category: Group Policy
- postureWeight: 4.3

### AD-1001

- id: AD-1001
- title: CA auditing is complete (DETECT)
- area: PG10
- areas:
  - PG10
- status: pass
- raw: Pass
- label: Met
- severity: medium
- severityRank: 2
- summary: Every CA logs all groups of events (CAs read: 1).
- cvss: 5.3
- affected: 0
- moreDetails: 0
- risk: The abuse of the certificate services stays undetected. After an incident it cannot be established which certificates an attacker received, and so which ones have to be revoked.
- mitigation:
  > - Switch on all events: certutil -config "&lt;CA host>\&lt;CA name>" -setreg CA\AuditFilter 127, then restart the Certificate Services service.
  > - Set the audit policy "Audit Certification Services" (Object Access) to success and failure on the CA servers.
  > - Send the events to the SIEM, above all 4886 and 4887 (request, issue), 4882 and 4890 to 4892 (permissions, configuration), 4899 and 4900 (templates).
  > - Raise an alert when the requester and the subject of a certificate differ.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Set the AuditFilter of every CA to 127, switch on the audit policy "Audit Certification Services" on the CA servers and evaluate the events centrally.
- collectionNote: The value AuditFilter is read from the CA configuration in the registry of the CA host. The CA only writes the events when the audit policy "Audit Certification Services" is active on the server as well; this policy is not read.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-cs/active-directory-certificate-services-overview
- mitre:
  - T1649
- category: PKI
- postureWeight: 5.3

### AD-1004

- id: AD-1004
- title: No expired or expiring CA certificates
- area: PG10
- areas:
  - PG10
- status: pass
- raw: Pass
- label: Met
- severity: medium
- severityRank: 2
- summary: The 3 published CA certificates are valid for more than 90 days.
- cvss: 5.9
- affected: 0
- moreDetails: 0
- risk: When a CA certificate expires, all services that depend on it fail, for example smart card sign-in, LDAPS and VPN.
- mitigation:
  > - Renew the CA certificate with a new key at least 90 days before it expires.
  > - Remove expired and unused CA certificates from the Certification Authorities, AIA and NTAuthCertificates containers.
  > - Track the expiry of all CA certificates.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Renew CA certificates in time with a new key and remove expired ones from Active Directory.
- collectionNote: The certificates are parsed from the cACertificate attribute of the PKI containers in the Configuration partition. Certificates that have expired or expire within 90 days warn. AD-1003 and AD-1002 assess the keys and the signatures.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-cs/active-directory-certificate-services-overview
- category: PKI
- postureWeight: 5.9

### AD-1101

- id: AD-1101
- title: Tier 0 accounts are not locked out of lower tiers
- area: PG11
- areas:
  - PG11
- status: pass
- raw: Pass
- label: Met
- severity: medium
- severityRank: 2
- summary: Domain Admins and Enterprise Admins are denied interactive and Remote Desktop logon by Group Policy.
- cvss: 6.5
- affected: 0
- details:
  - Verify that the GPO is linked to every workstation and member server OU.
  - Deny log on locally: Domain Admins, Enterprise Admins via GPO 'Tier Separation' (OU=Servers)
  - Deny log on through Remote Desktop Services: Domain Admins, Enterprise Admins via GPO 'Tier Separation' (OU=Servers)
- moreDetails: 0
- risk: If Domain Admins or Enterprise Admins sign in to workstations and member servers, their credentials remain in memory there and can be harvested by attackers with local administrator rights (violation of the tier boundary). A “Deny logon” policy prevents Tier 0 accounts from leaving any traces on lower tiers at all.
- mitigation:
  > - Create a GPO linked to the workstation and member server OUs (not to the Domain Controllers OU) that adds Domain Admins and Enterprise Admins to *Deny log on locally* and *Deny log on through Remote Desktop Services*.
  > - Add the same groups to *Deny access to this computer from the network* for workstations.
  > - Provide dedicated administration workstations for Tier 0 so that the restriction does not block legitimate work.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Link a GPO that denies interactive and Remote Desktop logon for Domain Admins and Enterprise Admins to every OU that holds workstations and member servers.
- collectionNote: The deny-logon rights in the linked GPOs are evaluated. It is shown that a restriction exists, not that it applies to every computer. Security filtering, WMI filters and OUs without a link are not evaluated.
- references:
  - https://learn.microsoft.com/security/privileged-access-workstations/privileged-access-access-model
- category: Group Policy
- postureWeight: 6.5

#### table

| Object | Finding |
| --- | --- |
|  | Verify that the GPO is linked to every workstation and member server OU. |
| Deny log on locally | Domain Admins, Enterprise Admins via GPO 'Tier Separation' (OU=Servers) |
| Deny log on through Remote Desktop Services | Domain Admins, Enterprise Admins via GPO 'Tier Separation' (OU=Servers) |

- more: 0

### AD-1203

- id: AD-1203
- title: AD Recycle Bin enabled
- area: PG12
- areas:
  - PG12
- status: pass
- raw: Pass
- label: Met
- severity: medium
- severityRank: 2
- summary: The Active Directory Recycle Bin is enabled.
- cvss: 6.5
- affected: 0
- moreDetails: 0
- risk: The AD Recycle Bin keeps deleted objects with all attributes (for example group memberships and SIDs) for the configured retention time and allows restoring them completely. Without it only a tombstone with a few attributes remains of a deleted object. Restoring (for example accidentally deleted administrator accounts, groups or OUs) then requires an extensive authoritative restore from backup. This prolongs outages and recovery.
- mitigation:
  > - Enable AD Recycle Bin (forest-level feature) if not enabled. This is a one-way operation, so align it with change management, but treat it as a baseline control for enterprise AD.
  > - Define and test recovery playbooks:
  > - Identify “must-restore-first” objects (Tier-0 admin accounts, critical groups, DC OU links, authentication GPOs).
  > - Validate that restore actions work under pressure (permissions, tooling, and documentation are available).
  > - Harden operational usage:
  > - Ensure restore rights are limited to appropriate privileged roles (Tier 0).
  > - Log and monitor restore operations; restore activity is rare in normal operations and is therefore a useful signal.
- remediation: Keep the AD Recycle Bin enabled (enabling it cannot be undone). Document and test the restore procedure for deleted objects and monitor the deletion of privileged objects.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/get-started/adac/introduction-to-active-directory-administrative-center-enhancements--level-100-
- category: Domain Configuration
- postureWeight: 6.5

### AD-1208

- id: AD-1208
- title: Redundant Domain Controllers and Covered Sites
- area: PG12
- areas:
  - PG12
- status: pass
- raw: Pass
- label: Met
- severity: medium
- severityRank: 2
- summary: There are at least two writable domain controllers, and critical sites have writable coverage.
- cvss: 5.9
- affected: 0
- moreDetails: 0
- risk: When the only writable domain controller fails, logons and changes in the domain stop, and the recovery depends on the backup alone. Sites without a writable controller cannot change passwords or lock accounts during a network failure.
- mitigation: Run at least two writable domain controllers per domain on separate hardware. Place a writable domain controller in every critical site, or document why a read-only one is enough there.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Maintain at least two writable DCs per domain, and provide writable DC coverage for critical sites or document the read-only design.
  > See also AD-1201 (backups of the domain controllers).
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/plan/planning-domain-controller-placement
- category: Operations
- postureWeight: 5.9

### PKI-ESC12

- id: PKI-ESC12
- title: CA key not protected by an HSM provider authenticated through the registry (ESC12)
- area: PG10
- areas:
  - PG10
- status: pass
- raw: Pass
- label: Met
- severity: medium
- severityRank: 2
- summary: The CA does not use the YubiHSM Key Storage Provider.
- cvss: 5.9
- affected: 0
- moreDetails: 0
- risk: The YubiHSM KSP reads the authentication key of the HSM from HKLM\SOFTWARE\Yubico\YubiHSM\AuthKeysetPassword. An attacker with a shell on the CA host can use this key to sign certificates with the CA key even though the key itself is not exportable. The assessment only sees the provider name; whether the registry value is protected must be verified on the host.
- mitigation: Restrict interactive and remote access to the CA host to PKI administrators, treat the host as Tier 0, prefer network HSMs with per-use authentication and review who can read HKLM\SOFTWARE\Yubico\YubiHSM.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Keep the HSM connector and its authentication key off the CA host where possible (network HSM with per-use authentication), restrict interactive and remote shell access to the CA host to the PKI administrators, and treat the CA host as Tier 0.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-cs/active-directory-certificate-services-overview
- mitre:
  - T1649
- category: PKI
- postureWeight: 5.9

### AD-0309

- id: AD-0309
- title: No empty groups with an adminCount marker
- area: PG03
- areas:
  - PG03
- status: pass
- raw: Pass
- label: Met
- severity: low
- severityRank: 1
- summary: No empty group is still marked as protected.
- cvss: 3.7
- affected: 0
- moreDetails: 0
- risk: Groups that once were members of a privileged group and were emptied later keep the marker adminCount = 1 and the restricted permission inheritance. Their permissions are no longer corrected automatically. They are leftovers with often outdated rights that allow unexpected access when they are used again.
- mitigation: Review each group: delete it if it is no longer needed, otherwise remove it from the protected group it came from, clear adminCount, re-enable ACL inheritance on the object and check where the group is still used in ACLs and GPOs.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Delete the empty groups or clear adminCount and restore ACL inheritance after removing them from the protected group.
  > See also AD-0318 (adminCount of accounts compared with the membership).
- collectionNote: The group inventory (member count, adminCount) comes from the extended directory collection. Groups that Windows creates itself (BUILTIN groups and domain groups with a relative id below 1000, for example Domain Admins, Key Admins or Account Operators) are excluded because they are empty by design in some domains; they are recognised by their SID, so the names may be localized.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory
- mitre:
  - T1098
- category: Privileged Access
- postureWeight: 3.7

### AD-0918

- id: AD-0918
- title: Group Policy Objects in a Broken or Unused State
- area: PG09
- areas:
  - PG09
- status: pass
- raw: Pass
- label: Met
- severity: low
- severityRank: 1
- summary: The 4 GPOs are linked, filled and in step between Active Directory and SYSVOL; SYSVOL holds no orphaned folder and no replication leftover.
- cvss: 3.1
- affected: 0
- moreDetails: 0
- risk: Unlinked, empty or broken GPOs have no effect, but give the impression that protection is in place. Deviating SYSVOL versions point to replication problems. Leftovers without a GPO make traceability harder.
- mitigation:
  > - Resolve the replication problem first when the versions differ: check DFSR (dfsrdiag) and the health of the domain controllers, then save the GPO again so that both versions are raised.
  > - Delete the GPOs that are not linked, empty or disabled after a backup (Backup-GPO), or document why they are kept.
  > - Remove folders in SYSVOL\Policies that have no object after checking their content.
  > - Delete the NtFrs leftovers once the migration from FRS to DFSR is complete.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Fix the SYSVOL replication when versions differ, back up and delete GPOs that are unused or empty, and remove folders and leftovers that have no GPO.
- collectionNote: A GPO is linked when an enabled or disabled link in the domain, an OU or a site points to it. The version compares the versionNumber of the group policy container with the Version line of GPT.INI; the high word counts changes of the computer configuration, the low word of the user configuration.
- references:
  - https://learn.microsoft.com/troubleshoot/windows-server/group-policy/gpo-sysvol-replication-issues
- mitre:
  - T1484.001
- category: Group Policy
- postureWeight: 3.1

### AD-1204

- id: AD-1204
- title: Tombstone lifetime at least 180 days
- area: PG12
- areas:
  - PG12
- status: pass
- raw: Pass
- label: Met
- severity: low
- severityRank: 1
- summary: The tombstone lifetime is 180 days.
- cvss: 3.7
- affected: 0
- moreDetails: 0
- risk:
  > A tombstone is the placeholder that Active Directory keeps for a deleted object so that the deletion can replicate to all domain controllers. The tombstone lifetime applies forest-wide. It is defined by the attribute tombstoneLifetime on the object “CN=Directory Service,CN=Windows NT,CN=Services” in the configuration partition. If it is not set, the default of the forest applies: 60 days for forests created before Windows Server 2003 SP1, otherwise 180 days.
  > The lifetime limits two things: the maximum allowed age of an AD backup (older backups must no longer be restored) and the time a domain controller may be offline without reintroducing deleted objects when it reconnects (lingering objects). A lifetime that is too short shortens both.
- mitigation: Raise tombstoneLifetime on CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration to 180 days (Set-ADObject ... -Replace @{tombstoneLifetime=180}) and make sure the backup schedule keeps at least one backup inside the period.
- remediation: Keep the tombstone lifetime at 180 days or more. Check the age of the backups in use against this limit.
- collectionNote: The value is read from the Directory Service object in the configuration partition. When the attribute is not set, Active Directory uses 60 days (forests created before Windows Server 2003 SP1); newer forests are created with 180 days.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/manage/ad-forest-recovery-resetting-the-machine-account-password
- mitre:
  - T1490
- category: Domain Configuration
- postureWeight: 3.7

### AD-1205

- id: AD-1205
- title: Organizational units protected from accidental deletion
- area: PG12
- areas:
  - PG12
- status: pass
- raw: Pass
- label: Met
- severity: low
- severityRank: 1
- summary: All 4 organizational units are protected from accidental deletion.
- cvss: 3.8
- affected: 0
- moreDetails: 0
- risk: An organizational unit (OU) contains users, computers, groups and linked GPOs. If it is deleted by accident, all objects and policy links in it are lost. Without the AD Recycle Bin (see AD-1203) this can only be undone through an extensive restore from backup. The protection from accidental deletion prevents this.
- mitigation:
  > - Enable *Protect object from accidental deletion* on the OU properties (Object tab in Active Directory Users and Computers, advanced features on), or run Get-ADOrganizationalUnit -Filter * | Set-ADObject -ProtectedFromAccidentalDeletion $true.
  > - Create new OUs with New-ADOrganizationalUnit -ProtectedFromAccidentalDeletion $true (the default).
  > - Enable the Recycle Bin (AD-1203) so that deleted objects can be restored.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Enable the accidental deletion protection on every organizational unit.
- collectionNote: An OU counts as protected when its own (not inherited) permissions deny “Everyone” both “Delete” and “Delete subtree”. The OU Domain Controllers is protected by default and not part of the check.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/active-directory-domain-services
- category: Operations
- postureWeight: 3.8

### AD-1206

- id: AD-1206
- title: All Sites Connected
- area: PG12
- areas:
  - PG12
- status: pass
- raw: Pass
- label: Met
- severity: low
- severityRank: 1
- summary: There is only one site, it needs no site link.
- cvss: 3.1
- affected: 0
- moreDetails: 0
- risk: A site without a site link is cut off from replication. Its domain controllers work with outdated data: disabled accounts, revoked rights and password changes do not arrive. After an outage longer than the tombstone lifetime, lingering objects are possible (see AD-1204).
- mitigation: Add every site to a site link and review the replication topology with repadmin /showrepl.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Connect every site through a site link.
  > See also AD-1209 (replication interval).
- collectionNote: The site links are read from the container Inter-Site Transports and compared with the site names of the site topology. Sites that are not listed there cannot be assessed.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/plan/designing-the-site-topology
- mitre:
  - T1562
- category: Operations
- postureWeight: 3.1

### AD-1209

- id: AD-1209
- title: Replication Interval at Most 180 Minutes
- area: PG12
- areas:
  - PG12
- status: pass
- raw: Pass
- label: Met
- severity: low
- severityRank: 1
- summary: No site link replicates less often than every 180 minutes.
- cvss: 3.1
- affected: 0
- moreDetails: 0
- risk: Disabled accounts, revoked rights and password changes take effect late at the other site. An attacker can use a blocked account there until the next replication.
- mitigation: Keep the default interval of 180 minutes or less for sites that host domain controllers and enable change notification on links between well-connected sites.
- remediation:
  > Keep this state and monitor changes.
  > If it deviates: Reduce replication intervals above 180 minutes.
  > See also AD-1206 (sites without a site link).
- collectionNote: The interval is read from the site links in the container Inter-Site Transports.
- references:
  - https://learn.microsoft.com/windows-server/identity/ad-ds/plan/designing-the-site-topology
- mitre:
  - T1562
- category: Operations
- postureWeight: 3.1

## plan

- scoreNow: 49
- course: false

### phases


#### 1

- number: 1
- title: Now: close the paths to domain takeover
- when: this week

##### packages


###### tier0-acl

- id: tier0-acl
- no: 1.1
- title: Remove unexpected control over Tier 0 objects
- goal: Permissions on the domain root, AdminSDHolder, domain controllers, OUs and key containers are the shortest path to Domain Admin. Remove every entry that is not an administrator or a system account, and fix the inheritance that brought it back.
- owner: Active Directory team
- effort: Medium (days–weeks)
- fail: 16
- objects: 24
- items:
  - AD-0802
  - AD-0804
  - AD-0801
  - AD-1301.1
  - AD-1301.2
  - AD-1301.3
  - AD-1301.4
  - AD-1301.5
  - AD-1301.6
  - AD-1301.7
  - AD-1301.8
  - AD-1301.9
  - AD-0806
  - AD-0809
  - AD-0811
  - AD-1107

###### pki-templates

- id: pki-templates
- no: 1.2
- title: Close the certificate service attack paths (ESC)
- goal: A vulnerable template or certification authority lets a normal user request a certificate as a domain administrator. Fix the templates, the CA flags and the enrollment permissions.
- owner: PKI team
- effort: Medium (days–weeks)
- fail: 1
- objects: 1
- items:
  - PKI-ESC1

###### admin-membership

- id: admin-membership
- no: 1.3
- title: Reduce the members of privileged groups
- goal: Every extra member of Domain Admins, the operator groups or a nested group is another account whose theft hands over the domain. Remove stale, disabled, nested and daily-use accounts and keep the groups empty by default.
- owner: Active Directory team
- effort: Quick (hours–days)
- fail: 2
- objects: 3
- items:
  - AD-0303
  - AD-0301

#### 2

- number: 2
- title: Next: shrink the attack surface
- when: next weeks

##### packages


###### admin-accounts

- id: admin-accounts
- no: 2.1
- title: Protect the administrator accounts themselves
- goal: Put privileged accounts into Protected Users, mark them as not delegable, give them long rotating passwords or smart cards, and restrict where they can sign in.
- owner: Active Directory team
- effort: Medium (days–weeks)
- fail: 7
- objects: 16
- items:
  - AD-0203
  - AD-0315
  - AD-0704
  - AD-0321
  - AD-0314
  - AD-1103
  - AD-1102

###### kerberos

- id: kerberos
- no: 2.2
- title: Kerberos delegation and roastable accounts
- goal: Service accounts with weak passwords, old encryption or broad delegation can be cracked or abused offline. Move them to group managed service accounts, enable AES, narrow delegation and rotate the krbtgt password. Where a finding concerns the Microsoft Entra Kerberos object (AzureADKerberos, cloud Kerberos trust), for example in AD-0703 or AD-0109, the object is expected and is not removed: rotate its key regularly with Set-AzureADKerberosServer -RotateServerKey.
- owner: Active Directory team
- effort: Medium (days–weeks)
- fail: 6
- objects: 10
- items:
  - AD-0703
  - AD-0501
  - AD-0502
  - AD-0109
  - AD-0208
  - AD-0504

###### trusts

- id: trusts
- no: 2.3
- title: Secure the trusts and migration leftovers
- goal: A weak trust or a leftover sIDHistory lets an attacker in another domain act as an administrator here. Enable SID filtering, remove unused trusts and clean up old SIDs. Where a finding concerns the trust to kerberos.microsoftonline.com (Microsoft Entra Kerberos), for example in AD-0102, it is expected and is not removed: rotate the key of Microsoft Entra Kerberos regularly with Set-AzureADKerberosServer -RotateServerKey.
- owner: Active Directory team
- effort: Medium (days–weeks)
- fail: 2
- objects: 2
- items:
  - AD-0103
  - AD-0101

###### legacy-protocols

- id: legacy-protocols
- no: 2.4
- title: Switch off legacy protocols
- goal: Unsigned LDAP and SMB, NTLM, LLMNR and anonymous access make relay and credential-theft attacks work. Audit first, then enforce signing and restrict NTLM.
- owner: Server and network team
- effort: Project (weeks–months)
- fail: 1
- objects: 1
- items:
  - AD-0604

###### local-admin

- id: local-admin
- no: 2.5
- title: Local administrators and logon restrictions
- goal: Shared local administrator passwords and broad logon rights let one compromised computer lead to the next. Roll out LAPS, remove broad groups from local administrators and restrict remote logon.
- owner: Group Policy and Windows team
- effort: Medium (days–weeks)
- fail: 2
- objects: 6
- items:
  - AD-0608
  - AD-1106

#### 3

- number: 3
- title: Then: harden, operate and tidy up
- when: this quarter

##### packages


###### pki-keys

- id: pki-keys
- no: 3.1
- title: CA keys, certificates and TLS
- goal: Protect CA signing keys in hardware, renew weak or expiring CA certificates and domain controller certificates, and disable old TLS versions.
- owner: PKI team
- effort: Project (weeks–months)
- fail: 1
- objects: 1
- items:
  - AD-1003

###### password-policy

- id: password-policy
- no: 3.2
- title: Password and account hygiene
- goal: Align the domain password policy with long passwords (at least 14 characters) without time-based forced changes, and change passwords when there is a reason, for example a suspected compromise. Set the account lockout policy, provide MFA or passwordless sign-in and a password manager for administrators, and clean up accounts that are marked 'password never expires', need no password or are not used.
- owner: Active Directory team
- effort: Quick (hours–days)
- fail: 5
- objects: 8
- items:
  - AD-0207
  - AD-0206
  - AD-0202
  - AD-0401
  - AD-0201

###### domain-settings

- id: domain-settings
- no: 3.3
- title: Domain-wide settings
- goal: Small switches with a large effect: MachineAccountQuota, default containers, Kerberos ticket lifetimes and armoring, time synchronization, Recycle Bin and tombstone lifetime.
- owner: Active Directory team
- effort: Quick (hours–days)
- fail: 1
- objects: 1
- items:
  - AD-0108

###### legacy-systems

- id: legacy-systems
- no: 3.4
- title: Retire unsupported and unused systems
- goal: Unsupported operating systems, missing patches and dormant computer or domain controller accounts are the entry points that are easiest to find. Upgrade or switch them off, then delete the accounts.
- owner: Server team
- effort: Project (weeks–months)
- fail: 5
- objects: 27
- items:
  - AD-0628
  - AD-0627
  - AD-0406
  - AD-0402
  - AD-1207

###### ad-operations

- id: ad-operations
- no: 3.5
- title: Recovery and directory operations
- goal: Test the forest recovery plan, back up every site, keep replication healthy and remove duplicate objects.
- owner: Active Directory team
- effort: Medium (days–weeks)
- fail: 1
- objects: 1
- items:
  - AD-1201

###### gpo-hygiene

- id: gpo-hygiene
- no: 3.6
- title: Group Policy hygiene and coverage
- goal: Make sure every system is reached by policy: move computers out of the default container, repair filtered or unreadable GPOs and delete broken or unused ones.
- owner: Group Policy team
- effort: Medium (days–weeks)
- fail: 1
- objects: 34
- items:
  - AD-0920

###### baseline-servers

- id: baseline-servers
- no: 3.7
- title: Roll out the security baseline for domain controllers and servers
- goal: These findings are one task: import the Microsoft and CIS baseline GPOs, test them on a pilot OU and link them. The individual deviations then disappear together.
- owner: Group Policy team
- effort: Project (weeks–months)
- fail: 12
- objects: 517
- items:
  - AD-0623
  - AD-0921
  - AD-0625
  - AD-0922
  - AD-0923
  - AD-0926
  - AD-0927
  - AD-0928
  - AD-0624
  - AD-0626
  - AD-0924
  - AD-0925

###### baseline-clients

- id: baseline-clients
- no: 3.8
- title: Roll out the security baseline for Windows 11 clients
- goal: Import the CIS Windows 11 baseline GPOs, test them on a pilot group of clients and link them to the client OUs.
- owner: Group Policy and Windows team
- effort: Project (weeks–months)
- fail: 8
- objects: 551
- items:
  - AD-0929
  - AD-0930
  - AD-0931
  - AD-0934
  - AD-0935
  - AD-0936
  - AD-0932
  - AD-0933

## banners

- banners:
  - Simulation – demo data

## notes

- notes:
  - The results come from the simulation (demo data).
  - The checks AD-0614 and AD-0610 were only partially assessable; each result applies to the assessed part.

## method

- title: How the AD security check is performed
- notes:
  - The index (0–100) is computed from the assessed checks weighted by CVSS; an open critical finding caps the overall index. Grades: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 50, otherwise F.
  - Checks that are not assessable or not applicable do not count towards the index.
  - For checks that are not assessable or not applicable, severity and CVSS are not rated; they do not count as open findings by severity.
  - Concepts, processes and the installed patch level are not visible in the directory; they are not part of the rating.
  - The cap of the overall index counts only failed checks (no warnings) with a weight of 9.0 or more (CVSS), 9 in this run. The number of critical findings (11) follows the severity instead and includes warnings; the two numbers can therefore differ.
  - The results reflect the state at the time of collection and are confidential.
- identifierNotes:
  - AD-0623 to AD-0626 and AD-0921 to AD-0928 compare the same Group Policy of the domain controllers with two baselines, the Microsoft Security Baseline and the CIS Benchmark. For some settings the two expect different values, for example for the account lockout threshold (Microsoft: 1 to 10 failed attempts, CIS: 1 to 5). A domain controller can then meet only one of the two, and the same setting can appear as a deviation in both findings. Such settings carry a note in the finding with the value of the other baseline. Which baseline is binding is for the organisation to decide.

### steps

| 1 | 2 |
| --- | --- |
| Preparation | Domain and reading account agreed; SOC informed |
| Collection | Read-only access to LDAP and SYSVOL, optionally the registry of DCs and CAs |
| Analysis | 177 automated checks in 13 audit areas |
| Rating | CVSS weighted index per audit area and overall, attack paths to domain takeover |
| Report | Findings and action plan |


### identifiers

| 1 | 2 |
| --- | --- |
| AD-aann | Checks of the scanner: aa is the audit area (AD-0312 belongs to PG03), nn the running number |
| AD-0623 to AD-0626, AD-0921 to AD-0936 | Comparison of the Group Policies with the Microsoft Security Baseline Windows Server 2022 (DC), the CIS Microsoft Windows Server 2022 Benchmark v5.1.0 (DC), the CIS Microsoft Windows 11 Enterprise Benchmark v5.1.1 and the CIS Microsoft Defender Antivirus Benchmark v1.0.1 |
| PKI-ESCn | AD Certificate Services: abuse techniques ESC1–ESC16 |


## scale

| 1 | 2 | 3 |
| --- | --- | --- |
| pass | Met | Requirement fully implemented. |
| fail | Not met | Requirement not implemented or only with limitations; action required. |
| accepted | Risk accepted | Finding known, risk deliberately accepted. |
| notAssessable | Not assessable | Data not readable or not collected in this run. |
| notApplicable | Not applicable | The checked component is not present in the environment. |


## runInfo

| 1 | 2 |
| --- | --- |
| Customer | Example Ltd |
| Domain | lab.local |
| Date | 2 January 2027, 16:24 |
| Profile | AD Security Check |
| Checks | 177 |
| Mode | Simulation |
| Product | Security Scanner |
| Version | ad-security-scanner v1.0.0 |


## ad

- pathCheck: true
- pathCheckId: AD-1301

### attackPaths


#### 1

- entry: Exchange Windows Permissions
- kind: group
- exposed: 0
- length: 1

##### steps

| relation | to |
| --- | --- |
| WriteDacl (can change the permissions) | Domain root |


#### 2

- entry: IAM Connector
- kind: user
- exposed: 0
- length: 1

##### steps

| relation | to |
| --- | --- |
| write access to all properties (GenericWrite) | Domain Admins |


#### 3

- entry: Monitoring
- kind: user
- exposed: 0
- length: 1

##### steps

| relation | to |
| --- | --- |
| DCSync (replication rights on the domain) | Domain root |


#### 4

- entry: SRV-ERP01
- kind: computer
- exposed: 0
- length: 1

##### steps

| relation | to |
| --- | --- |
| unconstrained delegation: captures the TGT of a coerced domain controller | Domain Controllers |


#### 5

- entry: SRV-WEB01
- kind: computer
- exposed: 0
- length: 1

##### steps

| relation | to |
| --- | --- |
| constrained delegation to a service of a domain controller | DC01 |


#### 6

- entry: Helpdesk
- kind: group
- exposed: 0
- length: 3

##### steps

| relation | to |
| --- | --- |
| full control (GenericAll) | OU=Service |
| contains the object | svc_backup |
| group membership | Domain Admins |


#### 7

- entry: Onboarding Service
- kind: user
- exposed: 0
- length: 3

##### steps

| relation | to |
| --- | --- |
| write access to all properties (GenericWrite) | OU=Service |
| contains the object | svc_backup |
| group membership | Domain Admins |


#### 8

- entry: Server Team
- kind: group
- exposed: 0
- length: 3

##### steps

| relation | to |
| --- | --- |
| full control (GenericAll) | OU=Servers |
| contains the object | SRV-WEB01 |
| constrained delegation to a service of a domain controller | DC01 |


#### 9

- entry: SQL Team
- kind: group
- exposed: 0
- length: 3

##### steps

| relation | to |
| --- | --- |
| write access to all properties (GenericWrite) | OU=Servers |
| contains the object | SRV-WEB01 |
| constrained delegation to a service of a domain controller | DC01 |


### chokePoints

| node | paths |
| --- | --- |
| Domain root | 2 |
| OU=Servers | 2 |
| OU=Service | 2 |
| SRV-WEB01 | 2 |
| svc_backup | 2 |


### graph

- omitted: 0

#### nodes


##### 1

- n: Account Operators
- k: group
- f:
  - tier0
- g: group with control of the domain

##### 2

- n: Administrators
- k: group
- f:
  - tier0
- g: group with control of the domain

##### 3

- n: Backup Operators
- k: group
- f:
  - tier0
- g: group with control of the domain

##### 4

- n: DC01
- k: computer
- f:
  - dc
  - tier0
- g: is a domain controller

##### 5

- n: DC02
- k: computer
- f:
  - dc
  - tier0
- g: is a domain controller

##### 6

- n: DnsAdmins
- k: group
- f:
  - tier0
- g: group with control of the domain

##### 7

- n: Domain Admins
- k: group
- f:
  - tier0
- g: group with control of the domain

##### 8

- n: Domain Controllers
- k: group
- f:
  - tier0
- g: group with control of the domain

##### 9

- n: Enterprise Admins
- k: group
- f:
  - tier0
- g: group with control of the domain

##### 10

- n: Enterprise Domain Controllers
- k: group
- f:
  - tier0
- g: group with control of the domain

##### 11

- n: Enterprise Key Admins
- k: group
- f:
  - tier0
- g: group with control of the domain

##### 12

- n: Group Policy Creator Owners
- k: group
- f:
  - tier0
- g: group with control of the domain

##### 13

- n: Key Admins
- k: group
- f:
  - tier0
- g: group with control of the domain

##### 14

- n: CN=a1b2c3d4-0000-4000-8000-1234567890ab
- k: object
- g: AD FS key: tokens for any account

##### 15

- n: CN=ADFS
- k: object
- g: AD FS key: tokens for any account

##### 16

- n: CN=AdminSDHolder
- k: object
- g: AdminSDHolder: its ACL is copied to all protected accounts

##### 17

- n: CN=Policies
- k: object
- g: holds all Group Policy objects

##### 18

- n: Domain root
- k: object
- g: domain object: control of the domain

##### 19

- n: GPO Default Domain Policy
- k: object
- f:
  - policy
- g: applies to the domain controllers

##### 20

- n: GPO Default Domain Controllers Policy
- k: object
- f:
  - policy
- g: applies to the domain controllers

##### 21

- n: OU=Domain Controllers
- k: object
- g: contains the domain controllers

##### 22

- n: \\lab.local\NETLOGON
- k: object
- f:
  - policy
- g: SYSVOL: policies and scripts of the domain controllers

##### 23

- n: \\lab.local\SYSVOL\lab.local\Policies
- k: object
- f:
  - policy
- g: SYSVOL: policies and scripts of the domain controllers

##### 24

- n: Print Operators
- k: group
- f:
  - tier0
- g: group with control of the domain

##### 25

- n: Schema Admins
- k: group
- f:
  - tier0
- g: group with control of the domain

##### 26

- n: Server Operators
- k: group
- f:
  - tier0
- g: group with control of the domain

##### 27

- n: e.schulz
- k: user
- f:
  - tier0

##### 28

- n: Exchange Windows Permissions
- k: group

##### 29

- n: Helpdesk
- k: group

##### 30

- n: OU=Servers
- k: object

##### 31

- n: OU=Service
- k: object

##### 32

- n: OU=Staff
- k: object

##### 33

- n: Server Team
- k: group

##### 34

- n: SQL Team
- k: group

##### 35

- n: SRV-WEB01
- k: computer
- f:
  - constrained

##### 36

- n: svc_backup
- k: user
- f:
  - kerberoastable
  - tier0

##### 37

- n: scan.copier
- k: user
- f:
  - asrep

##### 38

- n: SRV-ERP01
- k: computer
- f:
  - unconstrained

##### 39

- n: svc_app
- k: user
- f:
  - kerberoastable

##### 40

- n: svc_sql
- k: user
- f:
  - kerberoastable

##### 41

- n: adm.alice
- k: user
- f:
  - tier0

##### 42

- n: adm.weber
- k: user
- f:
  - tier0

##### 43

- n: Administrator
- k: user
- f:
  - tier0

##### 44

- n: IAM Connector
- k: user

##### 45

- n: Monitoring
- k: user

##### 46

- n: Onboarding Service
- k: user

#### edges

| s | t | k | l | r |
| --- | --- | --- | --- | --- |
| 6 | 1 | memberOf | MemberOf | group membership |
| 8 | 1 | memberOf | MemberOf | group membership |
| 26 | 2 | memberOf | MemberOf | group membership |
| 27 | 17 | control | WriteDacl | WriteDacl (can change the permissions) |
| 28 | 30 | control | GenericAll | full control (GenericAll) |
| 29 | 34 | contains | Contains | contains the object |
| 29 | 37 | contains | Contains | contains the object |
| 30 | 35 | contains | Contains | contains the object |
| 30 | 36 | contains | Contains | contains the object |
| 30 | 39 | contains | Contains | contains the object |
| 31 | 26 | contains | Contains | contains the object |
| 31 | 38 | contains | Contains | contains the object |
| 32 | 29 | control | GenericAll | full control (GenericAll) |
| 33 | 29 | control | GenericWrite | write access to all properties (GenericWrite) |
| 34 | 3 | delegation | AllowedToDelegate | constrained delegation to a service of a domain controller |
| 35 | 6 | memberOf | MemberOf | group membership |
| 37 | 7 | delegation | Unconstrained | unconstrained delegation: captures the TGT of a coerced domain controller |
| 40 | 8 | memberOf | MemberOf | group membership |
| 41 | 6 | memberOf | MemberOf | group membership |
| 42 | 1 | memberOf | MemberOf | group membership |
| 42 | 6 | memberOf | MemberOf | group membership |
| 43 | 6 | control | GenericWrite | write access to all properties (GenericWrite) |
| 44 | 17 | credential | DCSync | DCSync (replication rights on the domain) |
| 45 | 30 | control | GenericWrite | write access to all properties (GenericWrite) |


## certificateTemplates

- lead: All templates that at least one certification authority publishes. A click on the name shows all attributes.

### templates


#### 1

- name: CorpWebServer
- displayName: Corporate Web Server
- purposes:
  - Server authentication
- logon: false
- enrollees:
  - LAB\Web Admins
- suppliesSubject: true
- approval: false
- signatures: 0
- exportableKey: false
- noSecurityExtension: false
- minimalKeySize: 3072
- validityDays: 365
- publishedOn:
  - LAB-CA01
- schemaVersion: 2
- owner: LAB\Enterprise Admins
- distinguishedName: CN=CorpWebServer,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local

#### 2

- name: Machine
- displayName: Computer
- purposes:
  - Client authentication
  - Server authentication
- logon: true
- enrollees:
  - LAB\Domain Computers
- suppliesSubject: false
- approval: false
- signatures: 0
- exportableKey: false
- noSecurityExtension: false
- minimalKeySize: 3072
- validityDays: 365
- publishedOn:
  - LAB-CA01
- schemaVersion: 1
- owner: LAB\Enterprise Admins
- distinguishedName: CN=Machine,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local

#### 3

- name: User
- displayName: User
- purposes:
  - Client authentication
  - Encrypting file system (EFS)
  - Secure email
- logon: true
- enrollees:
  - LAB\Domain Users
- suppliesSubject: false
- approval: false
- signatures: 0
- exportableKey: false
- noSecurityExtension: false
- minimalKeySize: 3072
- validityDays: 365
- publishedOn:
  - LAB-CA01
- schemaVersion: 1
- owner: LAB\Enterprise Admins
- distinguishedName: CN=User,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local

#### 4

- name: VPN-Client
- displayName: VPN Client
- purposes:
  - Client authentication
  - Encrypting file system (EFS)
  - Secure email
- logon: true
- enrollees:
  - LAB\Domain Users
- suppliesSubject: true
- approval: false
- signatures: 0
- exportableKey: false
- noSecurityExtension: false
- minimalKeySize: 2048
- validityDays: 365
- publishedOn:
  - LAB-CA01
- schemaVersion: 2
- owner: LAB\Enterprise Admins
- distinguishedName: CN=VPN-Client,CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=lab,DC=local

## domainInformation

- lead: Facts about the domain, the forest and their services. They are not part of the rating. For a grey tab nothing was found, or the data was not readable.

### tabs


#### domain

- id: domain
- title: Domain
- available: true

##### facts

| label | value |
| --- | --- |
| Domain name | lab.local |
| NetBIOS name | LAB |
| Domain SID | S-1-5-21-1004336348-1177238915-682003330 |
| Created on | 2018-07-08 (8 years) |
| Domain functional level | Windows 2016 |
| Schema version | 88 (Windows Server 2019/2022) |
| KRBTGT password changed | 2023-06-12 (3 years) |
| Account RID 500 | Administrator |
| Computer accounts per user (ms-DS-MachineAccountQuota) | 10 |


#### forest

- id: forest
- title: Forest
- available: true

##### facts

| label | value |
| --- | --- |
| Forest name | lab.local |
| Forest functional level | Windows 2016 |
| Domains | lab.local |
| Additional UPN suffixes | example.com |
| AD Recycle Bin | Enabled |
| Tombstone lifetime | 180 days |


##### tables


###### 1

| Role | Domain controller |
| --- | --- |
| Domain naming master | DC01 |
| Infrastructure master | DC01 |
| PDC emulator | DC01 |
| RID master | DC01 |
| Schema master | DC01 |

- title: FSMO roles

###### 2

| Site | Subnets | RWDC | RODC |
| --- | --- | --- | --- |
| HQ | 3 | 2 | 0 |

- title: Sites

#### trusts

- id: trusts
- title: Trusts
- available: true

##### tables


###### 1

| Target | Direction | Type | Forest transitive | SID filtering (quarantine) | Selective authentication | Created | Changed |
| --- | --- | --- | --- | --- | --- | --- | --- |
| partner.example | Bidirectional | Active Directory | Yes | No | No | 2023-09-20 | 2026-12-13 |

- title: Trusts

#### controllers

- id: controllers
- title: Domain controllers
- available: true

##### facts

| label | value |
| --- | --- |
| Writable (RWDC) | 2 |
| Read-only (RODC) | 0 |


##### tables


###### 1

| Name | Operating system | Site | Global catalog | FSMO roles | Created | Last logon |
| --- | --- | --- | --- | --- | --- | --- |
| DC01 | Windows Server 2022 Standard 10.0 (20348) | HQ | Yes | PDC emulator, RID master, Infrastructure master, Schema master, Domain naming master | 2024-07-16 | 2027-01-01 |
| DC02 | Windows Server 2022 Standard 10.0 (20348) | HQ | Yes | – | 2024-08-05 | 2027-01-01 |

- title: Writable domain controllers (RWDC)

###### 2

| Name | Last restart | Last update installation | KB number |
| --- | --- | --- | --- |
| DC01 | 2026-12-23 (10 days) | 2026-12-23 (10 days) | KB5000001, KB5000002 |
| DC02 | 2026-08-13 (142 days) | 2026-08-12 (143 days) | KB5000000 |

- title: Restart and updates

#### backup

- id: backup
- title: Backup
- available: true

##### facts

| label | value |
| --- | --- |
| Last backup of a domain controller | 2027-01-01 (1 day) |


##### tables


###### 1

| Domain controller | Type | Last backup |
| --- | --- | --- |
| DC01 | RWDC | 2027-01-01 (1 day) |
| DC02 | RWDC | 2026-11-18 (45 days) |

- title: Backup per domain controller

#### dns

- id: dns
- title: DNS
- available: true

##### facts

| label | value |
| --- | --- |
| Zones in the directory | 1 |


##### tables


###### 1

| Zone | Secure updates only | Zone transfer restricted |
| --- | --- | --- |
| lab.local | Yes | Yes |

- title: DNS zones

#### dhcp

- id: dhcp
- title: DHCP
- available: true

##### tables


###### 1

| Name | Authorized on |
| --- | --- |
| dc01.lab.local | 2022-06-27 (4 years) |
| dc02.lab.local | 2025-02-01 (700 days) |

- title: Authorized DHCP servers

#### adcs

- id: adcs
- title: AD CS
- available: true

##### facts

| label | value |
| --- | --- |
| Published certificate templates | 4 |


##### tables


###### 1

| Name | Server | Templates |
| --- | --- | --- |
| LAB-CA01 | ca01.lab.local | 3 |

- title: Certification authorities

###### 2

| Subject | Key | Valid from | Valid until |
| --- | --- | --- | --- |
| CN=LAB-CA01 | RSA 4096 | 2024-07-16 | 2030-11-02 |
| CN=LAB-ROOT-CA | RSA 4096 | 2024-04-07 | 2034-02-14 |

- title: CA certificates in the directory

#### entra

- id: entra
- title: Entra Connect
- available: true

##### facts

| label | value |
| --- | --- |
| Tenant | example.onmicrosoft.com |
| Tenant ID | 00000000-0000-4000-8000-000000000001 |
| Server from the account description | SRV-SYNC01 |


##### tables


###### 1

| Name | Purpose | Created | Password changed |
| --- | --- | --- | --- |
| AZUREADSSOACC$ | Seamless single sign-on | 2024-07-16 | 2025-11-08 (420 days) |
| MSOL_4f2a91c3 | Synchronization | 2024-07-16 | 2026-03-08 (300 days) |

- title: Accounts

#### adfs

- id: adfs
- title: AD FS
- available: true

##### tables


###### 1

| Name | Created |
| --- | --- |
| a1b2c3d4-0000-4000-8000-1234567890ab | 2023-03-04 (3 years) |

- title: Farms (key containers in the directory)

#### exchange

- id: exchange
- title: Exchange
- available: true

##### facts

| label | value |
| --- | --- |
| Organization | LAB |
| Created on | 2022-05-08 (4 years) |
| Version of the organization (objectVersion) | 16763 |
| Exchange schema (rangeUpper) | 17003 |


##### tables


###### 1

| Name | Product | Build | Created |
| --- | --- | --- | --- |
| EX01 | Exchange Server 2019 | 15.2.1748.10 | 2024-07-16 |

- title: Server

#### sccm

- id: sccm
- title: SCCM/MECM
- available: true

##### tables


###### 1

| Name | Site code | Published on |
| --- | --- | --- |
| SMS-Site-P01 | P01 | 2023-09-20 |

- title: Sites

###### 2

| Server | Site code | Version | Published on |
| --- | --- | --- | --- |
| SRV-CM01.lab.local | P01 | 5.00.9128.1000 | 2023-09-20 |

- title: Management points

#### wsus

- id: wsus
- title: WSUS
- available: true

##### tables


###### 1

| Server | Statistics server | Target group | Group Policy | Linked and active |
| --- | --- | --- | --- | --- |
| https://wsus.lab.local:8531 | – | – | Default Domain Controllers Policy | Yes |

- title: WSUS servers from Group Policies

#### wef

- id: wef
- title: Event Forwarding
- available: false
- note: not found

## accounts


### users

- lead: All user accounts of the domain. A click on a column header sorts the table. The last logon (lastLogonTimestamp) is accurate to about 14 days.
- total: 28
- enabled: 25

#### flags

| key | label | text | risk | checkId | count |
| --- | --- | --- | --- | --- | --- |
| enabled | Enabled | The account is enabled. | false |  | 25 |
| disabled | Disabled | The account is disabled. Only unconstrained delegation and the primary group are marked for it. | false |  | 3 |
| active | Active | Enabled and not inactive. | false |  | 22 |
| inactive | Inactive | No logon for more than 90 days. For an account without a logon, the creation date counts. | true | AD-0401 | 3 |
| accessDenied | Access denied | The account was found, but the scan account could not read its state. It counts neither as enabled nor as disabled. Objects that the scan account cannot see at all are missing from the list. | true |  | 0 |
| lockedOut | Locked out | The account was locked out after failed logons at the time of the scan. | false |  | 0 |
| neverLoggedOn | Never logged on | The directory holds no logon for this account. | false |  | 0 |
| passwordNotRequired | Password may be empty | The flag PASSWD_NOTREQD is set: the account may have an empty password. The directory does not show whether it is empty. | true | AD-0207 | 1 |
| passwordHint | Password suspected in description | The description or the info field reads like a password. The text is not stored. | true | AD-0209 | 0 |
| passwordNeverExpires | Password never expires | The account is exempt from password expiry. | true | AD-0206 | 2 |
| passwordOld | Password older than 1 year | The password has not changed for more than 365 days. | true |  | 6 |
| reversibleEncryption | Reversible encryption | The password is stored in a form that can be turned back into plain text. | true | AD-0205 | 0 |
| noPreAuthentication | No Kerberos pre-authentication | The password can be attacked offline without a logon (AS-REP roasting). | true | AD-0208 | 1 |
| servicePrincipalName | Service account (SPN) | The account has a service principal name. With a weak password, Kerberoasting is possible. | false | AD-0501 | 3 |
| unconstrainedDelegation | Unconstrained delegation (enabled) | The account can act as every user who logs on to its service. | true | AD-0701 | 0 |
| unconstrainedDelegationDisabled | Unconstrained delegation (disabled) | The account is disabled, but the right is still set and applies again as soon as someone enables it. | true |  | 0 |
| badPrimaryGroup | Bad primary group | The primary group is neither Domain Users (513) nor Domain Guests (514). | true |  | 0 |
| desEnabled | DES enabled | The account may use Kerberos tickets with DES. This encryption is broken. | true | AD-0504 | 0 |
| sidHistory | SID history | The account carries SIDs of an earlier domain and their rights. | false | AD-0105 | 0 |
| privileged | Privileged | Member of a privileged group, also nested, or protected through adminCount. | false |  | 4 |


#### list

| name | lastLogon | passwordLastSet | created | location | flags |
| --- | --- | --- | --- | --- | --- |
| adm.alice | 2026-12-30 | 2026-12-03 | 2024-07-16 | OU=Admins | enabled active privileged |
| adm.weber | 2026-12-30 | 2026-06-16 | 2024-07-16 | OU=Admins | enabled active privileged |
| alice | 2026-12-30 | 2026-12-03 | 2024-07-16 | OU=Staff | enabled active |
| bob | 2026-12-30 | 2026-12-03 | 2024-07-16 | OU=Staff | enabled active |
| carol | 2026-06-16 | 2026-12-03 | 2024-07-16 | OU=Staff | disabled |
| d.weber | 2026-12-30 | 2026-12-03 | 2024-07-16 | OU=Staff | enabled active |
| e.schulz | 2026-12-30 | 2026-12-03 | 2024-07-16 | OU=Staff | enabled active privileged |
| extern.meyer | 2025-09-09 | 2025-07-11 | 2024-07-16 | OU=Staff | enabled inactive passwordOld |
| f.koch | 2026-12-30 | 2026-12-03 | 2024-07-16 | OU=Staff | enabled active |
| g.bauer | 2026-12-30 | 2026-12-03 | 2024-07-16 | OU=Staff | enabled active |
| h.wolf | 2026-12-30 | 2026-12-03 | 2024-07-16 | OU=Staff | enabled active |
| i.neumann | 2026-12-30 | 2026-12-03 | 2024-07-16 | OU=Staff | enabled active |
| j.brandt | 2026-05-07 | 2026-03-08 | 2024-07-16 | OU=Staff | disabled |
| j.krause | 2026-12-30 | 2026-12-03 | 2024-07-16 | OU=Staff | enabled active |
| k.vogel | 2026-12-30 | 2026-12-03 | 2024-07-16 | OU=Staff | enabled active |
| kiosk.lobby | 2026-12-30 | 2025-11-08 | 2024-07-16 | OU=Staff | enabled active passwordNotRequired passwordOld |
| l.frank | 2026-12-30 | 2026-12-03 | 2024-07-16 | OU=Staff | enabled active |
| m.berger | 2026-12-30 | 2026-12-03 | 2024-07-16 | OU=Staff | enabled active |
| MSOL_4f2a91c3 | 2027-01-01 | 2026-03-08 | 2024-07-16 | CN=Users | enabled active |
| n.roth | 2026-12-30 | 2026-12-03 | 2024-07-16 | OU=Staff | enabled active |
| o.winter | 2026-12-30 | 2026-12-03 | 2024-07-16 | OU=Staff | enabled active |
| p.lang | 2026-06-06 | 2026-04-07 | 2024-07-16 | OU=Staff | enabled inactive |
| q.seidel | 2026-01-27 | 2025-11-28 | 2024-07-16 | OU=Staff | enabled inactive passwordOld |
| r.vogel | 2026-05-07 | 2026-03-08 | 2024-07-16 | OU=Staff | disabled |
| scan.copier | 2026-12-30 | 2024-07-16 | 2024-07-16 | OU=Service | enabled active passwordOld noPreAuthentication |
| svc_app | 2026-12-30 | 2026-09-24 | 2024-07-16 | OU=Staff | enabled active servicePrincipalName |
| svc_backup | 2026-12-30 | 2023-12-29 | 2024-07-16 | OU=Service | enabled active passwordNeverExpires passwordOld servicePrincipalName privileged |
| svc_sql | 2026-12-30 | 2022-11-24 | 2024-07-16 | OU=Service | enabled active passwordNeverExpires passwordOld servicePrincipalName |


### computers

- lead: All computer accounts of the domain. A click on a column header sorts the table. The last logon (lastLogonTimestamp) is accurate to about 14 days.
- total: 38
- enabled: 37

#### flags

| key | label | text | risk | checkId | count |
| --- | --- | --- | --- | --- | --- |
| enabled | Enabled | The account is enabled. | false |  | 37 |
| disabled | Disabled | The account is disabled. Inactivity, an old password and missing LAPS are not marked for it. | false |  | 1 |
| active | Active | Enabled and not inactive. Domain controllers always count as active while they are enabled. | false |  | 35 |
| inactive | Inactive | No logon for more than 90 days, without domain controllers. For an account without a logon, the last password change counts. | true | AD-0402 | 2 |
| accessDenied | Access denied | The account was found, but the scan account could not read its state. It counts neither as enabled nor as disabled. Objects that the scan account cannot see at all are missing from the list. | true |  | 0 |
| neverLoggedOn | Never logged on | The directory holds no logon for this account. | false |  | 1 |
| passwordNotRequired | Password may be empty | The flag PASSWD_NOTREQD is set: the password can be empty or the computer name. The directory does not show whether it is. | true | AD-0211 | 0 |
| passwordOld | Machine password older than 90 days | Windows changes the password every 30 days. An old one means that the computer is gone or cannot change it. | true | AD-0402 | 2 |
| unsupportedSystem | Unsupported operating system | Active computer with an operating system that gets no security updates any more. | true | AD-0406 | 1 |
| noLaps | Without LAPS | Active computer without a LAPS password for its local administrator in the directory. | true | AD-1106 | 5 |
| unconstrainedDelegation | Unconstrained delegation (enabled) | The computer can act as every user who logs on to it. This is normal for domain controllers, which are not marked. | true | AD-0703 | 1 |
| unconstrainedDelegationDisabled | Unconstrained delegation (disabled) | The account is disabled, but the right is still set and applies again as soon as someone enables it. | true |  | 0 |
| badPrimaryGroup | Bad primary group | The primary group is not the intended one: Domain Computers (515), Domain Controllers (516) or Read-only Domain Controllers (521). | true |  | 0 |
| reversibleEncryption | Reversible password | The password is stored in a form that can be turned back into plain text. | true |  | 0 |
| sidHistory | SID history | The account carries SIDs of an earlier domain and their rights. | false | AD-0105 | 0 |
| domainController | Domain controller | Writable or read-only domain controller. | false |  | 2 |


#### list

| name | operatingSystem | lastLogon | passwordLastSet | created | location | flags |
| --- | --- | --- | --- | --- | --- | --- |
| AZUREADSSOACC |  |  | 2025-11-08 | 2024-07-16 | OU=Servers | enabled inactive neverLoggedOn passwordOld |
| CA01 | Windows Server 2022 Standard | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Servers | enabled active |
| DC01 | Windows Server 2022 Standard | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Domain Controllers | enabled active domainController |
| DC02 | Windows Server 2022 Standard | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Domain Controllers | enabled active domainController |
| EX01 | Windows Server 2022 Standard | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Servers | enabled active |
| SRV-CM01 | Windows Server 2022 Standard | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Servers | enabled active |
| SRV-ERP01 | Windows Server 2012 R2 Standard | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Servers | enabled active unsupportedSystem noLaps unconstrainedDelegation |
| SRV-FILE01 | Windows Server 2022 Standard | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Servers | enabled active |
| SRV-PRINT01 | Windows Server 2022 Standard | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Servers | enabled active |
| SRV-SCAN01 | Windows Server 2016 Standard | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Servers | enabled active noLaps |
| SRV-SQL01 | Windows Server 2022 Standard | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Servers | enabled active |
| SRV-SYNC01 | Windows Server 2022 Standard | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Servers | enabled active |
| SRV-WEB01 | Windows Server 2022 Standard | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Servers | enabled active |
| WKS-001 | Windows 11 Enterprise | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Workstations | enabled active |
| WKS-002 | Windows 11 Enterprise | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Workstations | enabled active |
| WKS-003 | Windows 11 Enterprise | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Workstations | enabled active |
| WKS-004 | Windows 11 Enterprise | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Workstations | enabled active |
| WKS-005 | Windows 11 Enterprise | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Workstations | enabled active |
| WKS-006 | Windows 11 Enterprise | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Workstations | enabled active |
| WKS-007 | Windows 11 Enterprise | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Workstations | enabled active noLaps |
| WKS-008 | Windows 11 Enterprise | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Workstations | enabled active |
| WKS-009 | Windows 11 Enterprise | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Workstations | enabled active |
| WKS-010 | Windows 11 Enterprise | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Workstations | enabled active |
| WKS-011 | Windows 11 Enterprise | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Workstations | enabled active noLaps |
| WKS-012 | Windows 11 Enterprise | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Workstations | enabled active |
| WKS-013 | Windows 11 Enterprise | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Workstations | enabled active |
| WKS-014 | Windows 11 Enterprise | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Workstations | enabled active |
| WKS-015 | Windows 11 Enterprise | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Workstations | enabled active |
| WKS-016 | Windows 11 Enterprise | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Workstations | enabled active |
| WKS-017 | Windows 11 Enterprise | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Workstations | enabled active |
| WKS-018 | Windows 11 Enterprise | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Workstations | enabled active |
| WKS-019 | Windows 11 Enterprise | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Workstations | enabled active noLaps |
| WKS-020 | Windows 11 Enterprise | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Workstations | enabled active |
| WKS-021 | Windows 11 Enterprise | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Workstations | enabled active |
| WKS-022 | Windows 11 Enterprise | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Workstations | enabled active |
| WKS-023 | Windows 11 Enterprise | 2026-06-26 | 2026-06-26 | 2024-07-16 | OU=Workstations | enabled inactive passwordOld |
| WKS-024 | Windows 11 Enterprise | 2027-01-01 | 2026-12-13 | 2024-07-16 | OU=Workstations | enabled active |
| WKS-OLD07 | Windows 10 Enterprise | 2026-02-26 | 2026-02-16 | 2024-07-16 | OU=Workstations | disabled |


### groups

- lead: The built-in groups with administrative rights and all users in them, directly or through nested groups. A click on the name shows the members.
- columns:
  - name
  - enabled
  - active
  - passwordNeverExpires
  - lockedOut
  - smartCardRequired
  - serviceAccount
  - cannotBeDelegated
  - created
  - lastLogon
  - passwordLastSet
  - protectedUser
  - distinguishedName

#### groups


##### 1

- name: Account Operators
- external: 0

##### 2

- name: Administrators
- nested:
  - Domain Admins
  - Enterprise Admins
- external: 0

###### rows

| 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| adm.alice | true | true | false | false | true | false | true | 2024-07-16 | 2026-12-30 | 2026-12-03 | true | CN=adm.alice,OU=Admins,DC=lab,DC=local |
| adm.weber | true | true | false | false | false | false | false | 2024-07-16 | 2026-12-31 | 2026-06-16 | false | CN=adm.weber,OU=Admins,DC=lab,DC=local |
| Administrator | true | true | false |  | false | false | true | 2024-07-16 | 2026-12-13 | 2026-09-04 | false | CN=Administrator,CN=Users,DC=lab,DC=local |
| svc_backup | true | true | true | false | false | true | false | 2024-07-16 | 2026-12-31 | 2023-12-29 | false | CN=svc_backup,OU=Admins,DC=lab,DC=local |


##### 3

- name: Backup Operators
- external: 0

###### rows

| 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| e.schulz | true | true | false | false | false | false | false | 2024-07-16 | 2026-12-31 | 2026-06-16 | false | CN=e.schulz,OU=Staff,DC=lab,DC=local |


##### 4

- name: Cert Publishers
- computers:
  - CA01$
- external: 0

##### 5

- name: DnsAdmins
- external: 0

##### 6

- name: Domain Admins
- external: 0

###### rows

| 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| adm.weber | true | true | false | false | false | false | false | 2024-07-16 | 2026-12-31 | 2026-06-16 | false | CN=adm.weber,OU=Admins,DC=lab,DC=local |
| Administrator | true | true | false |  | false | false | true | 2024-07-16 | 2026-12-13 | 2026-09-04 | false | CN=Administrator,CN=Users,DC=lab,DC=local |
| svc_backup | true | true | true | false | false | true | false | 2024-07-16 | 2026-12-31 | 2023-12-29 | false | CN=svc_backup,OU=Admins,DC=lab,DC=local |


##### 7

- name: Enterprise Admins
- external: 0

###### rows

| 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| adm.alice | true | true | false | false | true | false | true | 2024-07-16 | 2026-12-30 | 2026-12-03 | true | CN=adm.alice,OU=Admins,DC=lab,DC=local |


##### 8

- name: Enterprise Key Admins
- external: 0

##### 9

- name: Enterprise Read-only Domain Controllers
- external: 0

##### 10

- name: Group Policy Creator Owners
- external: 0

##### 11

- name: Key Admins
- external: 0

##### 12

- name: Print Operators
- external: 0

##### 13

- name: Read-only Domain Controllers
- external: 0

##### 14

- name: Replicator
- external: 0

##### 15

- name: Schema Admins
- external: 0

##### 16

- name: Server Operators
- external: 0

### services

- lead: Managed service accounts (gMSA, dMSA), users with a service principal name (SPN) and users whose name points to a service account. The scan does not recognize service accounts without these signs. A click on the name shows all attributes.

#### accounts


##### 1

- name: gmsa_web$
- type: gMSA
- recognizedBy: Managed service account
- enabled: true
- privileged: false
- passwordReaders:
  - SRV-WEB01$
- distinguishedName: CN=gmsa_web,CN=Managed Service Accounts,DC=lab,DC=local

##### 2

- name: MSOL_4f2a91c3
- type: User
- recognizedBy: Name
- enabled: true
- active: true
- privileged: false
- passwordNeverExpires: false
- passwordLastSet: 2026-03-08
- lastLogon: 2027-01-01
- encryption: AES
- delegation: None
- noPreAuthentication: false
- reversibleEncryption: false
- cannotBeDelegated: false
- lockedOut: false
- created: 2024-07-16
- distinguishedName: CN=MSOL_4f2a91c3,CN=Users,DC=lab,DC=local

##### 3

- name: scan.copier
- type: User
- recognizedBy: Name
- enabled: true
- active: true
- privileged: false
- passwordNeverExpires: false
- passwordLastSet: 2024-07-16
- lastLogon: 2026-12-30
- encryption: AES
- delegation: None
- noPreAuthentication: true
- reversibleEncryption: false
- cannotBeDelegated: false
- lockedOut: false
- created: 2024-07-16
- distinguishedName: CN=scan.copier,OU=Service,DC=lab,DC=local

##### 4

- name: svc_app
- type: User
- recognizedBy: SPN
- enabled: true
- active: true
- privileged: false
- passwordNeverExpires: false
- passwordLastSet: 2026-09-24
- lastLogon: 2026-12-30
- encryption: AES
- delegation: None
- servicePrincipalNames:
  - HTTP/app.lab.local
- noPreAuthentication: false
- reversibleEncryption: false
- cannotBeDelegated: false
- lockedOut: false
- created: 2024-07-16
- distinguishedName: CN=svc_app,OU=Staff,DC=lab,DC=local

##### 5

- name: svc_backup
- type: User
- recognizedBy: SPN
- enabled: true
- active: true
- privileged: true
- passwordNeverExpires: true
- passwordLastSet: 2023-12-29
- lastLogon: 2026-12-30
- encryption: Not set
- delegation: None
- servicePrincipalNames:
  - backup/srv-file01.lab.local
- privilegedGroups:
  - Administrators
  - Domain Admins
- noPreAuthentication: false
- reversibleEncryption: false
- cannotBeDelegated: false
- lockedOut: false
- created: 2024-07-16
- distinguishedName: CN=svc_backup,OU=Service,DC=lab,DC=local

##### 6

- name: svc_sql
- type: User
- recognizedBy: SPN
- enabled: true
- active: true
- privileged: false
- passwordNeverExpires: true
- passwordLastSet: 2022-11-24
- lastLogon: 2026-12-30
- encryption: RC4
- delegation: None
- servicePrincipalNames:
  - MSSQLSvc/srv-sql01.lab.local:1433
- noPreAuthentication: false
- reversibleEncryption: false
- cannotBeDelegated: false
- lockedOut: false
- created: 2024-07-16
- distinguishedName: CN=svc_sql,OU=Service,DC=lab,DC=local
