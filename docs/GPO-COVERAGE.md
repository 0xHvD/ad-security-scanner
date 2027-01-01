# GPO coverage: which computer gets which Group Policy

The report page **Coverage** and the check **AD-0920** answer two questions: which GPOs reach which computers (and in which order), and which computers are left without policy.

## Method

For every enabled computer account that is a real system (accounts that never logged on and have no operating system, such as `AZUREADSSOACC`, are listed as ignored):

1. **Container chain.** The distinguished name gives the chain domain, parent OUs, own OU. Domain controllers use the Domain Controllers OU.
2. **LSDOU.** GPOs are collected in the processing order: domain, then each OU from the outside in; within a container in link order. Sites are not evaluated.
3. **Inheritance.** An OU with *Block inheritance* drops every non-enforced GPO linked above it. Enforced links survive and are processed last, so they win.
4. **Link and GPO state.** A disabled link, a link to a GPO that no longer exists (broken link) and a GPO whose computer configuration is disabled do not apply. The page names the reason for each.
5. **Security filtering.** A GPO applies only if the computer (or a group it belongs to, including its primary group and *Authenticated Users*) holds *Apply group policy*. Membership of the filter groups is resolved per computer. If it cannot be resolved the GPO is shown as *Conditional*, not as missing.
6. **WMI filter.** A GPO with a WMI filter is *Conditional*: the query is not run.
7. **Precedence.** The GPO processed last wins; the page numbers the applying GPOs by precedence.
8. **Grouping.** Computers with the same container and the same result form one row, so a large estate stays readable.
9. **Baseline coverage.** For each group the settings of the matching baseline (domain controllers, member servers, Windows 11) that the applying GPOs configure are counted.

## Gaps

| Code | Level | Meaning |
|---|---|---|
| `no-gpo` | Fail | no GPO applies at all |
| `default-container` | Warning | computer sits in `CN=Computers`, only domain-level GPOs reach it |
| `no-ou-policy` | Warning | nothing applying is linked below the domain |
| `blocked` | Warning | inheritance is blocked and drops GPOs |
| `filtered-out` | Warning | a linked GPO is not applied because of the security filter |
| `broken-link` | Warning | link points to a deleted GPO |
| `computer-config-off` | Warning | linked GPO has computer configuration disabled |
| `baseline-none` / `baseline-low` | Fail / Warning | no baseline setting / fewer than 20 % configured |

AD-0920 fails when at least one computer has a gap; the detail lines name the group and its computers.

## Limits

- Computer accounts only; user configuration is not evaluated.
- Sites, local policy and loopback processing are not evaluated; WMI queries are not executed.
- Results are derived from directory data, not from a client's resultant set of policy. Verify samples with `gpresult /r /scope computer`.
