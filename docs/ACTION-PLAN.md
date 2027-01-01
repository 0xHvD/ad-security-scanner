# Action plan

The page **Action plan** (German: *Maßnahmenplan*) turns the list of findings into work: the open findings (failed and warning checks) are grouped
into **work packages with one root cause**, ordered by what an attacker would use first, and each package says who does it, how much work it is and
what it does to the posture index.

## Phases

| Phase | Meaning |
| --- | --- |
| 1 | Now: close the paths to domain takeover (stored passwords, SYSVOL and GPO content, control over Tier 0 objects, certificate service attack paths, privileged group members) |
| 2 | Next: shrink the attack surface (administrator accounts, Kerberos delegation, trusts, legacy protocols, local administrators) |
| 3 | Then: harden, operate and tidy up (PKI keys, password and domain settings, endpoint hardening, logging, retire old systems, recovery, GPO hygiene, the baselines) |

Effort: *quick* (hours to days), *medium* (days to weeks), *project* (weeks to months). The owner is a team (Active Directory, Group Policy, PKI,
server and network, security operations).

## Index after a package

The page shows the posture index **after** each package. It is computed by setting the checks of the package and of all packages before it to *pass*
and scoring again, with the same rules as the report (weights, warnings count half, critical gate). The first packages can lift the index less than the
later ones because failed critical checks cap it until the last of them is fixed.

## Risk area and tier

Each package belongs to one of five **risk areas** (privileged accounts and Tier 0, Kerberos and authentication, certificates, policies and hardening,
operations and logging) and has a **tier** (0 identity and AD infrastructure, 1 servers, 2 clients). The areas are the tiles at the top of the report,
the tier and the package are filters of the list of findings. The first three packages of the plan are
the *first three steps* on the first screen, and the grid *Severity and effort* places every package by its worst finding and its effort.

## Source and rules

`Resources/action-plan.json` defines the packages (both languages). `ActionPlanTests` requires that **every check is in exactly one package**; a new
check must be added there. A finding that no package lists is put into a package of its category in phase 3 so that nothing disappears.

## In the finding

Every failed finding starts with its package, phase, owner and effort, then the affected objects and **what to do**; the steps to fix and how to
verify the fix are open, the background (description, risk, technical background, how it was detected, rating, references) is closed.
A check whose risk pack has no verification steps shows generic ones (wait for replication, run ad-security-scanner again, check the objects are gone).

## Export

*Export as CSV* writes one line per finding (package, phase, risk area, owner, effort, check, finding, severity, result, status, due, ticket, trend,
days open, action, affected objects) for a ticket system; status, due and ticket come from the tracking file ([`TRACKING.md`](TRACKING.md)), trend and days
open from the timeline ([`TIMELINE.md`](TIMELINE.md)). Cells that start with `=`, `+`, `-` or `@` are prefixed with an apostrophe so that a spreadsheet does not run them; the German file uses `;`.
