# CIS Controls

Every check is related to the safeguards of the CIS Critical Security Controls (numbering of v8.1) that it provides evidence for.
The relation is data, not logic: it lives in `src/ADSecurityScanner.Core/Compliance/CisControlMap.cs` (check id → safeguard ids) and
`CisControlCatalog.cs` (the 18 controls and the safeguards that a directory assessment can speak to).

## What the report shows

* **Per finding:** the safeguards of the check as chips ("5.4 Restrict administrator privileges…"). A click lists every check related
  to that safeguard. The findings search also finds them by `cis-5.4`.
* **Section "CIS Controls":** one row per control with the number of related checks and their outcome bar. A row expands into the
  safeguards, each with the worst result of its checks and links to the findings.
* **JSON export:** `items[].controls` ("safeguard title") per check, the structure in `items[].check.cisControls` (`safeguard`, `control`, `title`) and `scannerData.cisControlsVersion`.

## Implementation groups and maturity

Each safeguard of the catalog carries the lowest implementation group (1 to 3) that includes it (`CisSafeguard.ImplementationGroup`). The groups are
cumulative: IG1 is basic cyber hygiene, IG2 includes IG1, IG3 includes all. The report counts, per group, the safeguards that the checks of the run can
assess and how many of them are met: a safeguard is met when every assessed check related to it passes; a
warning, a failure and an accepted risk are not met; a check that could not run is not counted.

## How to read it

A safeguard shows the worst outcome of the checks that relate to it. That is evidence for the technical part of the safeguard (for
example "Restrict administrator privileges to dedicated administrator accounts" is supported by the Domain Admins population, the
stale privileged members and the delegation checks). It is **not** a compliance statement: most safeguards also ask for a process,
an inventory or a policy that a directory scan cannot see. A control without a check (for example 14 Security awareness, 16
Application software security) is listed as such.

## Rules for the mapping

* A check is related to a safeguard when it measures a configuration, population or permission that the safeguard asks to control.
  Topics that are only close are left out.
* The order of the safeguards of a check is the order of relevance.
* A relation is indicative: it says the check yields evidence for the safeguard, not that the safeguard is met. Relations that were only loosely
  justified were removed (for example default containers to "centralize account management", change auditing to "log sensitive data access").
* `CisControlMap.Unmapped` lists the checks that deliberately have no counterpart (today AD-0603, replication health; AD-0503 and AD-0505, duplicate SPNs and computer objects; AD-1208, redundancy of the domain controllers; AD-0202, account lockout, for which v8.1 has no safeguard). A test fails when
  a check is neither mapped nor listed there, when a mapped check does not exist, and when a safeguard of the catalog is unused.
* New checks get their mapping in the same change as the check.

## Provenance and licence

The CIS Controls are published by the Center for Internet Security under a Creative Commons licence (CC BY-NC-ND 4.0); see the licence
on the CIS website for the current terms, in particular the non-commercial condition. ad-security-scanner uses the control numbers and short
paraphrased titles of its own to refer to them and does not reproduce the safeguard descriptions or the benchmark content. The numbering and the
assignment of the safeguards to the implementation groups were written down from the published v8.1 list; they are consistent with the published number
of safeguards per control and group for controls 3 to 6, but could not be re-checked safeguard by safeguard against the CIS document in the build
environment. Please verify the numbers and the groups (`CisControlCatalog`) against the official document before publishing and name CIS as the source.
