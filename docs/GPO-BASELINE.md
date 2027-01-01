# GPO baseline

ad-security-scanner compares the Group Policy that applies to the domain controllers with hardening baselines and reports the result as
checks (category "Group Policy") and as the page **Baseline** of the report (the Group Policy objects themselves, what they deliver and their hygiene are on the page **GPOs**).

| Baseline | Catalog | Settings | Applies to domain controllers | Checks |
| --- | --- | ---: | ---: | --- |
| Microsoft Security Baseline, Windows Server 2022 | `Resources/gpo-baseline.json` | 328 | 184 | `AD-0623` to `AD-0626` |
| CIS Microsoft Windows Server 2022 Benchmark v5.1.0 | `Resources/gpo-baseline-cis2022.json` | 426 | 377 | `AD-0921` to `AD-0928`, without `204` |
| CIS Microsoft Windows 11 Enterprise Benchmark v5.1.1 | `Resources/gpo-baseline-cis-win11.json` | 555 | 541 | `AD-0929` to `AD-0936`, without `304` |
| CIS Microsoft Defender Antivirus Benchmark v1.0.1 | `Resources/gpo-baseline-cis-defender.json` | 59 | 59 | `AD-0924` and `AD-0932` |

For Windows 11 the column "Applies to domain controllers" means: applies to the computers. The Windows benchmarks have had no Defender settings since
v5, so the Defender checks use the Defender benchmark. It applies to servers and clients.

The expected values come from the CIS Benchmarks (PDF) and the Microsoft Security Baseline (see `NOTICE.md`). ad-security-scanner does not read the live registry of the controllers:
it works out which value the **configured** GPOs deliver for the domain root and the Domain Controllers OU (domain root first, then the
OU, enforced links last) and compares it with the expected value. Local policy, WMI filters and security filtering are not seen.

## Windows 11 (22H2, 23H2, 24H2, 25H2, 26H2)

The Windows 11 baseline is compared with the policy of the **computers**, not of the domain controllers. The policy that applies to a
computer depends on the OU it is in, so ad-security-scanner

1. finds the enabled Windows 11 computers (operating system "Windows 11", or "Windows 10" with build 22000 or higher, because an old
   schema labels Windows 11 that way) and sorts them by build number: 22621 = 22H2, 22631 = 23H2, 26100 = 24H2, 26200 = 25H2, 26300 = 26H2,
2. resolves the policy for every OU that holds computers of a build (domain root, then the OUs down to the computer),
3. merges the OUs: a setting is only **compliant** when it is compliant in every OU; otherwise the worst state is shown with the
   number of OUs and an example (`2 of 3 OUs, for example Berlin/Clients`).

The report has one tab per build with the OUs and their number of computers; the checks `AD-0929` to `AD-0936` report each setting with
the builds that are affected (`[24H2, 25H2]`). Windows 11 computers of other builds (21H2 or unknown) are counted and not assessed.

**One benchmark for five builds.** The catalog holds a single CIS benchmark for Windows 11 (v5.1.1), so the
same recommendations are applied to all five builds. A setting that a build does not know does no harm there; but differences
between the CIS releases for 22H2 and 23H2 are not modelled. When per-release definitions become available, add a catalog per release
and let `ClientBaselineBuilder` pick it by build.

User configuration (HKCU) recommendations are listed as "not applicable": they depend on the OU of the **user**, not of the computer.

## What is evaluated

Every setting has one of four states: **Compliant**, **Deviates** (configured, but not as expected), **Not configured** (no GPO sets
it; the Windows default applies) or **Not assessable** (the policy could not be read). Settings that only apply to member servers,
clients or to a server role (`condition`), and recommendations that CIS wants checked by hand (`automated: false`), are listed as "not applicable to domain controllers" and not counted.

| Check | What it covers (CIS) | CIS Controls safeguards |
| --- | --- | --- |
| `AD-0921` | NTLM, SMB/LDAP/Netlogon signing, Kerberos, credential protection, delegation, UAC, LAPS, legacy network protocols | 4.1, 3.10, 5.4 |
| `AD-0922` | Windows Firewall profiles | 4.4, 4.1 |
| `AD-0923` | Remote Desktop, WinRM, PowerShell logging, event logs | 12.6, 8.3, 8.8 |
| `AD-0924` | Defender and attack surface reduction (Defender benchmark) | 10.1, 10.5 |
| `AD-0925` | other Windows components (printing, update and telemetry, system policies) | 4.1, 4.8 |
| `AD-0926` | password and lockout policy, security options | 5.2, 4.1 |
| `AD-0927` | user rights assignment | 5.4, 6.8 |
| `AD-0928` | advanced audit policy | 8.2, 8.5 |
| `AD-0929` to `AD-0936` | the same eight groups for the Windows 11 computers | as above |

A check **fails** when a setting of High impact deviates (CIS Level 2 recommendations never fail a check on their own), **warns**
when other settings deviate or are not configured and **passes** when everything is as expected. "Not configured" alone does not fail
a check, because a default can be secure; the report lists those settings so they can be reviewed.

## Operators of the catalog

| Operator | Meaning | `expected` |
| --- | --- | --- |
| `eq` / `ne` | equal / not equal; a text such as `"1"` also matches the number 1 | number or text |
| `ge` / `le` | at least / at most | number |
| `range:lo-hi` | between lo and hi, both included | (unused) |
| `oneOf` | one of several numbers | list of numbers |
| `matches` | regular expression (case insensitive) | pattern |
| `containsAll` | a multi-string contains every listed entry | list |
| `sameSet` | a multi-string has exactly the listed entries | list |
| `notConfigured` | no policy may set the value | (unused) |
| `accountsExactly` | user right: exactly these accounts (SIDs; Enterprise Domain Controllers is always accepted) | list of SIDs |
| `accountsInclude` | user right: at least these accounts, further ones are allowed (CIS "to include") | list of SIDs |
| `auditFlags` | audit subcategory: at least these flags (1 success, 2 failure) | number |

## Regenerating the catalogs

```bash
python3 tools/extract_baseline_microsoft.py <folder of the audit definitions>
```

It writes into `src/ADSecurityScanner.Core/Resources`.

The CIS catalogs are made from the PDFs with the extractor of the security-baseline-scanner (it needs `pypdf`). Run it in that project. `--ad-scope` sets
`applicable` to false for what Group Policy of the domain controllers or the clients does not show: member servers, users, server roles and manual checks.

```bash
R=../ad-security-scanner/src/ADSecurityScanner.Core/Resources
python3 tools/extract_baseline_cis_pdf.py CIS_Microsoft_Windows_Server_2022_Benchmark_v5.1.0.pdf $R/gpo-baseline-cis2022.json \
    --catalog-id cis-server2022 --id-prefix CIS- --windows-versions server2022 --membership joined --ad-scope
python3 tools/extract_baseline_cis_pdf.py CIS_Microsoft_Windows_11_Enterprise_Benchmark_v5.1.1.pdf $R/gpo-baseline-cis-win11.json \
    --catalog-id cis-win11 --id-prefix CISW11- --windows-versions win11 --roles workstation --membership joined --ad-scope
python3 tools/extract_baseline_cis_pdf.py CIS_Microsoft_Defender_Antivirus_Benchmark_v1.0.1.pdf $R/gpo-baseline-cis-defender.json \
    --catalog-id cis-defender --id-prefix CISDEF- --application microsoft-defender-antivirus --area-level 2 \
    --windows-versions win10,win11,server2019,server2022,server2025 --ad-scope
```

The catalog of the domain controllers can also be built from the package of the Microsoft Security Compliance Toolkit (the zip from
https://www.microsoft.com/download/details.aspx?id=55319):

```bash
python3 tools/extract_baseline_sct.py "Windows Server 2022 Security Baseline.zip" src/ADSecurityScanner.Core/Resources/gpo-baseline.json \
    --catalog-id microsoft-server2022-dc --id-prefix GPB- --benchmark "Microsoft Security Baseline, Windows Server 2022" \
    --windows-versions server2022 --role dc --keep-ids src/ADSecurityScanner.Core/Resources/gpo-baseline.json --ad-scope
```

Known limit: `CIS-2.3.10.9` (registry paths for remote access) allows further paths on a CA or a WINS server. The scanner compares with the list for a
server without these roles, so it reports a deviation on a domain controller that has one of them.

## Explanations of the settings

`Resources/gpo-baseline-docs.json` explains settings for a reader who does not know them: **what** the setting does, **why** it should be
set and what it can **restrict**. Older entries also say what every possible value means (`values`). One entry serves every benchmark
entry that sets the same value, so the Microsoft and the CIS entry of "LAN Manager authentication level" show the same text.

Key (lower case): `registry|<registry key>|<value name>`, `systemaccess|<item>` (account policy and security options),
`right|<right>` (user rights) or `audit|<subcategory>`.

```json
"registry|system\\currentcontrolset\\control\\lsa|lmcompatibilitylevel": {
  "title": "LAN Manager authentication level",
  "description": "What the setting controls and what the recommended value changes, in two or three sentences.",
  "why": "How an attacker uses the weakness and what the setting changes about it.",
  "values": [
    { "value": "0", "label": "Send LM & NTLM responses", "effect": "What this value does on the system.", "rating": "Insecure" },
    { "value": "5", "label": "Send NTLMv2 response only. Refuse LM & NTLM", "effect": "...", "rating": "Recommended" }
  ],
  "impact": "What can break when the recommended value is applied.",
  "references": [ { "title": "...", "url": "https://learn.microsoft.com/..." } ]
}
```

`values`, `impact` and `references` are optional; an empty `impact` means that no restriction is expected. The findings file has no value
list, so new entries have none; 592 entries keep theirs. `rating` is one of `Recommended`, `Acceptable`, `Weak`, `Insecure`, `Info`. A
test checks that every entry belongs to a catalog setting, has a title, a description and a reason, and that a value list, where there is
one, has a recommended value.

All 792 distinct settings of the four catalogs are explained, in English and in German
(`gpo-baseline-docs.json`, `gpo-baseline-docs-de.json`). A test checks that every German entry exists and that the ratings agree with the
catalog: a value rated `Recommended` has to meet at least one setting that the entry explains, a value rated `Weak` or `Insecure` must not
meet all of them. Another test fails when a catalog has a setting without an explanation (exceptions: `CatalogsWithoutAllExplanations` in
`BaselineEvaluatorTests`, empty now).

## Adding a baseline

1. Add an extractor or catalog file with the same fields (`id`, `group`, `area`, `title`, `hive`, `key`, `name`, `operator`, `expected`,
   `severity`, `applicable`, `benchmark`, `source`; optional `cisId`, `profile`, `appliesTo`, `condition`).
2. Embed it in `ADSecurityScanner.Core.csproj` and register it in `BaselineCatalog`.
3. Add checks that override `GpoBaselineCheck.Benchmark` (and `InScope` to split a large group), map them in `CisControlMap`, run the
   simulation and extend the snapshot in `CheckRegistryTests`.
