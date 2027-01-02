# ad-security-scanner

**Read-only security assessment of Active Directory: 177 checks, one run, one dashboard.**

[![.NET 10](https://img.shields.io/badge/.NET-10-512BD4)](https://dotnet.microsoft.com/download)
![Platform: Windows (live), any (simulation)](https://img.shields.io/badge/platform-Windows%20%28live%29%20%7C%20any%20%28simulation%29-lightgrey)
![Read only](https://img.shields.io/badge/directory%20access-read%20only-2ea44f)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE.md)

```text
 █████╗ ██████╗       ███████╗███████╗ ██████╗██╗   ██╗██████╗ ██╗████████╗██╗   ██╗
██╔══██╗██╔══██╗      ██╔════╝██╔════╝██╔════╝██║   ██║██╔══██╗██║╚══██╔══╝╚██╗ ██╔╝
███████║██║  ██║█████╗███████╗█████╗  ██║     ██║   ██║██████╔╝██║   ██║    ╚████╔╝
██╔══██║██║  ██║╚════╝╚════██║██╔══╝  ██║     ██║   ██║██╔══██╗██║   ██║     ╚██╔╝
██║  ██║██████╔╝      ███████║███████╗╚██████╗╚██████╔╝██║  ██║██║   ██║      ██║
╚═╝  ╚═╝╚═════╝       ╚══════╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚═╝   ╚═╝      ╚═╝
███████╗ ██████╗ █████╗ ███╗   ██╗███╗   ██╗███████╗██████╗
██╔════╝██╔════╝██╔══██╗████╗  ██║████╗  ██║██╔════╝██╔══██╗
███████╗██║     ███████║██╔██╗ ██║██╔██╗ ██║█████╗  ██████╔╝
╚════██║██║     ██╔══██║██║╚██╗██║██║╚██╗██║██╔══╝  ██╔══██╗
███████║╚██████╗██║  ██║██║ ╚████║██║ ╚████║███████╗██║  ██║
╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝
```

The scanner reads a domain through LDAP and SYSVOL, asks domain controllers and certification authorities for what the directory does not hold, rates
what it finds and writes three files. It changes nothing in the directory, and the dashboard needs no network and no other tool.

```text
ad-security-scanner  ──►  *.json  ──►  *.html   dashboard: filter, search, export
                                  ──►  *.md     the same content, machine-readable
```

From the second scan of a domain on, it also writes an index dashboard that shows whether the domain gets better.

> [!IMPORTANT]
> This is a pre-release. The checks are tested against simulated data; the live collectors are **not yet fully verified** on real domains.
> Run `--diagnostics` first and compare samples with your own tools before you rely on the results. Only scan domains you are authorized to assess.

## Contents

[Features](#features) · [Quick start](#quick-start) · [Usage](#usage) · [Requirements](#requirements) · [Handling the results](#handling-the-results) ·
[Documentation](#documentation) · [Development](#development) · [Contributing](#contributing) · [License](#license)

## Features

- **177 checks in 13 audit areas**: accounts, privileged access, Kerberos, delegation, ACLs, Group Policy, certificate services, Configuration Manager, trusts,
  logging and more.
- **Attack path explorer**: an interactive graph from ordinary accounts to domain takeover with ten ready-made queries, a path finder between two objects and the choke
  points where one fix closes several paths ([how to use it](docs/ATTACK-PATHS.md)).
- **Findings you can act on**: every finding has the affected objects, the risk, the fix and how to validate it; CVSS v3.1 and MITRE ATT&CK where available.
- **Posture score**: an index from 0 to 100 with a grade, per audit area and overall ([how it is computed](docs/SCORING.md)).
- **Action plan**: open findings grouped into work packages with owner and effort.
- **Group Policy analysis**: links, coverage, problems, and a comparison with security baselines.
- **Index dashboard**: from the second scan of a domain on, a document of its own shows the measured index over all scans and what is new, fixed, back again or overdue.
- **Accepted risks and status**: record decisions and planned fixes in JSON files next to the scan.
- **All accounts**: lists of every user and computer account that show inactive ones, passwords that may be empty and more.
- **Privileged and service accounts**: the built-in privileged groups with all direct and nested users, and the service accounts with their attributes.
- **Domain information**: domain, forest, trusts, domain controllers, backup, DNS, DHCP, AD CS, Entra Connect, AD FS, Exchange, Configuration Manager, WSUS and event forwarding on one page.
- **Certificate templates**: all active templates with purposes, enrollment rights and key size.
- **For automation**: `--fail-on` sets the exit code when findings are open.
- **Passive mode**: LDAP and SYSVOL only, no connection to individual servers.
- **Anonymization**: pseudonyms for the names of accounts, computers, domains, Group Policy Objects and more.
- **Machine-readable**: the dashboard also as Markdown, and all results as JSON with a schema.
- **English and German**, also both in one run.
- **Simulation mode**: a demo domain for trying the tool on Windows, macOS and Linux.

## Quick start

**On Windows (64-bit, x64):** download the ZIP file from the [releases](https://github.com/0xHvD/ad-security-scanner/releases), unpack it and start the program.
It needs no installation and no .NET. Without options it opens a menu that asks for everything it needs.

```powershell
.\ad-security-scanner.exe --simulate --language en   # demo data, no domain needed
.\ad-security-scanner.exe                            # start menu, for a real domain
```

**From the source code, on any system:** with the [.NET 10 SDK](https://dotnet.microsoft.com/download) you can try it without a domain. When only a newer .NET than 10 is
installed, set `DOTNET_ROLL_FORWARD=LatestMajor` first.

```bash
dotnet run --project src/ADSecurityScanner -- --simulate --language en
```

Open the `*.html` from the folder `reports/`. The folder [`example/`](example/README.md) holds the result of such a run. [`docs/Run.md`](docs/Run.md) says how to build the program yourself.

## Usage

```bash
ad-security-scanner --domain corp.example.com                  # one domain
ad-security-scanner --passive                                  # LDAP and SYSVOL only
ad-security-scanner --language en,de --customer "Example Ltd"  # both languages, name in the dashboard
ad-security-scanner --history old.html index.json              # index dashboard from chosen earlier reports
```

| Option | Purpose |
| --- | --- |
| `--domain <name>` | domain to assess |
| `--output <path>` | where the files are written |
| `--language en\|de\|en,de\|all` | language of the files and the console |
| `--passive` | no connection to individual servers |
| `--exceptions <file>` / `--tracking <file>` / `--evidence <file>` | accepted risks, status of findings, evidence about processes |
| `--history <path> …` | earlier reports, an index document (JSON or HTML) or folders for the index dashboard; default: the folder of the results |
| `--customer <name>` / `--author <name>` / `--no-report` | names in the dashboard, or the findings file only |
| `--anonymize` | pseudonyms instead of names |
| `--fail-on critical\|high\|medium\|any` | exit code 4 when findings are open |
| `--simulate` / `--data-seed <file>` | demo data |
| `--diagnostics` | what each collector can read |
| `--help` | all options |

**[`HOW-TO.md`](HOW-TO.md) explains every option with examples**, the start menu, the exit codes and typical tasks.

## Requirements

| For | You need |
| --- | --- |
| Live assessment | 64-bit Windows (x64), joined to the domain or able to reach it, and a domain account. A standard user covers most collectors; [`docs/PERMISSIONS.md`](docs/PERMISSIONS.md) lists what needs more. |
| Simulation | any system that runs .NET 10 |
| Building | .NET 10 SDK |

## Handling the results

The files describe the weak spots of a directory. Store them encrypted, share them only with those who fix the findings, and never commit them:
`reports/` is git-ignored for that reason. Use `--anonymize` when names must not leave the organization, and check the file before you share it.

## Documentation

| Topic | Page |
| --- | --- |
| Every option with examples | [`HOW-TO.md`](HOW-TO.md) |
| Build, run, publish | [`docs/Run.md`](docs/Run.md) |
| Rights for a real domain | [`docs/PERMISSIONS.md`](docs/PERMISSIONS.md) |
| All checks | [`CHECKS.md`](CHECKS.md) |
| Attack path explorer | [`docs/ATTACK-PATHS.md`](docs/ATTACK-PATHS.md) |
| Score, action plan, timeline | [`docs/SCORING.md`](docs/SCORING.md), [`docs/ACTION-PLAN.md`](docs/ACTION-PLAN.md), [`docs/TIMELINE.md`](docs/TIMELINE.md) |
| Accepted risks, status, evidence | [`docs/EXCEPTIONS.md`](docs/EXCEPTIONS.md), [`docs/TRACKING.md`](docs/TRACKING.md), [`docs/EVIDENCE.md`](docs/EVIDENCE.md) |
| Group Policy, CIS Controls | [`docs/GPO-BASELINE.md`](docs/GPO-BASELINE.md), [`docs/GPO-COVERAGE.md`](docs/GPO-COVERAGE.md), [`docs/CIS-CONTROLS.md`](docs/CIS-CONTROLS.md) |
| Findings format 4.0 | [`docs/schema/FORMAT-4.0.md`](docs/schema/FORMAT-4.0.md), [`docs/schema/findings.schema.json`](docs/schema/findings.schema.json) |
| Languages | [`docs/LOCALIZATION.md`](docs/LOCALIZATION.md) |
| Changes | [`CHANGELOG.md`](CHANGELOG.md) |

## Development

```bash
dotnet build ADSecurityScanner.slnx
dotnet test ADSecurityScanner.slnx
```

A [GitHub Action](.github/workflows/build.yml) tests every change on Windows, builds the program and starts it with simulated data.

```text
src/ADSecurityScanner.Core/   checks, collectors, scoring, history, export and dashboard
src/ADSecurityScanner/        the program
tests/                        unit and schema tests, run against the simulation
data/                         sample seed, exceptions, tracking and evidence files
docs/                         documentation and the JSON schema
tools/                        scripts that generate data files
```

Checks read data only through `IActiveDirectoryAdapter`. The live and the simulated adapter are interchangeable, so every check can be tested without a
domain.

## Contributing

Issues and pull requests are welcome. Reports from real domains help most: name the finding id, what the scanner shows, what PowerShell shows
and whether the account was a standard user or an administrator. Remove real names before you post anything.

To add a check, implement `IHealthCheck`, register it in `Execution/CheckRegistry.cs`, assign it to an audit area in `Resources/audit-areas.json`, and
add test scenarios and German texts. Run `dotnet test` before you open a pull request.

The scanner only reads and changes nothing in the directory. Should you still find a vulnerability in it, please report it privately (*Security* > *Report a vulnerability* on GitHub).

## License

The code is licensed under the [Apache License 2.0](LICENSE.md), Copyright 2026 Henri van Dorsten.

**The included catalogs are for non-commercial use only.** They are derived from publications of the Center for Internet Security and Microsoft, which have
terms of their own: see [`THIRD-PARTY-LICENSES.md`](THIRD-PARTY-LICENSES.md). This project is not affiliated with or
endorsed by any of them, and its results are no certification.
