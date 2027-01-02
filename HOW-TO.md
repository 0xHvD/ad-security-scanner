# How to use the ad-security-scanner

Every option with examples. For an overview of the tool see [`README.md`](README.md).

**Contents:** [Starting the program](#starting-the-program) · [Start menu](#start-menu) · [Options](#options) · [Combining options](#combining-options) ·
[Dashboard](#dashboard) · [Typical tasks](#typical-tasks) · [Exit codes](#exit-codes) · [Troubleshooting](#troubleshooting)

## Starting the program

### Download the program

Download `ad-security-scanner-<version>-win-x64.zip` from the [releases](https://github.com/0xHvD/ad-security-scanner/releases) and unpack it on a computer with 64-bit Windows
(x64) that can reach the domain. The program needs no installation and no .NET.

The program has no digital signature, so Windows may warn before the first start. Compare the checksum of the ZIP file with the one on the release page first:

```powershell
Get-FileHash .\ad-security-scanner-*-win-x64.zip -Algorithm SHA256
```

### Build the program yourself

You need the [.NET 10 SDK](https://dotnet.microsoft.com/download). This works on Windows, macOS and Linux and writes a program for 64-bit Windows that needs
no installed .NET:

```bash
dotnet publish src/ADSecurityScanner -c Release -r win-x64 --self-contained true /p:PublishSingleFile=true -o publish/win-x64
```

Copy `publish/win-x64/ad-security-scanner.exe` to the computer that can reach the domain. The other files in the folder are not needed.

### Run it

The examples use the name `ad-security-scanner`. Replace it with the way you start the program:

| You have | Write |
| --- | --- |
| the program for Windows, PowerShell | `.\ad-security-scanner.exe --simulate` |
| the source code, any system | `dotnet run --project src/ADSecurityScanner -- --simulate` (the `--` before the options is needed) |

Rules of the command line:

- Options are written in lower case. A value follows after a space: `--language de`.
- Put a value with spaces in quotes: `--customer "Example Ltd"`.
- The order does not matter.
- Only `--history` takes several values, with spaces between them.
- An unknown option or a missing value stops the program with exit code 2 before anything is read.

A run writes these files. `<name>` is `ad-security_<domain>_<yyyyMMdd-HHmm>` in local time, for example `ad-security_corp.local_20261227-1430`, unless `--output` says otherwise.

| File | Content |
| --- | --- |
| `<name>.html` | the dashboard: filter, search, export; opens in every browser, without a network |
| `<name>.md` | the content of the dashboard in a [machine-readable form](#markdown-file) |
| `<name>.json` | all results, format 4.0; the other two files are made from it |
| `<name>-index.html`, `.json`, `.md` | the index dashboard over all scans of the domain, from the second scan on; see [`--history`](#--history-path) |

### Markdown file

`<name>.md` has the content of the dashboard for scripts and language models. The names of sections and fields are the same in every language; the
texts are in the language of the file.

- The front matter (YAML) has the data of the run: title, date, version, mode.
- `## <section>`: `posture` (score), `summary`, `areas`, `items`, `plan`, `method` and more; `ad` has the attack paths, and `accounts`, `certificateTemplates` and
  `domainInformation` have the lists of the pages with these names.
- `### <id>`: one entry of a section, for example one check below `## items`.
- `- <field>: <value>`: one field. Fields without a value are left out. The lines of a longer text start with `>`.
- Lists of equal rows are tables. A list that is nested too deeply for a heading stands on one line, as JSON.
- `&` and `<` in values are written as `&amp;` and `&lt;`.

```markdown
### PKI-ESC1

- id: PKI-ESC1
- title: Requester-Supplied Subject on Authentication Templates (ESC1)
- status: fail
- severity: critical
- cvss: 9.9
```

Very long lists are cut as in the dashboard (`moreDetails` says how many entries are missing). The findings file has everything; use it when a program needs
the complete data or a schema ([`docs/schema/FORMAT-4.0.md`](docs/schema/FORMAT-4.0.md)).

## Start menu

Started without any option in a terminal, the program shows its logo, asks for the language and opens a menu:

```text
What do you want to do?
  [1] Start the assessment
  [2] Simulation mode (demo data instead of the live directory)  [switched off]
  [3] Choose earlier reports for the index dashboard  [switched off]
  [4] Languages of the findings file  [English]
  [0] Quit the program
```

| Entry | What it does | Same as |
| --- | --- | --- |
| 1 | asks for the domain (Enter takes the detected one) and starts | `--domain` |
| 2 | switches the demo data on or off | `--simulate` |
| 3 | asks for earlier reports or folders, separated by `;`. Only needed when they are not in the folder of the results | `--history` |
| 4 | one set of files per checked language | `--language` |

All other options exist only on the command line. When the console cannot show the logo, set the variable `ADSECSCAN_ASCII` for a plain heading:

```powershell
$env:ADSECSCAN_ASCII = "1"; .\ad-security-scanner.exe
```

## Options

| Target and data | Output | Decisions and history | Help |
| --- | --- | --- | --- |
| [`--domain`](#--domain-name) | [`--output`](#--output-path) | [`--exceptions`](#--exceptions-filejson) | [`--diagnostics`](#--diagnostics) |
| [`--passive`](#--passive) | [`--language`](#--language-endeendeall) | [`--tracking`](#--tracking-filejson) | [`--help`](#--help) |
| [`--simulate`](#--simulate) | [`--customer`, `--author`](#--customer-name-and---author-name) | [`--evidence`](#--evidence-filejson) | |
| [`--data-seed`](#--data-seed-seedjson) | [`--no-report`](#--no-report) | [`--history`](#--history-path) | |
| [`--fail-on`](#--fail-on-criticalhighmediumany) | [`--anonymize`](#--anonymize) | | |

### `--domain <name>`

The domain to assess, as a DNS name. Default: the domain of the current user.

```bash
# the domain of the current user
ad-security-scanner --language en

# another domain that this computer can reach
ad-security-scanner --domain corp.example.com
```

A live assessment needs Windows.

### `--output <path>`

Where the files are written. Default: the folder `reports` below the current folder. Missing folders are created.

```bash
# a folder: end it with a slash; the files get the default name with domain, date and time
ad-security-scanner --simulate --output results/

# a file: the extension is replaced, this writes results/corp.json, results/corp.html and results/corp.md
ad-security-scanner --simulate --output results/corp.json
```

Without the slash, a folder that does not exist yet is taken for a file name. An existing file with the same name is overwritten, but not an
input file of the same run (exit code 1). With the default name, a second run in the same minute gets `-2` at the end.

### `--language en|de|en,de|all`

Language of the files and of the console. Without it the program asks; without a terminal (scheduled task) it uses English. `--lang` is a short form.

```bash
# German
ad-security-scanner --simulate --language de

# both languages: one set of files each (<name>-en.json, <name>-de.json, ...); the console uses the first one
ad-security-scanner --simulate --language en,de

# all available languages
ad-security-scanner --simulate --language all
```

### `--passive`

Reads only LDAP and SYSVOL. The program opens no connection to individual servers: no remote registry, no TLS or HTTP probes, no unsigned LDAP bind, no
WMI, no replication RPC. Checks that need such a connection are skipped, and the end of the run says how many. The page "Domain information" then has no last restart
and no installed updates of the domain controllers.

```bash
ad-security-scanner --domain corp.example.com --passive
```

Use it for a first run, or when probes would raise alarms.

### `--exceptions <file.json>`

Accepted risks. An accepted finding leaves the posture index, stays visible with its reason, and comes back after its end date.

```bash
ad-security-scanner --simulate --exceptions data/sample-exceptions.json
```

```json
{
  "exceptions": [
    { "id": "AD-0925", "reason": "Level 2 settings are not used on domain controllers.", "owner": "Directory team", "approvedBy": "CISO", "expires": "2027-06-30" },
    { "settingId": "CIS-18.10.8.3", "reason": "Autoplay is controlled by the endpoint product.", "owner": "Endpoint team", "expires": "2027-03-31" }
  ]
}
```

`id` names a check, `settingId` a single baseline setting. `reason` is required. All fields: [`docs/EXCEPTIONS.md`](docs/EXCEPTIONS.md).

### `--tracking <file.json>`

The status of open findings: planned fixes, and risks that another control covers. It is a note and does not change the score.

```bash
ad-security-scanner --simulate --tracking data/sample-tracking.json
```

```json
{
  "findings": [
    { "id": "AD-0802", "status": "planned", "owner": "Directory team", "due": "2027-02-15", "ticket": "INC-4712" },
    { "id": "AD-0501", "status": "thirdParty", "owner": "SOC", "note": "The EDR blocks Kerberoasting requests" }
  ]
}
```

`status` is `planned` or `thirdParty`; `thirdParty` needs a `note`. All fields: [`docs/TRACKING.md`](docs/TRACKING.md).

### `--evidence <file.json>`

Facts that no directory contains, at present about the forest recovery plan (check AD-1202). Without the file this check is *not applicable*.

```bash
ad-security-scanner --simulate --evidence data/sample-evidence.json
```

```json
{
  "forestRecovery": {
    "planDocumented": true,
    "planReviewedOn": "2026-03-01",
    "lastTabletopExercise": "2026-01-15",
    "ownerAssigned": true
  }
}
```

All fields: [`docs/EVIDENCE.md`](docs/EVIDENCE.md).

### `--history <path>`

From the second scan of a domain on, the scanner writes an index dashboard (`<name>-index.html`, `.json`, `.md`): the index of every scan, and which findings are new,
fixed, back again or overdue. Without this option it looks for earlier reports in the folder of the results:

```bash
# the second run finds the first one in reports/ and writes the index dashboard
ad-security-scanner --simulate --output reports/
ad-security-scanner --simulate --output reports/
```

Use `--history` when the earlier reports are somewhere else. Then only the given paths are used. Several paths are separated by spaces. A path is a report (JSON or HTML), an index document (JSON or HTML)
or a folder:

```bash
# chosen reports
ad-security-scanner --history january.json february.html

# continue an index document; the older reports are not needed any more
ad-security-scanner --history ad-security_corp.example.com_20270101-0900-index.html

# all reports of a folder
ad-security-scanner --history archive
```

Only runs of the same domain and the same mode (live or simulated) are compared; the others are listed with the reason. The option cannot be combined with
`--anonymize`. Method: [`docs/TIMELINE.md`](docs/TIMELINE.md).

### `--customer <name>` and `--author <name>`

Names shown in the dashboard and in its Markdown file. Without `--customer` they name the domain.

```bash
ad-security-scanner --simulate --customer "Example Ltd" --author "Jane Doe"
```

They cannot be combined with `--no-report`.

### `--no-report`

Writes the findings file only, without the dashboard, its Markdown file and the index dashboard.

```bash
ad-security-scanner --simulate --no-report --output results/corp.json
```

### `--fail-on critical|high|medium|any`

Ends with exit code 4 when a finding of at least that severity is open. A check that ends with a warning counts as open too. Accepted risks (`--exceptions`) and checks that could not be assessed do not count. Without
the option, findings do not change the exit code. The files are written in any case.

```bash
ad-security-scanner --simulate --fail-on critical
```

### `--anonymize`

Replaces the names of accounts, computers, groups, domains, Group Policy Objects, organizational units, sites, printers and certification authorities by pseudonyms, in the
findings file and in the dashboard made from it. The default file name then
contains `anonymous` instead of the domain.

```bash
ad-security-scanner --simulate --anonymize --output results/anonymous.json
```

A name that you give yourself, with `--customer` or in the file name, is not replaced. Names of one or two characters and names of organizational units that are a
single word can remain in sentences; names of certificate templates, descriptions and IP addresses are not replaced. Check the files before you share them. An anonymized run has no domain name to
compare: it writes no index dashboard and cannot be combined with `--history`.

### `--simulate`

Uses a built-in demo domain (`lab.local`) instead of the live directory. It works on every system and opens no connection.

```bash
ad-security-scanner --simulate
```

### `--data-seed <seed.json>`

Replaces parts of the demo domain with your own data, for example to test a check. Use it together with `--simulate`.

```bash
ad-security-scanner --simulate --data-seed data/sample-seed.json
```

A date can be relative to the run: `"@-30d"` is thirty days ago. `data/demo-seed.json` is a made-up company with good and weak areas; use it to see a realistic
dashboard, because the built-in demo domain triggers nearly every check.

Without `--simulate` the run ends with an error (exit code 2), so that a seed never starts a live run by mistake.

### `--diagnostics`

Prints what each collector returned, and the time it took, instead of running the checks. No file is written. Use it before the first live run to see
which rights are missing.

```bash
ad-security-scanner --domain corp.example.com --diagnostics

# what it looks like
ad-security-scanner --simulate --diagnostics
```

### `--help`

Lists all options and the exit codes. `-h` and `-?` do the same.

```bash
ad-security-scanner --help
```

## Combining options

| Combination | Result |
| --- | --- |
| `--no-report` with `--customer` or `--author` | error, exit code 2 |
| `--history` with `--anonymize` | error, exit code 2 |
| `--history` with `--no-report` | the findings file has the comparison, but there is no index dashboard |
| `--data-seed` without `--simulate` | error, exit code 2 |
| `--diagnostics` with output options | the output options have no effect |
| `--passive` with `--simulate` | works, and shows which checks a passive run skips |
| `--exceptions`, `--tracking`, `--evidence`, `--history` | can all be used in one run |

## Dashboard

`<name>.html` opens in every browser. These are its pages:

| Page | Content |
| --- | --- |
| Overview | index and grade, the first work packages, attack paths, the audit areas with their open findings |
| Audit areas | the 13 areas with their grade and findings; the area of the certificate services also lists the active templates |
| All findings | every check, with filter, search and export |
| User accounts, Computer accounts | every account of the domain, with one column per attribute such as *active* or *password never expires*; a click on a column header sorts the table |
| Privileged accounts | built-in privileged groups with all their users, and the service accounts |
| Attack paths | interactive graph with ten ready-made queries ([`docs/ATTACK-PATHS.md`](docs/ATTACK-PATHS.md)) |
| Action plan | open findings as work packages ([`docs/ACTION-PLAN.md`](docs/ACTION-PLAN.md)) |
| Domain information | facts about the domain, the forest and their services. A grey tab has no data and says why |
| Method & info | how the index is computed, and the data of the run |

## Typical tasks

**First run on a real domain.** Look at the rights, then run passively, then completely:

```powershell
.\ad-security-scanner.exe --domain corp.example.com --diagnostics
.\ad-security-scanner.exe --domain corp.example.com --passive --language en --output C:\assessment\passive\
.\ad-security-scanner.exe --domain corp.example.com --language en --output C:\assessment\full\
```

**Dashboard for a customer in two languages:**

```bash
ad-security-scanner --domain corp.example.com --language en,de --customer "Example Ltd" --author "Jane Doe" --output results/
```

**Monthly run with index dashboard, accepted risks and status.** Keep the reports in one folder, then every run finds the earlier ones:

```bash
ad-security-scanner --domain corp.example.com --language en --exceptions exceptions.json --tracking tracking.json --output reports/
```

**Scheduled task that reacts to the result (PowerShell):**

```powershell
.\ad-security-scanner.exe --domain corp.example.com --language en --fail-on high --output C:\assessment\
switch ($LASTEXITCODE) {
    0 { "Done" }
    3 { "Done, but too little could be read for a grade: check the rights" }
    4 { "Done, findings of severity high or critical are open" }
    default { "Failed with exit code $LASTEXITCODE" }
}
```

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | done |
| 1 | error; also when the findings file was written but the dashboard was not |
| 2 | invalid command line |
| 3 | done, but too little could be assessed for a grade |
| 4 | done, and `--fail-on` found open findings |

Without `--fail-on`, findings do not change the exit code. Code 3 comes before code 4: without a grade, `--fail-on` is not evaluated.

## Troubleshooting

| Message or symptom | What to do |
| --- | --- |
| `You must install or update .NET to run this application` | only a newer .NET than 10 is installed: set `DOTNET_ROLL_FORWARD=LatestMajor` (PowerShell: `$env:DOTNET_ROLL_FORWARD = "LatestMajor"`), or use the [program for Windows](#download-the-program) |
| `Live collection needs Windows` | run it on Windows, or add `--simulate` |
| `Unknown option '...'` | check the spelling; options are written in lower case |
| `Option '...' needs a value` | the value is missing, or it starts with `--` |
| Exit code 3, many checks *not applicable* | run `--diagnostics` and compare with [`docs/PERMISSIONS.md`](docs/PERMISSIONS.md) |
| `SACL of '...' not readable` | the account lacks the security privilege; the auditing checks then say so |
| The logo shows wrong characters | set `ADSECSCAN_ASCII`, see [Start menu](#start-menu) |
| `The earlier report or folder '...' was not found` | a path after `--history` does not exist |
| `None of the given reports can be compared with this run` | the reports are of another domain or mode, or not older than this run; the warnings above the message name the reason |
