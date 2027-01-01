# Evidence file (`--evidence`)

Some findings describe a process, not a directory setting: nobody can read a recovery plan from Active Directory. For these ad-security-scanner
reads an **evidence file** that the assessor fills in from what they know or were shown. Without the file such a check is reported as
*not applicable* and is not part of the posture index (it lowers the coverage figure by one check).

```bash
dotnet run --project src/ADSecurityScanner -- --evidence data/sample-evidence.json --output reports/report.json
```

* The file is JSON; `//` comments and trailing commas are allowed, member names are not case sensitive.
* A mistyped member name, a wrong value type or a date in the future is an error. A missing, unreadable or invalid file stops the run with
  exit code 1 before any collection starts.
* Dates are calendar dates: `2026-03-01`.
* ad-security-scanner does not read or judge the documents behind the evidence. The result is only as good as the statement in the file.

## `forestRecovery` (AD-1202)

| Member | Meaning |
| --- | --- |
| `planDocumented` | A written forest recovery plan exists. `false` fails the check. |
| `planReviewedOn` | Date of the last review or update. Older than 365 days (or missing) is a gap. |
| `lastTabletopExercise` | Date of the last tabletop exercise. |
| `lastTechnicalDrill` | Date of the last technical recovery drill in a lab or isolated environment. A missing drill is a gap. |
| `coversDcRebuildSequence` | The plan describes the rebuild order of the domain controllers. |
| `coversCredentialRotation` | The plan sequences the krbtgt reset and the rotation of other credentials. |
| `coversGpoSysvolIntegrity` | The plan validates GPO and SYSVOL integrity after recovery. |
| `coversHybridDependencies` | The plan covers Entra ID Connect and AD FS; `null` or absent when the environment has none. |
| `ownerAssigned` | An accountable owner for Tier 0 recovery is assigned. |

The plan counts as exercised when the last tabletop is at most 365 days old or the last technical drill at most 730 days old. Every gap is a
warning; no plan is a failure.
