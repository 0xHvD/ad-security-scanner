# Status of findings (tracking)

A report says what is wrong. The **status** says what is being done about it. `--tracking <file.json>` records that for the open findings, so that a
reader of the report, the filter and the CSV export see which finding is open, planned, covered by another control or an accepted risk.

```bash
dotnet run --project src/ADSecurityScanner -- --tracking data/sample-tracking.json --exceptions data/sample-exceptions.json --output reports/report.json
```

## The four statuses

| Status | Where it comes from | Effect on the posture index |
| --- | --- | --- |
| Open | default for a failed or warned check | counts as before |
| Planned | `"status": "planned"` in the tracking file | none; the finding still fails until it is fixed |
| Resolved by a third party | `"status": "thirdParty"` in the tracking file | none; the check still fails because ad-security-scanner cannot see the other control |
| Accepted risk | the exceptions file (`--exceptions`, [`EXCEPTIONS.md`](EXCEPTIONS.md)) | leaves the index; stays visible with reason, owner and end date |

*Planned* and *Resolved by a third party* are notes, not decisions: they do not change the score. Only a fix or an accepted risk does. If a compensating
control really removes the risk, record it as an exception so that the decision has an approver and an end date.

## File format

```json
{
  "findings": [
    { "id": "AD-0807", "status": "planned", "owner": "Directory team", "due": "2026-11-15", "ticket": "INC-4711", "note": "next maintenance window" },
    { "id": "AD-0501", "status": "thirdParty", "owner": "SOC", "note": "The EDR blocks Kerberoasting requests" }
  ]
}
```

| Field | Meaning |
| --- | --- |
| `id` | id of the check, required, once per file (not case sensitive); ids from before the numbering by audit area still work |
| `status` | `planned` or `thirdParty`; `accepted` is refused with a pointer to the exceptions file |
| `owner` | who does the work or who covers the risk |
| `due` | planned date `yyyy-MM-dd`; the report warns when it is missing or has passed |
| `ticket` | number in your own ticket system |
| `note` | free text; **required** for `thirdParty` (name the control) |

Unknown fields are refused, so that a typo does not silently drop information.

## What the report does with it

* The finding card starts with the status, owner, date, ticket and note. A planned date that has passed gets the badge *Planned date passed*.
* The list can be filtered by status; the action plan lists the status next to each finding.
* The CSV export has the columns *Status*, *Due* and *Ticket*; the findings JSON has `status` and `tracking` per finding.
* *Notes on the tracking file* name entries for checks that do not exist, entries for checks that are not open any more (remove them), planned fixes
  without a date and planned dates that have passed.

## Good practice

Keep the file with the findings files of the timeline ([`TIMELINE.md`](TIMELINE.md)) in version control and update it after each run: remove what is fixed,
set a date for what is planned. Together the two files answer what was found, since when, who owns it and by when it is done.

Implementation: `src/ADSecurityScanner.Core/Tracking/FindingTracking.cs`, `Reporting/FindingMarks.cs`; tests: `TrackingTests`.
