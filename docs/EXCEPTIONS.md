# Accepted risks (exceptions)

Some findings are a decision, not a defect: a compensating control exists, the business needs the setting, a fix is planned for
the next release. `--exceptions <file.json>` lets you record that decision so that the finding

* leaves the **posture index** and the critical gate (it counts as assessed for the coverage, but not as a failure),
* stays **visible** in the report with the original outcome, the reason, the owner, the approver and the end date,
* **comes back** automatically when the end date has passed.

```bash
dotnet run --project src/ADSecurityScanner -- --exceptions data/sample-exceptions.json --output reports/report.json
```

## File format

```json
{
  "exceptions": [
    { "id": "AD-0925", "reason": "...", "owner": "Directory team", "approvedBy": "CISO", "expires": "2027-06-30" },
    { "settingId": "CIS-18.10.8.3", "reason": "...", "owner": "Endpoint team", "expires": "2027-03-31" }
  ]
}
```

| Field | Meaning |
| --- | --- |
| `id` | id of a **check** (`AD-0501`, `AD-1104`, `AD-0923`). Applies to checks that ended as Fail or Warning. |
| `settingId` | id of a **baseline setting** (`CIS-2.3.11.7`, `GPB-R385`, `CISW11-18.4.7`, `CISDEF-1.16`). The setting is not counted as deviating or not configured; the summary of the check says how many settings are accepted. |
| `reason` | **required**: why the risk is accepted. |
| `owner`, `approvedBy` | who owns the risk and who approved the exception. |
| `expires` | end date `yyyy-MM-dd`. Without it the report warns that the exception has no review date. |

Exactly one of `id` and `settingId` per entry; an id may appear only once; unknown fields are refused.

## What the report says

* Accepted checks have the outcome **Accepted risk**; the finding shows the original outcome, reason, owner, approver and end date.
* Accepted baseline settings are not listed as findings of their check; the summary of the check counts them ("1 accepted as a risk").
* The collection warnings list exceptions that **expired**, that name an **unknown id** and that have **no end date**.
* The JSON export has the outcome `Accepted` in `items[].status`, the display status `accepted` and an `acceptedRisk` object in `items[].check`.

## Good practice

Keep the file in version control, review it with every assessment, give every entry an end date of at most a year and name the
compensating control in the reason. An exception removes a finding from the score, so the approver should be someone who may accept
the risk of the organisation.
