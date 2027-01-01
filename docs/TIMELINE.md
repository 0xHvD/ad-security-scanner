# Index dashboard

One assessment says where a domain stands. Several assessments say **whether it gets better**. The dashboard of a scan shows only that scan. From the
second scan of a domain on, the scanner also writes an **index dashboard**: a document of its own with the measured index of every scan, what is new, what
was fixed, what came back, how long findings stay open and which are overdue.

| File | Content |
| --- | --- |
| `<name>-index.html` | the page, works offline and without JavaScript |
| `<name>-index.json` | the results of every scan, for the next continuation |
| `<name>-index.md` | the same content as text |

## Which scans are used

```bash
# automatic: another report of the same domain lies in the folder of the results
ad-security-scanner

# one, two or any number of earlier reports, JSON or HTML
ad-security-scanner --history january.json february.html

# continue an index document; the older reports are not needed any more
ad-security-scanner --history ad-security_corp.example.com_20270101-0900-index.html

# all reports of a folder
ad-security-scanner --history archive
```

- With `--history` only the given paths are used; the folder of the results is not searched.
- An index document has the results of all its scans. The new document next to the current findings file has them and the current scan; the old one stays as it is.
- A scan that is in several files (JSON, HTML, another language, an index document) counts once.
- A dashboard page of a version before this one has no data for the index; use its JSON file.
- `--no-report` writes no index dashboard. `--anonymize` cannot be combined with `--history` and does not search the folder.

## What you see

| Part | Meaning |
| --- | --- |
| Tiles | Number of scans, change since the first and the previous scan, fixed, new, back again, overdue, median days to fix |
| Chart | Measured index of every scan, at its date; the line under the title compares **like for like**, over the checks that both scans assessed |
| All scans | Index, change, checks not met (the attack paths count as one check), critical findings, assessed checks and source file of every scan |
| Index per audit area | First scan, previous scan, now |
| Lists | Fixed, new, back again, checked for the first time and still open findings |
| Files that are not part of the index | every skipped file with the reason |

The findings file has the comparison too: `scannerData.history` and `items[].check.trend` (state, open since, days open, target, overdue).

## The method

These rules make the comparison fair; they are the reason a number can be trusted.

1. **Every run is scored again with today's model.** A findings file stores the outcome and the weight of every check. The timeline computes the
   index of each run from those, with the current formula and critical gate (`PostureScoring.Score`), not from the index stored in the file. A
   change of the model therefore does not cut the line. `scannerData.posture.scoringModel` in the file says which model wrote the stored figure.
2. **Only comparable runs are used.** Same domain (not case sensitive), same mode (live or simulated), older than the current run. Every other file in
   the folder is skipped and listed under *Files that are not part of the index* with the reason. A file that is not a findings file is skipped too.
3. **A check is followed through the runs that assessed it.** A run in which the check was *not applicable* or *could not run* neither opens nor closes
   a finding: the unknown run is left out and the streak continues across it.
4. **The index change is like for like.** It compares the two runs over the checks that **both** assessed. A check that is new in the tool, or that
   could not run last time, cannot move the figure. The chart shows each run over all its checks; the line under its title shows the like-for-like change.
5. **What happened to a finding** (seen from the current run):

   | State | Meaning |
   | --- | --- |
   | New | open now, fine in the previous run and never open before |
   | Still open | open now and in the previous run |
   | Back again | open now, fine in the previous run, but open in an earlier one |
   | Fixed | passes now, open in the previous run |
   | New check | open now, no earlier run assessed the check (it is new in the tool, or earlier runs could not assess it) |
   | Accepted risk | an active exception (`--exceptions`); it is not open |

6. **Open since** is the first run of the unbroken streak of open runs. If the streak reaches back to the oldest run that assessed the check, the finding
   may have been open longer (`trend.atLeast` is `true`). The age is exact to the interval between two runs, never finer.
7. **Target time to fix** by severity: critical **14 days**, high **30**, medium **90**, low **180**; a *warning* gets twice as long. A finding is
   **overdue** when it has been open longer than that. The targets are defaults in `TimelineMethod.SlaDays`; they follow common practice in
   vulnerability management and are not a standard. Change them there if your policy differs.
8. **Time to fix** is the number of days from the first open run to the first run in which the check **passes**. It is only counted when the start is
   known (the streak does not reach back to the oldest run) and the end is a pass: an accepted risk is not a fix. The tile shows the median of all such
   fixes, with their number; it shows a dash until a fix is measured completely.
9. **Age groups** count the open findings by their age as in 6.

## What it cannot tell

* Runs that are far apart hide what happened in between: a finding that was fixed and broken again between two runs is invisible. Run regularly (for
  example weekly or after each change window) and keep every findings file.
* A finding is *new* when the check passes in the previous run. If a check was *added to the tool* after that run it is a *new check*, not a new
  finding; the report keeps the two apart.
* A change in the **data** (a collector that could read more than before) can look like a change in the environment. The collection warnings of each
  report say what could not be read.
* Anonymised findings files (`--anonymize`) carry a pseudonym instead of the domain name and are skipped. Compare real files.

## Trying it

```bash
dotnet run --project src/ADSecurityScanner -- --simulate --output /tmp/now.json
python3 tools/make_demo_history.py /tmp/now.json /tmp/history 4 14   # four invented runs, 14 days apart
dotnet run --project src/ADSecurityScanner -- --simulate --history /tmp/history --output /tmp/now-with-history.json
```

The invented files are only a demonstration; never use them as data. `tools/make_demo_history.py` also takes `--worse <findings.json>`: each check then moves
from its outcome in that file to its outcome in the current run at a random run, so that the timeline shows fixes. A demonstration report
can be made that way: the current run is the simulation with a healthy seed, the earlier runs are invented and start from the plain simulation.

Implementation: `src/ADSecurityScanner.Core/History/` (`RunFile`, `RunSnapshot`, `RunHistory`, `Timeline`, `TimelineMethod`) and `Rendering/IndexDocument.cs`; tests: `TimelineTests`, `DocumentTests`.
