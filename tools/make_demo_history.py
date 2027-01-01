#!/usr/bin/env python3
"""Writes the findings files of a few earlier runs, derived from the findings file of a current run, to try the timeline.

The files are invented: they show what the report looks like when --history points at a folder of earlier runs (new and fixed findings,
a finding that came back, overdue findings, a check that did not exist yet, a run that could not assess a check). Never use them as data.

    dotnet run --project src/ADSecurityScanner -- --simulate --output /tmp/before.json
    dotnet run --project src/ADSecurityScanner -- --simulate --data-seed <a healthier seed> --output /tmp/now.json
    python3 tools/make_demo_history.py /tmp/now.json /tmp/history 4 14 --worse /tmp/before.json
    dotnet run --project src/ADSecurityScanner -- --simulate --history /tmp/history --output /tmp/now-with-history.json

Without --worse the earlier runs differ from the current one only by a few invented changes. With --worse each check moves from its outcome in
that file to its outcome now at a random run, so the timeline shows fixes. The result is the same for the same input (fixed random seed).
"""
import datetime
import json
import os
import random
import sys

OPEN = ("Fail", "Warning")


def checks(document):
    """The checks of a findings file of format 4.0."""
    return [item for item in document["items"] if item.get("kind") == "check"]


def main():
    args = [a for a in sys.argv[1:]]
    worse_path = None
    if "--worse" in args:
        i = args.index("--worse")
        worse_path = args[i + 1]
        del args[i:i + 2]
    if len(args) < 2:
        sys.exit(__doc__)
    source, target = args[0], args[1]
    runs = int(args[2]) if len(args) > 2 else 4
    interval = int(args[3]) if len(args) > 3 else 14

    with open(source, encoding="utf-8") as handle:
        current = json.load(handle)
    worse = {}
    if worse_path:
        with open(worse_path, encoding="utf-8") as handle:
            worse = {f["id"]: f["status"] for f in checks(json.load(handle))}
    os.makedirs(target, exist_ok=True)
    random.seed(42)
    now = datetime.datetime.fromisoformat(current["metadata"]["completedAt"])

    plans = {}
    for finding in checks(current):
        outcome = finding["status"]
        old = worse.get(finding["id"], outcome)
        plan = [None] * runs                        # None: same as now; else the outcome in that earlier run; "absent": the check did not exist
        if old != outcome:                          # the check changed between the old state and now, at run `flip`
            flip = random.randint(1, runs)          # runs before it have the old outcome; `runs` means: only the current run is different
            for i in range(flip):
                plan[i] = old
            if outcome == "Pass" and old in OPEN and flip >= 2 and random.random() < 0.6:
                for i in range(random.randint(0, flip - 1)):   # it only became a finding later, so the start of the streak is known
                    plan[i] = "Pass"
            if outcome == "Pass" and flip < runs and random.random() < 0.08:
                plan[flip] = old                    # fixed, broken again for one run, fixed again
        elif outcome in OPEN:
            if random.random() < 0.12:              # opened later: fine in the older runs
                for i in range(random.randint(1, runs)):
                    plan[i] = "Pass"
            if random.random() < 0.05 and runs > 2:  # fixed once and came back
                plan[1] = "Pass"
        if outcome in OPEN and random.random() < 0.04:      # the check was added to the tool later
            plan[0] = plan[1] = "absent"
        if random.random() < 0.03 and runs > 2:             # a run that could not read the data
            plan[2] = "NotApplicable"
        plans[finding["id"]] = plan

    names = []
    for i in range(runs):
        at = now - datetime.timedelta(days=interval * (runs - i), hours=1)
        rows = []
        for finding in checks(current):
            state = plans[finding["id"]][i]
            if state == "absent":
                continue
            row = dict(finding)
            if state is not None:
                row["status"] = state
            rows.append(row)
        metadata = dict(current["metadata"], completedAt=at.isoformat(), startedAt=at.isoformat(), simulation=True)
        name = os.path.join(target, "Demo-%s.json" % at.strftime("%Y%m%d-%H%M%S"))
        with open(name, "w", encoding="utf-8") as handle:
            json.dump({"metadata": metadata, "items": rows}, handle, indent=1)
        names.append(os.path.basename(name))
    print("wrote %d files to %s: %s" % (len(names), target, ", ".join(names)))


if __name__ == "__main__":
    main()
