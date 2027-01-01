# Reference runs

One simulator-produced findings file per language, in findings format 4.0 (`docs/schema/FORMAT-4.0.md`).

Any downstream consumer can diff against these files to spot regressions in a readable form. A new fixture test
(`ADSecurityScanner.Schema.Tests.ReferenceRunsTests`) validates every file here against `findings.schema.json` on every test run, so the
set cannot drift out of schema.

The files are **not byte-stable across re-runs**: `metadata.startedAt`, `metadata.completedAt` and a few other timestamp-derived values
change on every execution. Regenerate them deliberately after an intentional change (new check, new simulation data, new baseline
catalog, wording change in `report-texts.json`, …), then commit the whole directory together.

## Regenerate

From the repository root, with `DOTNET_ROLL_FORWARD=LatestMajor` set when the installed SDK is newer than the `net10.0` target:

```bash
dotnet run --project src/ADSecurityScanner -- --simulate --no-report --language de,en --output docs/schema/reference-runs/ad/ad.json
```

## Inventory

| File | Language |
| --- | --- |
| `ad/ad-de.json` | German |
| `ad/ad-en.json` | English |
