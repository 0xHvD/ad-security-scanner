# ad-security-scanner scoring

ad-security-scanner rates the **security posture** of a domain with one weighted index. The model is ad-security-scanner's own and deliberately
simple so that a result can be explained in one sentence.

## Check weight
Every check has a weight: its CVSS v3.1 base score (`Resources/check-narratives.json`). Checks without a CVSS score use
a severity default: Critical 9.0, High 7.5, Medium 5.0, Low 2.5.

## Credit per outcome
| Outcome | Credit |
| --- | ---: |
| Pass | 1.0 |
| Warning | 0.5 |
| Fail | 0.0 |
| Not applicable / Error | not assessed |

## Posture index
`index = 100 × Σ(weight × credit) / Σ(weight)` over all assessed checks (0 = everything failed, 100 = everything passed).

## Critical gate
A high average must not hide a Tier 0 compromise path. Failed checks with a weight of **9.0 or more** cap the index:

| Failed critical checks | Maximum index |
| ---: | ---: |
| 0 | 100 |
| 1 – 2 | 69 |
| 3 or more | 49 |

## Grade
A ≥ 90 · B ≥ 80 · C ≥ 70 · D ≥ 50 · F below 50 · "N/A" when nothing could be assessed.

## Category posture and coverage
* The same formula (without the critical gate) is applied per check category and shown as a bar per category.
* **Coverage** is the share of checks that could be assessed. Not applicable and error results lower the coverage instead of
  improving the score, so missing telemetry stays visible.

## Risk areas
The report groups the work packages into five risk areas. Each area has its own index: the same formula **and
the same critical gate** over the checks of the area (one or two failed critical checks in the area cap it at 69, three or more at 49). The overall
index is not the minimum of the areas; the report names the weakest area next to it.

## Model version and the timeline
`scannerData.posture.scoringModel` in the findings JSON is the version of this model (`PostureScoring.ModelVersion`); raise it when the weights, credits, gate or
grades change. The timeline ([`TIMELINE.md`](TIMELINE.md)) does not trust the stored index: it scores every earlier run again from the outcome and weight
of its checks (`PostureScoring.Score`), so that a change of the model does not break the line.

## Per-finding values
`postureWeight` is the CVSS based weight used above. `riskScore` (0-100) is the check's own estimate of its finding; it follows the weight for most checks, but a check may set it from the number or severity of its findings, so it is not always `postureWeight` × 10. Use `postureWeight` to compare findings and the index to judge the environment.

## Coverage and `null`
A grade needs at least 50 % of the checks to be assessed (the rest are "not applicable" or "error"). Below that the index is reported as `null` (`rating.score`) with the grade `N/A` in the JSON and not shown in the report; a category without an assessed check has no index and is listed last. Collection warnings (`collection.warnings`) name what could not be read completely.

Implementation: `src/ADSecurityScanner.Core/Scoring/PostureScoring.cs` (tests: `tests/ADSecurityScanner.Core.Tests/PostureScoringTests.cs`).
