# Scoring and detection

Numbers people act on must be explainable. Both formulas below exist as code in `scripts/scoring_reference.py`, and `contracts/scoring_cases.json` holds cases that the Java version must match.

## Security posture score (0 to 100)

| Factor | Default weight | Starts at 100, then |
| --- | --- | --- |
| Vulnerabilities | 30 | Loses 10, 4, 1 or 0.25 points for each open one (critical, high, medium, low priority), half as much again when overdue. Scaled down when there are more than 10 assets |
| Threats | 25 | Loses 25, 12, 5 or 1 for each unresolved incident, and 15, 6 or 2 for each confirmed alert outside an incident |
| Exposure | 15 | Is the share of checks passed on internet-facing assets, serious checks counting more |
| Cloud | 15 | Is the share of cloud checks passed, serious checks counting more |
| Access | 15 | Is 60% MFA coverage, 20% administrators with MFA, 20% accounts used in the last 90 days |

Three rules keep it honest:

- **A factor with no data is left out**, not counted as perfect. The others share its weight, and the console says "Cloud: not measured".
- **Under 50% coverage there is no score.** It reads "Not enough data" and says what to connect.
- **An open critical incident caps the score at 59.**

80 and over is Strong, 60 Fair, 40 Weak, below that At risk. Owners and administrators can change the weights. Each saved score keeps its inputs, so an old number can always be explained.

**Example.** 20 assets; 1 critical, 5 high (2 overdue), 12 medium and 8 low vulnerabilities; one high incident, two high and three medium alerts; no cloud account:

| Factor | Value |
| --- | --- |
| Vulnerabilities | 100 − 48 × 10/20 = **76** |
| Threats | 100 − 12 − 12 − 6 = **70** |
| Exposure | 68 of 85 check points = **80** |
| Cloud | not measured |
| Access | **75** |
| Score | (30×76 + 25×70 + 15×80 + 15×75) / 85 = **75, Fair**, from 85% of the picture |

## Which vulnerability first?

Priority = 35 severity (CVSS) + 25 exploitability + 15 asset importance + 15 exposure + 10 business impact.

Exploitability is full when CISA lists the CVE as exploited, otherwise it follows EPSS, the predicted chance of exploitation. A CVE that is being exploited on an internet-facing asset never scores under 90.

| Case | CVSS | Priority | Fix within |
| --- | --- | --- | --- |
| Exploited, internet-facing, vital system | 10.0 | **100 critical** | 7 days |
| Exploited, internet-facing, ordinary system | 6.5 | **90 critical** | 7 days |
| Nobody has scored it yet, exposure unknown | none | **47 medium** | 90 days |
| Severe on paper, internal test machine, no exploitation | 9.8 | **45 medium** | 90 days |

The second row outranks the last. Sorting by CVSS alone would do the opposite. The weights are our judgement, not a standard; they are configurable and will be reviewed with real users. An unscored CVE is assumed to be 7.0 and labelled "severity assumed".

## Attack paths

Core searches from entry points (internet, any user account) to valuable nodes, up to 8 steps, keeping the easiest 50. Each step has a difficulty from observed configuration. A path's risk rises with the target's value and falls with each hard step. Every step shows its evidence, its weakness and its fix, and the console highlights the one fix that removes the most paths.

It reasons about configuration we have read. It never tries anything, and it cannot see what was not collected, so "no path found" is shown as "none found in the data we have".

## Machine learning

| Detector | Method | First version |
| --- | --- | --- |
| Unusual sign-in (time, place, device) | Isolation Forest, with a per-user baseline | Built and measured. Not used: a plain rule did better |
| Abnormal sign-in rate | Robust statistics (median and spread) per account and hour | Built, rule AUTH-007 |
| Unusual data access | Robust statistics per user and day: records opened, data read | Built, rule DATA-001. Needs logs that name the user, in the category `file`, `database`, `storage` or `data` |
| Suspicious process | The existing rules. A classifier only if labelled data justifies one | Later |

PyTorch is listed in the brief, but nothing here needs a neural network yet, so it is not installed until something does.

**Result so far: the first sign-in model lost.** On generated data it reached F1 0.40, the plain rule "first sign-in from a country" 0.51. By the rules below it stays a candidate and raises no alerts. Details: [intelligence](../intelligence/README.md).

**Before a model is shown to anyone:**

1. A written model card: data, features, limits.
2. Split by time and by user, never at random, so tomorrow's data cannot leak into training.
3. Precision, recall, F1 and false alarms per 1,000 events, compared with the plain rule it would replace. If it does not beat the rule, the rule stays.
4. Two weeks in shadow mode on real data, recorded but not alerting.
5. The database refuses to activate a model without its metrics.

Public datasets (such as the LANL authentication logs) prove the pipeline works. They do not prove accuracy for a particular customer, and the product will not claim it. Until an organization has 14 days of history, the console shows "Learning" and no anomalies.
