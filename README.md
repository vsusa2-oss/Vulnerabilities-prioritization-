# vulnprio

Rank security scanner findings by real risk, and set remediation due dates.

Security teams get thousands of findings, and most scanners sort them by CVSS severity alone. That puts a theoretical critical bug on an isolated test server above an exploited high-severity flaw on a public payment API. `vulnprio` combines severity with exploitation data, asset criticality, and exposure, then gives each finding an SLA date.

It runs offline. You supply the enrichment data, so it works on air-gapped networks and every run is reproducible.

## Quick start

```bash
python -m vulnprio rank examples/findings.csv \
  --kev examples/kev.json --epss examples/epss.csv \
  --as-of 2026-12-30 --md report.md --csv report.csv
```

Sample output:

```
  #  score id           severity  due        flags
  1  100.0 F-001        critical  2026-11-27 KEV OVERDUE
  2   97.2 F-005        high      2026-11-08 KEV OVERDUE
  3   41.0 F-003        medium    2027-03-01
  ...
```

## Input

`findings.csv` needs these columns: `id, title, severity, asset, asset_criticality, internet_exposed, first_seen`. Add `cve` when a finding has one.

- `severity`: critical, high, medium, or low, as reported by the scanner
- `asset_criticality`: 1 to 5, set by the asset owner
- `internet_exposed`: true or false
- `first_seen`: the date the finding was first detected, as YYYY-MM-DD

Optional enrichment:
- `kev.json`: a JSON list of known-exploited CVE IDs. Convert the CISA KEV catalog to this format.
- `epss.csv`: columns `cve,epss`, where epss is a probability from 0 to 1. Convert the FIRST EPSS export to this format.

The tool doesn't download anything. Converting the feeds is a one-time step.

## How the score works

| Factor | Points |
|---|---|
| Severity base | critical 40, high 30, medium 15, low 5 |
| Known exploited (KEV) | +25 |
| Exploit likelihood | +20 × EPSS probability |
| Asset criticality | +4 per level (4 to 20) |
| Internet exposed | +10 |

The total is capped at 100. The weights are constants in `vulnprio/score.py`, so a team can change them and document the change.

SLA: 7 days for known-exploited findings. Otherwise 15 days for critical, 30 for high, 90 for medium, and 180 for low. The due date is `first_seen` plus the SLA.

## Limits

- The weights are a starting point, not a standard. Calibrate them against your own incident history.
- EPSS and KEV data are only as current as the files you supply.
- It ranks findings. It doesn't deduplicate across scanners, and it doesn't create tickets.

## Tests

```bash
python -m unittest discover -s tests -v
```
