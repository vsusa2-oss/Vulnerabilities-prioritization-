"""Risk scoring and SLA dates.

Weights are deliberately simple and visible so a security team can change
them. A finding's score is the sum of:
  severity base      critical 40, high 30, medium 15, low 5
  known exploited    +25 if the CVE is in the KEV list
  exploit likelihood +20 x EPSS probability
  asset criticality  +4 per level (1-5 gives 4-20)
  internet exposed   +10
The total is capped at 100.

SLA days: 7 for KEV entries, otherwise 15 critical, 30 high, 90 medium, 180 low.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, timedelta
from typing import Dict, Iterable, List, Optional, Set

from .model import Finding

SEVERITY_BASE = {"critical": 40, "high": 30, "medium": 15, "low": 5}
SLA_BY_SEVERITY = {"critical": 15, "high": 30, "medium": 90, "low": 180}
KEV_SLA_DAYS = 7


def score_finding(f: Finding, kev: Set[str], epss: Dict[str, float]) -> float:
    total = float(SEVERITY_BASE[f.severity])
    if f.cve and f.cve in kev:
        total += 25
    if f.cve and f.cve in epss:
        total += 20 * epss[f.cve]
    total += 4 * f.asset_criticality
    if f.internet_exposed:
        total += 10
    return round(min(total, 100.0), 1)


def sla_days(f: Finding, kev: Set[str]) -> int:
    if f.cve and f.cve in kev:
        return KEV_SLA_DAYS
    return SLA_BY_SEVERITY[f.severity]


def due_date(f: Finding, kev: Set[str]) -> date:
    return f.first_seen + timedelta(days=sla_days(f, kev))


@dataclass(frozen=True)
class Ranked:
    finding: Finding
    score: float
    in_kev: bool
    epss: Optional[float]
    due: date
    overdue: bool


def rank(findings: Iterable[Finding], kev: Set[str], epss: Dict[str, float],
         as_of: date) -> List[Ranked]:
    """Return findings sorted by score (highest first), then by due date."""
    rows: List[Ranked] = []
    for f in findings:
        due = due_date(f, kev)
        rows.append(Ranked(
            finding=f,
            score=score_finding(f, kev, epss),
            in_kev=bool(f.cve and f.cve in kev),
            epss=epss.get(f.cve) if f.cve else None,
            due=due,
            overdue=as_of > due,
        ))
    rows.sort(key=lambda r: (-r.score, r.due, r.finding.id))
    return rows
