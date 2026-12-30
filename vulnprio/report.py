"""Write the ranked list as Markdown or CSV."""

from __future__ import annotations

import csv
from datetime import date
from typing import List

from .score import Ranked


def write_csv(rows: List[Ranked], path: str) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["rank", "id", "title", "asset", "severity", "cve", "in_kev",
                    "epss", "score", "due", "overdue"])
        for i, r in enumerate(rows, start=1):
            f = r.finding
            w.writerow([i, f.id, f.title, f.asset, f.severity, f.cve or "",
                        "yes" if r.in_kev else "no",
                        "" if r.epss is None else f"{r.epss:.3f}",
                        r.score, r.due.isoformat(), "yes" if r.overdue else "no"])


def write_markdown(rows: List[Ranked], path: str, as_of: date) -> None:
    overdue = sum(1 for r in rows if r.overdue)
    kev = sum(1 for r in rows if r.in_kev)
    lines = [
        f"# Vulnerability priorities as of {as_of.isoformat()}",
        "",
        f"- Open findings: {len(rows)}",
        f"- Known exploited (KEV): {kev}",
        f"- Past SLA: {overdue}",
        "",
        "| # | Score | ID | Asset | Severity | KEV | Due | Overdue |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for i, r in enumerate(rows, start=1):
        f = r.finding
        lines.append(
            f"| {i} | {r.score} | {f.id} | {f.asset} | {f.severity} | "
            f"{'yes' if r.in_kev else 'no'} | {r.due.isoformat()} | "
            f"{'yes' if r.overdue else 'no'} |"
        )
    lines += [
        "",
        "Scoring: severity base, +25 known exploited, +20 x EPSS, "
        "+4 per asset-criticality level, +10 internet exposed (capped at 100).",
        "",
    ]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
