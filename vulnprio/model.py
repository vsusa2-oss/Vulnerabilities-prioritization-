"""Finding records and CSV loading."""

from __future__ import annotations

import csv
from dataclasses import dataclass
from datetime import date
from typing import List, Optional

SEVERITIES = ("critical", "high", "medium", "low")
REQUIRED_COLUMNS = (
    "id", "title", "severity", "asset", "asset_criticality",
    "internet_exposed", "first_seen",
)


@dataclass(frozen=True)
class Finding:
    id: str
    title: str
    severity: str           # critical | high | medium | low (from the scanner)
    asset: str
    asset_criticality: int  # 1 (low) to 5 (crown jewel), set by the asset owner
    internet_exposed: bool
    first_seen: date
    cve: Optional[str] = None


def _parse_bool(value: str, row_number: int) -> bool:
    v = value.strip().lower()
    if v in ("true", "yes", "1"):
        return True
    if v in ("false", "no", "0", ""):
        return False
    raise ValueError(f"row {row_number}: internet_exposed must be true/false, got {value!r}")


def load_findings(path: str) -> List[Finding]:
    """Load findings from CSV. Raises ValueError with the row number on bad data."""
    findings: List[Finding] = []
    with open(path, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        missing = [c for c in REQUIRED_COLUMNS if c not in (reader.fieldnames or [])]
        if missing:
            raise ValueError(f"findings file is missing columns: {', '.join(missing)}")
        for n, row in enumerate(reader, start=2):  # line 1 is the header
            severity = row["severity"].strip().lower()
            if severity not in SEVERITIES:
                raise ValueError(f"row {n}: unknown severity {row['severity']!r}")
            criticality = int(row["asset_criticality"])
            if not 1 <= criticality <= 5:
                raise ValueError(f"row {n}: asset_criticality must be 1-5, got {criticality}")
            findings.append(Finding(
                id=row["id"].strip(),
                title=row["title"].strip(),
                severity=severity,
                asset=row["asset"].strip(),
                asset_criticality=criticality,
                internet_exposed=_parse_bool(row["internet_exposed"], n),
                first_seen=date.fromisoformat(row["first_seen"].strip()),
                cve=(row.get("cve") or "").strip().upper() or None,
            ))
    return findings
