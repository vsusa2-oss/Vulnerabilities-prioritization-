"""Load exploitation data you supply locally: a KEV list and EPSS scores.

Formats expected by this tool (convert the official feeds to these):
  kev.json : a JSON list of CVE IDs, e.g. ["CVE-2024-0001", "CVE-2024-0002"]
  epss.csv : columns cve,epss  (epss is a probability between 0 and 1)

Nothing is downloaded. Keeping data local means the tool works on an
air-gapped network and makes every run reproducible.
"""

from __future__ import annotations

import csv
import json
from typing import Dict, Set


def load_kev(path: str) -> Set[str]:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, list):
        raise ValueError("kev file must be a JSON list of CVE IDs")
    return {str(cve).strip().upper() for cve in data}


def load_epss(path: str) -> Dict[str, float]:
    scores: Dict[str, float] = {}
    with open(path, newline="", encoding="utf-8") as fh:
        for n, row in enumerate(csv.DictReader(fh), start=2):
            value = float(row["epss"])
            if not 0.0 <= value <= 1.0:
                raise ValueError(f"epss row {n}: score must be between 0 and 1, got {value}")
            scores[row["cve"].strip().upper()] = value
    return scores
