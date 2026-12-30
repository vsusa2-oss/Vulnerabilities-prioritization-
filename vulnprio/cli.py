"""Command line: vulnprio rank FINDINGS.csv [--kev ...] [--epss ...] [--md ...] [--csv ...]"""

from __future__ import annotations

import argparse
import sys
from datetime import date

from .enrich import load_epss, load_kev
from .model import load_findings
from .report import write_csv, write_html, write_markdown
from .score import rank


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="vulnprio",
                                description="Rank scanner findings by real risk.")
    sub = p.add_subparsers(dest="command", required=True)
    r = sub.add_parser("rank", help="rank findings and write reports")
    r.add_argument("findings", help="findings CSV")
    r.add_argument("--kev", help="JSON list of known-exploited CVE IDs")
    r.add_argument("--epss", help="CSV with cve,epss columns")
    r.add_argument("--as-of", default=date.today().isoformat(),
                   help="date used for overdue checks (YYYY-MM-DD)")
    r.add_argument("--top", type=int, default=10, help="rows to print")
    r.add_argument("--md", help="write a Markdown report here")
    r.add_argument("--csv", help="write a CSV here")
    r.add_argument("--html", help="write a self-contained HTML report here")
    args = p.parse_args(argv)

    try:
        findings = load_findings(args.findings)
        kev = load_kev(args.kev) if args.kev else set()
        epss = load_epss(args.epss) if args.epss else {}
        as_of = date.fromisoformat(args.as_of)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    rows = rank(findings, kev, epss, as_of)
    print(f"{'#':>3} {'score':>6} {'id':<12} {'severity':<9} {'due':<10} flags")
    for i, row in enumerate(rows[: args.top], start=1):
        flags = []
        if row.in_kev:
            flags.append("KEV")
        if row.overdue:
            flags.append("OVERDUE")
        print(f"{i:>3} {row.score:>6} {row.finding.id:<12} {row.finding.severity:<9} "
              f"{row.due.isoformat():<10} {' '.join(flags)}")
    overdue = sum(1 for x in rows if x.overdue)
    print(f"\n{len(rows)} findings, {overdue} past SLA as of {as_of.isoformat()}")

    if args.md:
        write_markdown(rows, args.md, as_of)
    if args.csv:
        write_csv(rows, args.csv)
    if args.html:
        write_html(rows, args.html, as_of)
    return 0


if __name__ == "__main__":
    sys.exit(main())
