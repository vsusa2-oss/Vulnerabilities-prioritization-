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


# Design tokens from the dataviz reference palette (light and dark).
# Sequential blue for magnitude; reserved status colors for flags, always
# paired with a text label so color never carries meaning alone.
_CSS = """
.viz-root{color-scheme:light;--surface-1:#ffffff;--text-primary:#191919;--text-secondary:#666666;
--grid:#e6e6e6;--bar:#257de0;--track:#cce3fd;--kev:#dc3c3d;--overdue:#f18a59;--kev-text:#b3262a;--overdue-text:#9a4a22}
@media (prefers-color-scheme: dark){:root:where(:not([data-theme="light"])) .viz-root{color-scheme:dark;
--surface-1:#191919;--text-primary:#efefef;--text-secondary:#9c9c9c;--grid:#2e2e2e;--bar:#338ced;--track:#0e3d7e;
--kev:#dc3c3d;--overdue:#f18a59;--kev-text:#eb6263;--overdue-text:#f18a59}}
:root[data-theme="dark"] .viz-root{color-scheme:dark;--surface-1:#191919;--text-primary:#efefef;
--text-secondary:#9c9c9c;--grid:#2e2e2e;--bar:#338ced;--track:#0e3d7e;--kev:#dc3c3d;--overdue:#f18a59;
--kev-text:#eb6263;--overdue-text:#f18a59}
body{margin:0;background:var(--surface-1);font:15px/1.45 system-ui,-apple-system,Segoe UI,sans-serif}
.viz-root{background:var(--surface-1);color:var(--text-primary);padding:28px 32px;min-height:100vh;box-sizing:border-box}
h1{font-size:22px;font-weight:600;margin:0 0 4px}
.sub{color:var(--text-secondary);margin:0 0 20px}
.stats{display:flex;gap:32px;margin:0 0 24px}
.stat .v{font-size:28px;font-weight:600}
.stat .l{color:var(--text-secondary);font-size:13px}
table{width:100%;border-collapse:collapse}
th{text-align:left;font-size:12px;font-weight:600;color:var(--text-secondary);padding:8px 10px;border-bottom:1px solid var(--grid)}
td{padding:10px;border-bottom:1px solid var(--grid);vertical-align:middle}
td.num{font-variant-numeric:tabular-nums;text-align:right}
.track{position:relative;width:220px;height:8px;border-radius:4px;background:var(--track)}
.fill{position:absolute;left:0;top:0;height:8px;border-radius:4px;background:var(--bar)}
.score{display:flex;align-items:center;gap:12px}
.score .n{font-variant-numeric:tabular-nums;width:48px;text-align:right}
.chip{display:inline-flex;align-items:center;gap:6px;font-size:13px;margin-right:8px;white-space:nowrap}
.dot{width:10px;height:10px;border-radius:50%;display:inline-block}
.chip.kev{color:var(--kev-text)}
.chip.overdue{color:var(--overdue-text)}
.muted{color:var(--text-secondary)}
.foot{color:var(--text-secondary);font-size:13px;margin-top:20px}
"""


def _esc(text) -> str:
    return (str(text).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


def write_html(rows: List[Ranked], path: str, as_of: date) -> None:
    """Self-contained HTML report. Supports light and dark mode and needs no network."""
    total = len(rows)
    kev = sum(1 for r in rows if r.in_kev)
    overdue = sum(1 for r in rows if r.overdue)
    body = []
    for i, r in enumerate(rows, start=1):
        f = r.finding
        flags = []
        if r.in_kev:
            flags.append('<span class="chip kev"><span class="dot" style="background:var(--kev)"></span>Known exploited</span>')
        if r.overdue:
            flags.append('<span class="chip overdue"><span class="dot" style="background:var(--overdue)"></span>Past SLA</span>')
        body.append(
            "<tr>"
            f'<td class="num muted">{i}</td>'
            f'<td><div class="score"><div class="track" role="img" '
            f'aria-label="Risk score {r.score} of 100"><div class="fill" style="width:{r.score}%"></div></div>'
            f'<span class="n">{r.score}</span></div></td>'
            f"<td>{_esc(f.id)}<div class=\"muted\">{_esc(f.title)}</div></td>"
            f"<td>{_esc(f.asset)}</td>"
            f"<td>{_esc(f.severity)}</td>"
            f"<td>{''.join(flags) or '<span class=\"muted\">None</span>'}</td>"
            f"<td class=\"num\">{r.due.isoformat()}</td>"
            "</tr>"
        )
    html = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Vulnerability priorities as of {as_of.isoformat()}</title>
<style>{_CSS}</style></head>
<body><div class="viz-root">
<h1>Vulnerability priorities</h1>
<p class="sub">As of {as_of.isoformat()}. Ranked by risk score, highest first.</p>
<div class="stats">
  <div class="stat"><div class="v">{total}</div><div class="l">Open findings</div></div>
  <div class="stat"><div class="v">{kev}</div><div class="l">Known exploited</div></div>
  <div class="stat"><div class="v">{overdue}</div><div class="l">Past SLA</div></div>
</div>
<table>
<thead><tr><th>#</th><th>Risk score (0 to 100)</th><th>Finding</th><th>Asset</th><th>Severity</th><th>Flags</th><th>Due</th></tr></thead>
<tbody>
{''.join(body)}
</tbody></table>
<p class="foot">Score: severity base, +25 known exploited, +20 x EPSS probability, +4 per asset-criticality level, +10 internet exposed. Capped at 100. Flags use a color and a text label, so they don't rely on color alone.</p>
</div></body></html>
"""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(html)
