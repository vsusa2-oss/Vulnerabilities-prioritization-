import csv
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import date

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from vulnprio import Finding, load_epss, load_findings, load_kev, rank, score_finding, due_date  # noqa: E402
from vulnprio.cli import main  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..", "examples")


def f(**kw):
    base = dict(id="X", title="t", severity="medium", asset="a", asset_criticality=3,
                internet_exposed=False, first_seen=date(2026, 1, 1), cve=None)
    base.update(kw)
    return Finding(**base)


def tmp_file(text, name="data.csv"):
    path = os.path.join(tempfile.mkdtemp(), name)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path


class ScoringTests(unittest.TestCase):
    def test_kev_raises_score_for_same_severity(self):
        plain = score_finding(f(cve="CVE-1"), set(), {})
        known = score_finding(f(cve="CVE-1"), {"CVE-1"}, {})
        self.assertEqual(known - plain, 25)

    def test_epss_adds_twenty_times_probability(self):
        base = score_finding(f(cve="CVE-1"), set(), {})
        with_epss = score_finding(f(cve="CVE-1"), set(), {"CVE-1": 0.5})
        self.assertAlmostEqual(with_epss - base, 10.0)

    def test_internet_exposure_adds_ten(self):
        a = score_finding(f(), set(), {})
        b = score_finding(f(internet_exposed=True), set(), {})
        self.assertEqual(b - a, 10)

    def test_score_is_capped_at_100(self):
        s = score_finding(f(severity="critical", asset_criticality=5, internet_exposed=True,
                            cve="CVE-9"), {"CVE-9"}, {"CVE-9": 1.0})
        self.assertEqual(s, 100.0)

    def test_kev_sla_is_seven_days(self):
        self.assertEqual(due_date(f(cve="CVE-1", first_seen=date(2026, 1, 1)), {"CVE-1"}),
                         date(2026, 1, 8))

    def test_severity_sla_when_not_kev(self):
        self.assertEqual(due_date(f(severity="high", first_seen=date(2026, 1, 1)), set()),
                         date(2026, 1, 31))


class RankingTests(unittest.TestCase):
    def test_ranks_highest_risk_first_and_flags_overdue(self):
        findings = [
            f(id="low", severity="low", first_seen=date(2026, 1, 1)),
            f(id="kev", severity="high", cve="CVE-1", first_seen=date(2026, 1, 1)),
        ]
        rows = rank(findings, {"CVE-1"}, {}, as_of=date(2026, 3, 1))
        self.assertEqual(rows[0].finding.id, "kev")
        self.assertTrue(rows[0].overdue)
        self.assertTrue(rows[0].in_kev)

    def test_on_due_date_is_not_overdue_but_the_day_after_is(self):
        # critical SLA is 15 days: first seen Jan 1 means due Jan 16
        finding = f(severity="critical", first_seen=date(2026, 1, 1))
        on_due = rank([finding], set(), {}, as_of=date(2026, 1, 16))[0]
        after = rank([finding], set(), {}, as_of=date(2026, 1, 17))[0]
        self.assertEqual(on_due.due, date(2026, 1, 16))
        self.assertFalse(on_due.overdue)
        self.assertTrue(after.overdue)


class LoadingTests(unittest.TestCase):
    def test_loads_example_findings(self):
        rows = load_findings(os.path.join(ROOT, "findings.csv"))
        self.assertEqual(len(rows), 6)
        self.assertEqual(rows[0].id, "F-001")
        self.assertTrue(rows[0].internet_exposed)

    def test_unknown_severity_reports_row(self):
        path = tmp_file("id,title,severity,asset,asset_criticality,internet_exposed,first_seen\n"
                        "A,t,urgent,a,3,false,2026-01-01\n")
        with self.assertRaisesRegex(ValueError, "row 2: unknown severity"):
            load_findings(path)

    def test_criticality_out_of_range_is_rejected(self):
        path = tmp_file("id,title,severity,asset,asset_criticality,internet_exposed,first_seen\n"
                        "A,t,high,a,9,false,2026-01-01\n")
        with self.assertRaisesRegex(ValueError, "1-5"):
            load_findings(path)

    def test_missing_column_is_named(self):
        path = tmp_file("id,title,severity\nA,t,high\n")
        with self.assertRaisesRegex(ValueError, "asset_criticality"):
            load_findings(path)

    def test_epss_out_of_range_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "between 0 and 1"):
            load_epss(tmp_file("cve,epss\nCVE-1,1.5\n"))

    def test_kev_must_be_a_list(self):
        with self.assertRaises(ValueError):
            load_kev(tmp_file('{"cves": []}', "kev.json"))


class CliTests(unittest.TestCase):
    def test_cli_writes_reports_and_returns_zero(self):
        out_dir = tempfile.mkdtemp()
        md = os.path.join(out_dir, "r.md")
        out = os.path.join(out_dir, "r.csv")
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["rank", os.path.join(ROOT, "findings.csv"),
                         "--kev", os.path.join(ROOT, "kev.json"),
                         "--epss", os.path.join(ROOT, "epss.csv"),
                         "--as-of", "2026-12-30", "--md", md, "--csv", out])
        self.assertEqual(code, 0)
        self.assertIn("F-001", buf.getvalue())
        with open(out, newline="", encoding="utf-8") as fh:
            rows = list(csv.reader(fh))
        self.assertEqual(rows[0][0], "rank")
        self.assertEqual(len(rows), 7)  # header + 6 findings
        self.assertTrue(os.path.exists(md))

    def test_cli_reports_bad_input_with_exit_code_2(self):
        err = io.StringIO()
        from contextlib import redirect_stderr
        with redirect_stderr(err):
            code = main(["rank", tmp_file("bad\n")])
        self.assertEqual(code, 2)
        self.assertIn("error:", err.getvalue())


if __name__ == "__main__":
    unittest.main()
