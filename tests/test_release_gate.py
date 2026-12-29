import json
import tempfile
import unittest
from pathlib import Path

from release_gate import main, parse_reports, render_markdown

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class ReleaseGateTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)

    def run_gate(self, current, as_of="2027-01-01", baseline=None):
        result = main([
            "--baseline", str(baseline or EXAMPLES / "baseline.sarif"),
            "--current", str(current),
            "--policy", str(EXAMPLES / "policy.json"),
            "--as-of", as_of,
            "--out", str(self.work),
        ])
        evidence = json.loads((self.work / "evidence.json").read_text())
        return result, evidence

    def modify_report(self, update, source="candidate.sarif"):
        data = json.loads((EXAMPLES / source).read_text())
        update(data)
        file = self.work / "custom.sarif"
        file.write_text(json.dumps(data))
        return file

    def test_candidate_blocks_and_fingerprint_survives_line_move(self):
        result, evidence = self.run_gate(EXAMPLES / "candidate.sarif")
        rows = {row["rule"]: row for row in evidence["findings"]}
        self.assertEqual(result, 1)
        self.assertEqual(rows["APP-104"]["status"], "BASELINE")
        self.assertEqual(rows["APP-104"]["line"], 27)
        self.assertEqual(rows["IAC-041"]["status"], "BLOCK")
        self.assertEqual(rows["IAC-022"]["status"], "EXCEPTION")

    def test_remediated_candidate_passes_on_last_exception_day(self):
        result, evidence = self.run_gate(EXAMPLES / "remediated.sarif", "2027-01-15")
        self.assertEqual((result, evidence["decision"]), (0, "PASS"))

    def test_expired_exception_blocks(self):
        result, evidence = self.run_gate(EXAMPLES / "remediated.sarif", "2027-01-16")
        affected = next(row for row in evidence["findings"] if row["rule"] == "IAC-022")
        self.assertEqual((result, affected["status"], affected["exception"]["state"]),
                         (1, "BLOCK", "expired"))

    def test_severity_escalation_blocks(self):
        def escalate(report):
            report["runs"][0]["results"][0]["level"] = "error"

        path = self.modify_report(escalate, "remediated.sarif")
        result, evidence = self.run_gate(path)
        self.assertEqual(result, 1)
        self.assertEqual(evidence["findings"][0]["change"], "escalated")

    def test_missing_scanner_is_an_evidence_error(self):
        path = self.modify_report(lambda report: report["runs"].pop())
        result, evidence = self.run_gate(path)
        self.assertEqual(result, 2)
        self.assertIn("missing required scanners", evidence["error"])

    def test_failed_scanner_is_an_evidence_error(self):
        def fail(report):
            report["runs"][1]["invocations"][0]["executionSuccessful"] = False

        path = self.modify_report(fail)
        result, evidence = self.run_gate(path)
        self.assertEqual(result, 2)
        self.assertIn("unsuccessful invocation", evidence["error"])

    def test_sarif_suppression_cannot_waive_policy(self):
        def suppress(report):
            report["runs"][1]["results"][-1]["suppressions"] = [{"kind": "external"}]

        result, evidence = self.run_gate(self.modify_report(suppress))
        self.assertEqual(result, 1)
        self.assertEqual(evidence["decision"], "BLOCK")

    def test_duplicate_keeps_highest_severity(self):
        def duplicate(report):
            rows = report["runs"][0]["results"]
            rows.append({**rows[0], "level": "error"})

        findings, _ = parse_reports([self.modify_report(duplicate)])
        self.assertEqual(len(findings), 4)
        self.assertEqual(next(f.level for f in findings.values() if f.key.rule == "APP-104"),
                         "error")

    def test_markdown_treats_scanner_message_as_text(self):
        def inject(report):
            report["runs"][0]["results"][0]["message"]["text"] = "@team <b>Unsafe | pipe</b>"

        _, evidence = self.run_gate(self.modify_report(inject))
        summary = render_markdown(evidence)
        self.assertIn("&#64;team &#60;b&#62;Unsafe &#124; pipe", summary)
        self.assertNotIn("@team", summary)

    def test_malformed_result_becomes_evidence_error(self):
        def corrupt(report):
            report["runs"][0]["results"][0]["kind"] = []

        result, evidence = self.run_gate(self.modify_report(corrupt))
        self.assertEqual((result, evidence["decision"]), (2, "ERROR"))
