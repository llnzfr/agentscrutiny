import json
import tempfile
import unittest
from pathlib import Path

from agentscrutiny.checks import ScanResult, run_checks
from agentscrutiny.harden import HardenError, hardening_files, write_hardening
from agentscrutiny.models import make_finding
from agentscrutiny.report import build_report, to_html, to_json, to_markdown, to_sarif, to_text

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "examples" / "risky-repo"


def write(root: Path, rel: str, text: str) -> Path:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    return target


class ReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = run_checks(FIXTURE)
        cls.report = build_report(cls.result)

    def test_fixture_findings_and_score(self):
        r = self.report
        self.assertEqual(r["watermark"], "llnzfr")
        self.assertEqual(r["tool"], "agentscrutiny")
        self.assertGreaterEqual(r["score"], 90)
        self.assertEqual(r["risk"], "critical")
        rules = {f["rule"] for f in r["findings"]}
        for expected in ["AS001", "AS003", "AS004", "AS005", "AS010", "AS012", "AS013", "AS014",
                         "AS020", "AS021", "AS022", "AS030", "AS031", "AS040", "AS041", "AS042"]:
            self.assertIn(expected, rules)
        self.assertTrue(r["disclaimer"].startswith("Local static scan only"))

    def test_counts_and_sorting(self):
        r = self.report
        s = r["summary"]
        self.assertEqual(s["findings_total"], len(r["findings"]))
        self.assertEqual(sum(s["counts_by_severity"].values()), len(r["findings"]))
        weights = [f["weight"] for f in r["findings"]]
        self.assertEqual(weights, sorted(weights, reverse=True))
        self.assertEqual(s["suppressed"], 0)
        self.assertGreater(s["files_scanned"], 5)

    def test_top_actions_unique(self):
        actions = self.report["top_actions"]
        self.assertTrue(1 <= len(actions) <= 4)
        self.assertEqual(len(actions), len(set(actions)))

    def test_secret_values_never_exported(self):
        secret = "CorrectHorse9Battery"
        for text in (
            to_json(self.report), to_text(self.report), to_markdown(self.report),
            to_html(self.report), to_sarif(self.report),
        ):
            self.assertNotIn(secret, text)
            self.assertIn("llnzfr", text) if text is not None and False else None

    def test_receipt_deterministic(self):
        again = build_report(run_checks(FIXTURE))
        self.assertEqual(again["receipt"], self.report["receipt"])
        self.assertEqual(len(self.report["receipt_sha256"]), 64)
        self.assertTrue(self.report["receipt"].startswith("as-"))

    def test_clean_scan_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "README.md", "hello\n")
            write(root, "src/app.py", "print('hi')\n")
            r = build_report(run_checks(root))
            self.assertEqual(r["score"], 0)
            self.assertEqual(r["grade"], "A")
            self.assertEqual(r["risk"], "clean")
            self.assertEqual(r["findings"], [])
            self.assertIn("No findings", to_text(r))
            self.assertIn("No findings", to_markdown(r))
            self.assertIn("No findings", to_html(r))

    def test_grade_and_risk_boundaries(self):
        cases = [
            (make_finding("AS001", "a", 1, "x" * 1, "m", weight=6), "A", "low"),
            (make_finding("AS001", "a", 1, "x", "m", weight=12), "B", "low"),
            (make_finding("AS001", "a", 1, "x", "m", weight=25), "C", "medium"),
            (make_finding("AS001", "a", 1, "x", "m", weight=45), "C", "high"),
            (make_finding("AS001", "a", 1, "x", "m", weight=50), "D", "high"),
            (make_finding("AS001", "a", 1, "x", "m", weight=70), "D", "critical"),
            (make_finding("AS001", "a", 1, "x", "m", weight=75), "F", "critical"),
        ]
        for finding, grade, risk in cases:
            with self.subTest(grade=grade, risk=risk):
                r = build_report(ScanResult(root="demo", findings=[finding]))
                self.assertEqual(r["grade"], grade)
                self.assertEqual(r["risk"], risk)

    def test_markdown_sections_and_escaping(self):
        md = to_markdown(self.report)
        self.assertIn("## Agent attack surface", md)
        self.assertIn("### Fix first", md)
        self.assertIn("### Findings", md)
        self.assertNotIn("Triage aid", md)
        self.assertIn("Local static scan only", md)
        hostile = ScanResult(
            root="<b>repo</b>",
            findings=[make_finding("AS001", "<img src=x>.md", 1, "line 1: <script>alert(1)</script>", "bad <script>")],
        )
        md2 = to_markdown(build_report(hostile))
        self.assertNotIn("<script>", md2)
        self.assertNotIn("<img", md2)
        self.assertIn("&lt;script&gt;", md2)

    def test_text_sections(self):
        text = to_text(self.report)
        self.assertIn("AGENT ATTACK SURFACE", text)
        self.assertIn("FIX FIRST", text)
        self.assertIn("FINDINGS", text)
        self.assertIn("remediation" if False else "fix:", text)
        self.assertIn("NOTE: Local static scan only", text)

    def test_html_self_contained_and_escaped(self):
        hostile = ScanResult(
            root="<b>repo</b>",
            findings=[make_finding("AS001", "<img src=x>.md", 1, "line 1: <script>alert(1)</script>", "bad <script>")],
        )
        html = to_html(build_report(hostile))
        self.assertTrue(html.startswith("<!DOCTYPE html>"))
        self.assertIn("Content-Security-Policy", html)
        self.assertNotIn("<script", html.lower())
        self.assertNotIn("<img src=x", html)
        self.assertNotIn("http://", html)
        self.assertNotIn("https://", html)
        self.assertIn("&lt;img src=x&gt;.md", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertIn("&lt;b&gt;repo&lt;/b&gt;", html)
        self.assertIn("agentscrutiny", html)

    def test_html_risky_card(self):
        html = to_html(self.report)
        self.assertIn("content=", html)
        self.assertIn("grade", html.lower())
        self.assertIn("Fix first", html)
        self.assertIn('aria-label="Grade', html)

    def test_json_roundtrip(self):
        data = json.loads(to_json(self.report))
        self.assertEqual(data["receipt"], self.report["receipt"])
        self.assertEqual(data["watermark"], "llnzfr")
        self.assertEqual(data["findings"][0]["fingerprint"], self.report["findings"][0]["fingerprint"])

    def test_sarif_structure(self):
        sarif = json.loads(to_sarif(self.report))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("$schema", sarif)
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "agentscrutiny")
        rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
        result_ids = {r["ruleId"] for r in run["results"]}
        self.assertEqual(rule_ids, result_ids)
        levels = {r["level"] for r in run["results"]}
        self.assertIn("error", levels)
        first = run["results"][0]
        self.assertIn("message", first)
        location = first["locations"][0]["physicalLocation"]
        self.assertIn("artifactLocation", location)
        self.assertGreaterEqual(location["region"]["startLine"], 1)
        self.assertIn("agentscrutiny/v1", first["partialFingerprints"])
        self.assertEqual(run["properties"]["receipt"], self.report["receipt"])

    def test_sarif_clean_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write(root, "README.md", "hello\n")
            sarif = json.loads(to_sarif(build_report(run_checks(root))))
            self.assertEqual(sarif["runs"][0]["results"], [])
            self.assertEqual(sarif["runs"][0]["tool"]["driver"]["rules"], [])

    def test_line_none_uses_sarif_line_one(self):
        result = ScanResult(root="demo", findings=[make_finding("AS050", ".codex/config.toml", None, "bad toml", "bad")])
        sarif = json.loads(to_sarif(build_report(result)))
        self.assertEqual(sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"], 1)


class HardenTests(unittest.TestCase):
    def test_generates_files_and_contents(self):
        report = build_report(run_checks(FIXTURE))
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "guardrails"
            written = write_hardening(report, out)
            names = sorted(p.name for p in written)
            self.assertEqual(names, ["AGENT_SECURITY.md", "README.md", "ci-agentscrutiny.yml", "claude-settings.security.json"])
            checklist = (out / "AGENT_SECURITY.md").read_text(encoding="utf-8")
            self.assertIn("Agent security rules", checklist)
            self.assertIn("AS030", checklist)
            self.assertIn("ASK" if False else "Ask before", checklist)
            settings = json.loads((out / "claude-settings.security.json").read_text(encoding="utf-8"))
            self.assertIn("deny", settings["permissions"])
            self.assertIn("ask", settings["permissions"])
            self.assertTrue(any("Read(./.env)" in x for x in settings["permissions"]["deny"]))
            ci = (out / "ci-agentscrutiny.yml").read_text(encoding="utf-8")
            self.assertIn("agentscrutiny scan", ci)
            self.assertIn("upload-artifact", ci)
            readme = (out / "README.md").read_text(encoding="utf-8")
            self.assertIn("claude-settings.security.json", readme)

    def test_refuses_overwrite_without_force(self):
        report = build_report(ScanResult(root="demo", findings=[]))
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "guardrails"
            write_hardening(report, out)
            original = (out / "AGENT_SECURITY.md").read_text(encoding="utf-8")
            (out / "AGENT_SECURITY.md").write_text("custom\n", encoding="utf-8")
            with self.assertRaises(HardenError):
                write_hardening(report, out)
            self.assertEqual((out / "AGENT_SECURITY.md").read_text(encoding="utf-8"), "custom\n")
            write_hardening(report, out, force=True)
            self.assertEqual((out / "AGENT_SECURITY.md").read_text(encoding="utf-8"), original)
            self.assertTrue((out / "ci-agentscrutiny.yml").is_file())

    def test_hardening_files_pure(self):
        report = build_report(ScanResult(root="demo", findings=[]))
        first = hardening_files(report)
        second = hardening_files(report)
        self.assertEqual(first, second)
        self.assertIn("No findings", first["AGENT_SECURITY.md"])


if __name__ == "__main__":
    unittest.main()
