import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def cli(*arguments):
    return subprocess.run([sys.executable, "-m", "identity_log_triage", *map(str, arguments)], cwd=ROOT, capture_output=True, text=True, check=False)


class CLITests(unittest.TestCase):
    def test_sample_produces_three_findings_and_high_severity_exit(self):
        result = cli("examples/events.jsonl")
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["summary"], {"records_read": 12, "events_analyzed": 12, "duplicates_removed": 0, "invalid_records": 0, "findings": 3, "high": 2, "medium": 1})
        self.assertTrue(report["complete"])

    def test_documented_configuration_and_markdown(self):
        result = cli("examples/events.jsonl", "--config", "examples/config.json", "--format", "markdown", "--fail-on", "none")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ILT-003", result.stdout)
        self.assertIn("Input line", result.stdout)

    def test_missing_input_is_error_not_clean_report(self):
        result = cli("no-such-input.jsonl")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")

    def test_invalid_input_does_not_create_output(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "input.jsonl"
            output = Path(directory) / "report.json"
            source.write_text("malformed", encoding="utf-8")
            result = cli(source, "--output", output)
            self.assertEqual(result.returncode, 2)
            self.assertFalse(output.exists())

    def test_skip_invalid_produces_incomplete_report_and_exit_two(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "input.jsonl"
            source.write_text("bad\n" + (ROOT / "examples/events.jsonl").read_text(), encoding="utf-8")
            result = cli(source, "--skip-invalid", "--fail-on", "none")
            self.assertEqual(result.returncode, 2)
            self.assertFalse(json.loads(result.stdout)["complete"])

    def test_output_written_without_stdout(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "report.json"
            result = cli("examples/events.jsonl", "--output", output, "--fail-on", "none")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "")
            self.assertEqual(json.loads(output.read_text())["summary"]["findings"], 3)

    def test_input_cannot_be_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "events.jsonl"
            source.write_text("original", encoding="utf-8")
            result = cli(source, "--output", source)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(source.read_text(), "original")

    def test_invalid_configuration_and_limits_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            for value in ('{"failure_threshold":0}', '{"failure_threshold":5,"failure_threshold":6}', '{"failure_threshold":NaN}'):
                config.write_text(value, encoding="utf-8")
                self.assertEqual(cli("examples/events.jsonl", "--config", config).returncode, 2)
        self.assertEqual(cli("examples/events.jsonl", "--max-records", "0").returncode, 2)
        self.assertEqual(cli("examples/events.jsonl", "--max-records", "1").returncode, 2)

    def test_markdown_escapes_untrusted_identity_markup(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "events.jsonl"
            records = []
            for n in range(5):
                records.append({"timestamp": f"2026-01-01T00:00:0{n}Z", "user": "<script>|[click](https://example.test)", "source_ip": "192.0.2.1", "outcome": "failure"})
            source.write_text("\n".join(json.dumps(r) for r in records), encoding="utf-8")
            result = cli(source, "--format", "markdown", "--fail-on", "none")
            self.assertNotIn("<script>", result.stdout)
            self.assertIn("&lt;script&gt;", result.stdout)
            self.assertIn("\\|", result.stdout)
            self.assertIn("\\[click\\]", result.stdout)
