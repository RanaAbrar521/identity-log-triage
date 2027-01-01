"""Regression tests for observed coverage, using synthetic records only."""

import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from identity_log_triage.coverage import observed_coverage
from identity_log_triage.detect import detect
from identity_log_triage.models import Config
from identity_log_triage.normalize import read_stream
from identity_log_triage.report import build_report, markdown_report


ROOT = Path(__file__).resolve().parents[1]


def record(**changes):
    return {
        "timestamp": "2026-01-01T10:00:00Z",
        "user": "demo@example.test",
        "source_ip": "192.0.2.10",
        "outcome": "failure",
        "provider": "demo",
        **changes,
    }


def load(*records, **kwargs):
    return read_stream(io.StringIO("\n".join(json.dumps(r) for r in records)), **kwargs)


def report(loaded):
    config = Config()
    return build_report(loaded, detect(loaded.events, config), config, "demo.jsonl")


class CoverageTests(unittest.TestCase):
    def test_provider_windows_and_utc_order_independent(self):
        loaded = load(
            record(provider="z", timestamp="2026-01-01T12:00:00Z", outcome="success"),
            record(provider="a", timestamp="2026-01-01T06:00:00-05:00"),
            record(provider="z", timestamp="2026-01-01T09:00:00Z"),
        )
        expected = {
            "first_seen": "2026-01-01T09:00:00Z",
            "last_seen": "2026-01-01T12:00:00Z",
            "successes": 1,
            "failures": 2,
            "providers": [
                {"provider": "a", "first_seen": "2026-01-01T11:00:00Z",
                 "last_seen": "2026-01-01T11:00:00Z", "successes": 0, "failures": 1},
                {"provider": "z", "first_seen": "2026-01-01T09:00:00Z",
                 "last_seen": "2026-01-01T12:00:00Z", "successes": 1, "failures": 1},
            ],
        }
        self.assertEqual(observed_coverage(loaded.events), expected)
        self.assertEqual(observed_coverage(list(reversed(loaded.events))), expected)

    def test_duplicates_and_invalid_records_are_not_counted(self):
        loaded = load(record(), record(), record(outcome="success"),
                      {"token": "never-retain-this"}, skip_invalid=True)
        result = report(loaded)
        self.assertFalse(result["complete"])
        self.assertEqual(result["summary"]["duplicates_removed"], 1)
        self.assertEqual(result["summary"]["invalid_records"], 1)
        coverage = result["observed_coverage"]
        self.assertEqual((coverage["successes"], coverage["failures"]), (1, 1))
        self.assertNotIn("never-retain-this", json.dumps(result))
        self.assertEqual(result["schema_version"], "1.1")

    def test_empty_and_all_invalid_have_no_observed_range(self):
        for loaded in (load(), load({}, skip_invalid=True)):
            with self.subTest(invalid=loaded.invalid_records):
                result = report(loaded)
                self.assertEqual(result["observed_coverage"], {
                    "first_seen": None, "last_seen": None,
                    "successes": 0, "failures": 0, "providers": [],
                })
                self.assertIn("No accepted events:", markdown_report(result))
                self.assertEqual(result["complete"], loaded.invalid_records == 0)

    def test_markdown_escapes_provider_cells(self):
        result = report(load(record(provider="<demo>|[x]")))
        text = markdown_report(result)
        self.assertIn(r"&lt;demo&gt;\|\[x\]", text)
        self.assertNotIn("<demo>", text)
        self.assertIn("do not establish complete log collection", text)

    def test_cli_empty_keeps_exit_contract(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "empty.jsonl"
            path.write_text("\n", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-m", "identity_log_triage", str(path)],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIsNone(json.loads(result.stdout)["observed_coverage"]["first_seen"])

    def test_documented_sample_is_reproducible(self):
        result = subprocess.run(
            [sys.executable, "-m", "identity_log_triage", "examples/events.jsonl",
             "--format", "markdown", "--fail-on", "none"],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, (ROOT / "docs/sample-report.md").read_text(encoding="utf-8"))
