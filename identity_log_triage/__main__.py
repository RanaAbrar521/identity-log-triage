"""Command-line entry point. Exit 0: success, 1: findings, 2: incomplete/error."""

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

from . import __version__
from .detect import detect
from .models import Config
from .normalize import InputError, load_events, parse_json
from .report import build_report, markdown_report


def _positive(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a positive integer") from None
    if number < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def _atomic_write(path: Path, content: str) -> None:
    """Replace one output atomically; temporary files are private on POSIX."""
    name = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as stream:
            name = stream.name
            stream.write(content)
        os.replace(name, path)
    finally:
        if name and os.path.exists(name):
            os.unlink(name)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Analyze saved identity JSONL logs using explainable rules. No network access or remediation.")
    parser.add_argument("input", type=Path, help="UTF-8 JSONL event file")
    parser.add_argument("--config", type=Path, help="JSON object overriding documented thresholds")
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    parser.add_argument("--output", type=Path, help="write a report atomically instead of stdout")
    parser.add_argument("--skip-invalid", action="store_true", help="report valid records but exit 2 if any records were rejected")
    parser.add_argument("--max-records", type=_positive, default=100000, help="maximum nonblank records, default 100000")
    parser.add_argument("--fail-on", choices=("none", "medium", "high"), default="high", help="exit 1 at or above this finding severity (default high)")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)
    try:
        if args.output and (args.output.resolve() == args.input.resolve() or (args.config and args.output.resolve() == args.config.resolve())):
            raise InputError("output must not overwrite input or configuration")
        config = Config.from_dict(parse_json(args.config.read_text(encoding="utf-8"))) if args.config else Config()
        loaded = load_events(args.input, skip_invalid=args.skip_invalid, max_records=args.max_records)
        findings = detect(loaded.events, config)
        report = build_report(loaded, findings, config, args.input.name)
        content = json.dumps(report, indent=2, ensure_ascii=False) + "\n" if args.format == "json" else markdown_report(report)
        if args.output:
            _atomic_write(args.output, content)
        else:
            sys.stdout.write(content)
        if loaded.invalid_records:
            return 2
        severity = {"medium": 1, "high": 2}
        return int(args.fail_on != "none" and any(severity[f.severity] >= severity[args.fail_on] for f in findings))
    except (OSError, ValueError, RecursionError) as exc:
        # Validation messages exclude raw records. OS errors can include the supplied path.
        sys.stderr.write(f"identity-log-triage: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
