"""Bounded JSONL reading, strict validation, UTC normalization and deduplication."""

import hashlib
import ipaddress
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TextIO

from .models import Event

MAX_LINE_CHARACTERS = 65536


class InputError(ValueError):
    """Invalid input that prevents a complete analysis."""


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise InputError("JSON object contains a duplicate key")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise InputError("JSON cannot contain NaN or Infinity")


def parse_json(text: str) -> Any:
    """Parse strict JSON while normalizing parser errors for partial-input handling."""
    try:
        return json.loads(text, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
    except InputError:
        raise
    except (ValueError, RecursionError):
        raise InputError("invalid JSON") from None


@dataclass
class LoadedEvents:
    events: list[Event]
    records_read: int
    duplicate_records: int
    invalid_records: int
    diagnostics: list[dict[str, Any]]


def _text(value: Any, field: str, maximum: int = 256) -> str:
    if not isinstance(value, str) or not value.strip():
        raise InputError(f"{field} must be a nonempty string")
    result = value.strip()
    if len(result) > maximum or any(ord(c) < 32 or ord(c) == 127 for c in result):
        raise InputError(f"{field} is too long or contains control characters")
    try:
        result.encode("utf-8")
    except UnicodeError:
        raise InputError(f"{field} contains invalid Unicode") from None
    return result


def normalize(record: Any, source_line: int) -> tuple[Event, str]:
    """Return a normalized event and its content fingerprint, without raw fields."""
    if not isinstance(record, dict):
        raise InputError("record must be a JSON object")
    raw_time = _text(record.get("timestamp"), "timestamp", 64)
    try:
        timestamp = datetime.fromisoformat(raw_time.replace("Z", "+00:00"))
        if timestamp.utcoffset() is None:
            raise ValueError
        timestamp = timestamp.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise InputError("timestamp must be ISO 8601 with an explicit UTC offset") from None
    user = _text(record.get("user"), "user")
    source_ip = _text(record.get("source_ip"), "source_ip", 64)
    try:
        if "%" in source_ip:
            raise ValueError
        source_ip = str(ipaddress.ip_address(source_ip))
    except ValueError:
        raise InputError("source_ip must be an IPv4 or IPv6 address without a zone ID") from None
    provider = _text(record.get("provider", "generic"), "provider", 64)
    outcome = record.get("outcome")
    if "event_code" in record:
        code = record["event_code"]
        if type(code) is not int or code not in {4624, 4625}:
            raise InputError("event_code must be Windows Security event 4624 or 4625")
        mapped = "success" if code == 4624 else "failure"
        if outcome is not None and outcome != mapped:
            raise InputError("outcome conflicts with event_code")
        outcome = mapped
    if outcome not in ("success", "failure"):
        raise InputError("outcome must be success or failure")
    identity = [timestamp.isoformat(), user, source_ip, outcome, provider]
    fingerprint = hashlib.sha256(json.dumps(identity, ensure_ascii=False).encode()).hexdigest()
    event_id = (
        _text(record["event_id"], "event_id", 128)
        if "event_id" in record
        else "derived:" + fingerprint[:24]
    )
    return Event(timestamp, user, source_ip, outcome, provider, event_id, source_line), fingerprint


def read_stream(stream: TextIO, *, skip_invalid: bool = False, max_records: int = 100000) -> LoadedEvents:
    """Read at most max_records nonblank records. Errors never contain raw log data."""
    if type(max_records) is not int or max_records < 1:
        raise ValueError("max_records must be a positive integer")
    events: list[Event] = []
    seen: dict[tuple[str, str], str] = {}
    records_read = duplicates = invalid = line_number = 0
    diagnostics: list[dict[str, Any]] = []
    while True:
        line = stream.readline(MAX_LINE_CHARACTERS + 1)
        if not line:
            break
        line_number += 1
        if len(line) > MAX_LINE_CHARACTERS:
            raise InputError(f"line {line_number}: line exceeds {MAX_LINE_CHARACTERS} characters")
        if not line.strip():
            continue
        records_read += 1
        if records_read > max_records:
            raise InputError(f"input exceeds the {max_records} record limit")
        try:
            record = parse_json(line)
            event, fingerprint = normalize(record, line_number)
            key = (event.provider, event.event_id)
            if key in seen:
                if seen[key] != fingerprint:
                    raise InputError("event_id was reused for a different event within the same provider")
                duplicates += 1
                continue
            seen[key] = fingerprint
            events.append(event)
        except InputError as exc:
            invalid += 1
            if not skip_invalid:
                raise InputError(f"line {line_number}: {exc}") from None
            if len(diagnostics) < 20:
                diagnostics.append({"line": line_number, "error": str(exc)})
    # Failures precede successes at equal timestamps, independent of source order.
    events.sort(key=lambda e: (e.timestamp, e.outcome == "success", e.provider, e.user, e.source_ip, e.event_id))
    return LoadedEvents(events, records_read, duplicates, invalid, diagnostics)


def load_events(path: Path, **kwargs: Any) -> LoadedEvents:
    try:
        with path.open("r", encoding="utf-8-sig") as stream:
            return read_stream(stream, **kwargs)
    except UnicodeError:
        raise InputError("input must be valid UTF-8") from None
