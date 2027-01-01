"""Summarize the observed extent of accepted identity events, not log completeness."""

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from .models import Event


@dataclass
class _Observed:
    first: datetime
    last: datetime
    successes: int = 0
    failures: int = 0

    def add(self, event: Event) -> None:
        self.first = min(self.first, event.timestamp)
        self.last = max(self.last, event.timestamp)
        self.successes += int(event.outcome == "success")
        self.failures += int(event.outcome == "failure")

    def as_dict(self) -> dict[str, Any]:
        return {
            "first_seen": self.first.isoformat().replace("+00:00", "Z"),
            "last_seen": self.last.isoformat().replace("+00:00", "Z"),
            "successes": self.successes,
            "failures": self.failures,
        }


def observed_coverage(events: list[Event]) -> dict[str, Any]:
    """Count normalized, deduplicated events; input order is immaterial."""
    total = None
    providers: dict[str, _Observed] = {}
    for event in events:
        if total is None:
            total = _Observed(event.timestamp, event.timestamp)
        total.add(event)
        if event.provider not in providers:
            providers[event.provider] = _Observed(event.timestamp, event.timestamp)
        providers[event.provider].add(event)
    result = total.as_dict() if total is not None else {
        "first_seen": None, "last_seen": None, "successes": 0, "failures": 0,
    }
    result["providers"] = [
        {"provider": name, **providers[name].as_dict()} for name in sorted(providers)
    ]
    return result
