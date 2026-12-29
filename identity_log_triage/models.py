"""Typed data contracts used by normalization, detection and reporting."""

from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any


@dataclass(frozen=True)
class Event:
    timestamp: datetime
    user: str
    source_ip: str
    outcome: str
    provider: str
    event_id: str
    source_line: int

    def as_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["timestamp"] = self.timestamp.isoformat().replace("+00:00", "Z")
        return data


@dataclass(frozen=True)
class Config:
    failure_window_seconds: int = 300
    failure_threshold: int = 5
    spray_window_seconds: int = 300
    spray_user_threshold: int = 5
    success_window_seconds: int = 900
    success_failure_threshold: int = 3
    evidence_limit: int = 20

    @classmethod
    def from_dict(cls, data: Any) -> "Config":
        if not isinstance(data, dict):
            raise ValueError("configuration must be a JSON object")
        fields = cls.__dataclass_fields__
        unknown = set(data) - set(fields)
        if unknown:
            raise ValueError("unknown configuration key: " + sorted(unknown)[0])
        for name, value in data.items():
            if type(value) is not int:
                raise ValueError(f"{name} must be an integer")
            minimum = 2 if name in {"failure_threshold", "spray_user_threshold"} else 1
            maximum = 100 if name == "evidence_limit" else 86400
            if not minimum <= value <= maximum:
                raise ValueError(f"{name} must be between {minimum} and {maximum}")
        return cls(**data)


@dataclass(frozen=True)
class Finding:
    finding_id: str
    rule_id: str
    title: str
    severity: str
    subject: str
    explanation: str
    recommendation: str
    first_seen: str
    last_seen: str
    evidence_count: int
    evidence: list[dict[str, Any]]
    evidence_truncated: bool

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)
