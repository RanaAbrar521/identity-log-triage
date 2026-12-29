"""Deterministic sliding-window rules over normalized identity events."""

import hashlib
import json
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta
from typing import Deque

from .models import Config, Event, Finding


def _prune(window: Deque[Event], now: datetime, seconds: int) -> None:
    duration = timedelta(seconds=seconds)
    while window and now - window[0].timestamp > duration:
        window.popleft()


def _finding(rule_id: str, title: str, severity: str, subject: str, explanation: str,
             recommendation: str, events: list[Event], limit: int) -> Finding:
    # Use structured identity fields, not the human-readable subject, whose slash
    # separators can also appear in provider or account names. Line positions do
    # not affect a finding's identity when a source file is reordered.
    identity = {"rule_id": rule_id, "events": [{key: value for key, value in e.as_dict().items() if key != "source_line"} for e in events]}
    digest = hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:16]
    # Keep both the start and the trigger when long windows are truncated.
    if len(events) <= limit:
        evidence = events
    elif limit == 1:
        evidence = events[-1:]
    else:
        evidence = events[:limit - 1] + events[-1:]
    return Finding(
        "ilt-" + digest, rule_id, title, severity, subject, explanation, recommendation,
        events[0].as_dict()["timestamp"], events[-1].as_dict()["timestamp"], len(events),
        [e.as_dict() for e in evidence], len(events) > limit,
    )


def detect(events: list[Event], config: Config) -> list[Finding]:
    """Emit on a threshold crossing, and once per qualifying failure/success sequence.

    Input is copied and sorted so callers are not required to use the JSONL loader.
    Windows include events exactly on their starting boundary. No action is taken.
    """
    failures: dict[tuple[str, str, str], Deque[Event]] = defaultdict(deque)
    sources: dict[tuple[str, str], Deque[Event]] = defaultdict(deque)
    source_users: dict[tuple[str, str], Counter[str]] = defaultdict(Counter)
    accounts: dict[tuple[str, str], Deque[Event]] = defaultdict(deque)
    findings: list[Finding] = []
    ordered = sorted(events, key=lambda e: (e.timestamp, e.outcome == "success", e.provider, e.user, e.source_ip, e.event_id))
    for event in ordered:
        account = accounts[(event.provider, event.user)]
        _prune(account, event.timestamp, config.success_window_seconds)
        if event.outcome == "success":
            if len(account) >= config.success_failure_threshold:
                evidence = list(account) + [event]
                findings.append(_finding(
                    "ILT-003", "Successful login after repeated failures", "high",
                    f"{event.provider}/{event.user}",
                    f"A success followed {len(account)} failures for this account within {config.success_window_seconds} seconds. The source may differ from the failure sources.",
                    "Confirm the activity with the account owner and review MFA, session and endpoint evidence before containment.",
                    evidence, config.evidence_limit,
                ))
            # A success closes this sequence, even if it was below the threshold.
            account.clear()
            continue
        account.append(event)
        failure = failures[(event.provider, event.user, event.source_ip)]
        _prune(failure, event.timestamp, config.failure_window_seconds)
        before_failures = len(failure)
        failure.append(event)
        if before_failures < config.failure_threshold <= len(failure):
            findings.append(_finding(
                "ILT-001", "Repeated login failures", "medium",
                f"{event.provider}/{event.user}@{event.source_ip}",
                f"{len(failure)} failures from one source to one account within {config.failure_window_seconds} seconds.",
                "Check for mistyped passwords, stale service credentials or unauthorized login attempts.",
                list(failure), config.evidence_limit,
            ))
        source_key = (event.provider, event.source_ip)
        source = sources[source_key]
        counts = source_users[source_key]
        duration = timedelta(seconds=config.spray_window_seconds)
        while source and event.timestamp - source[0].timestamp > duration:
            old = source.popleft()
            counts[old.user] -= 1
            if counts[old.user] == 0:
                del counts[old.user]
        before_users = len(counts)
        source.append(event)
        counts[event.user] += 1
        users = len(counts)
        if before_users < config.spray_user_threshold <= users:
            findings.append(_finding(
                "ILT-002", "Failures across multiple accounts from one source", "high",
                f"{event.provider}/{event.source_ip}",
                f"Failures targeted {users} distinct accounts within {config.spray_window_seconds} seconds. This can match a password spray pattern or shared-network activity.",
                "Review whether this address is a shared proxy, VPN gateway or authorized test, and inspect affected accounts.",
                list(source), config.evidence_limit,
            ))
    return findings
