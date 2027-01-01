# Identity log triage

Input: events.jsonl

Analysis complete: yes.

| Measure | Count |
| --- | ---: |
| records read | 12 |
| events analyzed | 12 |
| duplicates removed | 0 |
| invalid records | 0 |
| findings | 3 |
| high | 2 |
| medium | 1 |

Findings identify patterns for investigation. They do not establish account compromise. Missing events and shared addresses can change the result.

## Observed event coverage

Counts and time ranges describe accepted, deduplicated events only; they do not establish complete log collection.

Successful logins: 2  
Failed logins: 10

Observed range (UTC): 2026-01-15T10:00:00Z to 2026-01-15T12:00:00Z

| Provider | First seen (UTC) | Last seen (UTC) | Successes | Failures |
| --- | --- | --- | ---: | ---: |
| demo | 2026-01-15T10:00:00Z | 2026-01-15T11:01:20Z | 1 | 10 |
| windows-demo | 2026-01-15T12:00:00Z | 2026-01-15T12:00:00Z | 1 | 0 |

## Findings

### ILT-001: Repeated login failures

Severity: medium  
Subject: demo/alex@example.test@192.0.2.10  
Window: 2026-01-15T10:00:00Z to 2026-01-15T10:04:00Z

5 failures from one source to one account within 300 seconds.

Check for mistyped passwords, stale service credentials or unauthorized login attempts.

Evidence: 5 of 5 events shown.

| Time (UTC) | Account | Source | Outcome | Input line | Event ID |
| --- | --- | --- | --- | ---: | --- |
| 2026-01-15T10:00:00Z | alex@example.test | 192.0.2.10 | failure | 1 | demo-001 |
| 2026-01-15T10:01:00Z | alex@example.test | 192.0.2.10 | failure | 2 | demo-002 |
| 2026-01-15T10:02:00Z | alex@example.test | 192.0.2.10 | failure | 3 | demo-003 |
| 2026-01-15T10:03:00Z | alex@example.test | 192.0.2.10 | failure | 4 | demo-004 |
| 2026-01-15T10:04:00Z | alex@example.test | 192.0.2.10 | failure | 5 | demo-005 |

### ILT-003: Successful login after repeated failures

Severity: high  
Subject: demo/alex@example.test  
Window: 2026-01-15T10:00:00Z to 2026-01-15T10:04:30Z

A success followed 5 failures for this account within 900 seconds. The source may differ from the failure sources.

Confirm the activity with the account owner and review MFA, session and endpoint evidence before containment.

Evidence: 6 of 6 events shown.

| Time (UTC) | Account | Source | Outcome | Input line | Event ID |
| --- | --- | --- | --- | ---: | --- |
| 2026-01-15T10:00:00Z | alex@example.test | 192.0.2.10 | failure | 1 | demo-001 |
| 2026-01-15T10:01:00Z | alex@example.test | 192.0.2.10 | failure | 2 | demo-002 |
| 2026-01-15T10:02:00Z | alex@example.test | 192.0.2.10 | failure | 3 | demo-003 |
| 2026-01-15T10:03:00Z | alex@example.test | 192.0.2.10 | failure | 4 | demo-004 |
| 2026-01-15T10:04:00Z | alex@example.test | 192.0.2.10 | failure | 5 | demo-005 |
| 2026-01-15T10:04:30Z | alex@example.test | 198.51.100.20 | success | 6 | demo-006 |

### ILT-002: Failures across multiple accounts from one source

Severity: high  
Subject: demo/203.0.113.7  
Window: 2026-01-15T11:00:00Z to 2026-01-15T11:01:20Z

Failures targeted 5 distinct accounts within 300 seconds. This can match a password spray pattern or shared-network activity.

Review whether this address is a shared proxy, VPN gateway or authorized test, and inspect affected accounts.

Evidence: 5 of 5 events shown.

| Time (UTC) | Account | Source | Outcome | Input line | Event ID |
| --- | --- | --- | --- | ---: | --- |
| 2026-01-15T11:00:00Z | casey@example.test | 203.0.113.7 | failure | 7 | demo-007 |
| 2026-01-15T11:00:20Z | drew@example.test | 203.0.113.7 | failure | 8 | demo-008 |
| 2026-01-15T11:00:40Z | emery@example.test | 203.0.113.7 | failure | 9 | demo-009 |
| 2026-01-15T11:01:00Z | frankie@example.test | 203.0.113.7 | failure | 10 | demo-010 |
| 2026-01-15T11:01:20Z | gray@example.test | 203.0.113.7 | failure | 11 | demo-011 |

## Configuration

| Setting | Value |
| --- | ---: |
| failure\_window\_seconds | 300 |
| failure\_threshold | 5 |
| spray\_window\_seconds | 300 |
| spray\_user\_threshold | 5 |
| success\_window\_seconds | 900 |
| success\_failure\_threshold | 3 |
| evidence\_limit | 20 |
