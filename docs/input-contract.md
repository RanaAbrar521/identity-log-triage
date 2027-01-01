# Input contract

Input is UTF-8 JSON Lines: one object per nonblank line. UTF-8 byte-order marks are accepted at the start of a file. JSON arrays, concatenated objects on one line and duplicate JSON keys are rejected.

```json
{"timestamp":"2026-01-15T10:00:00Z","user":"alex@example.test","source_ip":"192.0.2.10","outcome":"failure","provider":"demo","event_id":"login-001"}
```

| Field | Requirement | Behavior |
| --- | --- | --- |
| `timestamp` | Required ISO 8601 string with explicit UTC offset | Converted to UTC; time-zone-naive values are rejected |
| `user` | Required nonempty string, at most 256 characters | Surrounding whitespace trimmed; case preserved |
| `source_ip` | Required IPv4 or IPv6 string | Normalized with Python's `ipaddress`; hostnames and scoped IPv6 addresses rejected |
| `outcome` | `success` or `failure` | Required unless `event_code` is supplied |
| `provider` | Optional nonempty string, at most 64 characters | Defaults to `generic`; separates identity and event-ID namespaces |
| `event_id` | Optional nonempty string, at most 128 characters | Stable source-event ID; scoped to provider |
| `event_code` | Optional integer `4624` or `4625` | Maps Windows successful/failed logon outcomes; must agree with `outcome` if both exist |

Control characters in text fields are rejected. Extra fields are discarded and never copied into evidence. An event can still contain sensitive account names or addresses; review reports before sharing them.

## Deduplication

With an `event_id`, records with the same provider and ID are duplicates only if all normalized event fields match. A different event reusing that ID is an error. Different providers may reuse the same ID.

Without an ID, a derived identifier is based on the normalized timestamp, account, source IP, outcome and provider. Exact normalized duplicates collapse to one event. This can collapse separate attempts recorded with coarse timestamps. Export a stable event ID when the provider offers one.

If events from multiple hosts have overlapping record IDs, make the ID globally unique within your chosen provider, for example `host-a:record-123`. Provider identity should remain stable for accounts you want to correlate.

## Windows exports

This program does not open native EVTX files and does not assume a universal Windows JSON export format. Map your export into the contract, including the account and source IP. You may supply `event_code` instead of `outcome`:

```json
{"timestamp":"2026-01-15T10:00:00Z","user":"EXAMPLE\\alex","source_ip":"192.0.2.10","provider":"windows-domain-demo","event_id":"host-a:12345","event_code":4625}
```

Windows events without a meaningful source address or account must be handled in your export process, not converted to an invented source. This release does not distinguish Windows logon types.

## Error handling

Strict mode stops at the first invalid record and writes no new report. `--skip-invalid` keeps valid records, records up to 20 diagnostics, and marks coverage incomplete. It returns exit code `2` even if `--fail-on none` is set. Oversized lines or excessive input always stop, because continuing would defeat the resource limits.

An empty input is accepted and produces zero events and findings. This establishes only that there was nothing to analyze.

## Report coverage

JSON report schema `1.1` adds an `observed_coverage` object; existing summary, findings and diagnostic fields are unchanged. It contains `first_seen` and `last_seen` UTC timestamps (both null when no events are accepted), integer `successes` and `failures`, and a `providers` array sorted by provider name. Each provider row contains its name, first and last observed timestamps, and outcome counts. An empty array means no provider was observed. Totals and provider rows count normalized records after deduplication, excluding skipped invalid records; they do not count findings.

Markdown presents the same observations and explicitly warns when no events were accepted. The existing `complete` flag and exit codes are unchanged: a syntactically valid empty input can still return 0, and skipped invalid records still return 2. Neither the flag nor the earliest/latest observed timestamps prove that the underlying export contains every event, that there are no gaps, or that clocks are accurate. Compare the observations with your expected source and collection interval before interpreting findings.
