# Identity Log Triage

Offline identity-event analysis with findings that explain what happened, why a rule fired, and which input records support it.

This project turns saved login events into a small investigation report. It detects repeated failures against one account, failures across several accounts from one source, and a successful login after a sequence of failures. It reads local JSONL files and produces JSON or Markdown. No credentials, cloud account, database or third-party Python runtime packages are required.

[Quick start](#quick-start) · [Input contract](docs/input-contract.md) · [Detection design](docs/detection-design.md) · [Sample report](docs/sample-report.md)

## Why this exists

An investigator reviewing exported login records needs to understand the sequence, not just count failures. A burst of bad passwords may be a stale service credential. A login that succeeds after those failures deserves a different question. Shared VPN or proxy addresses can also make unrelated users look connected.

The tool preserves these distinctions. Each finding includes its rule, severity, time window, account or source, supporting event IDs and original input line numbers. The thresholds are explicit and configurable.

## Quick start

Use Python 3.11 or newer from the repository root:

```sh
git clone https://github.com/RanaAbrar521/identity-log-triage.git
cd identity-log-triage
python -m identity_log_triage examples/events.jsonl --format markdown --fail-on none
python -m unittest discover -s tests -v
```

On systems where Python is named `python3`, use that command. On Windows, `py` also works. Running from the repository does not require a virtual environment or installation because the runtime uses only the standard library.

The included sample contains 12 invented events and produces three findings: one repeated-failure finding, one success-after-failures finding, and one cross-account failure finding. See the [generated report](docs/sample-report.md). This is a functional demonstration, not a measurement of attack detection accuracy.

For an installed command, installation is optional:

```sh
python -m venv .venv
# Activate the environment using your shell's normal command.
python -m pip install .
identity-log-triage examples/events.jsonl --fail-on none
```

Installation may download the setuptools build dependency. The analysis command itself makes no network requests.

## Analyze an export

Convert your saved login events to the documented [JSONL input contract](docs/input-contract.md), then run:

```sh
python -m identity_log_triage private-data/logins.jsonl --config examples/config.json --output reports/triage.json
python -m identity_log_triage private-data/logins.jsonl --format markdown --output reports/triage.md
```

Create the `reports` directory first. An existing output report is atomically replaced; the command rejects an output path that resolves to the input or configuration file. Reports include account names and IP addresses, so handle them like the source logs. The `private-data/` and `reports/` directories are ignored by Git.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Analysis completed and no finding reached the selected failure severity |
| `1` | Analysis completed and a finding reached `--fail-on` severity |
| `2` | Input, configuration or output error, or incomplete analysis after `--skip-invalid` |

The default is `--fail-on high`. Use `--fail-on medium` to fail on any finding or `--fail-on none` when generating a report interactively. The last option never suppresses input errors. A nonzero finding exit code still writes the report.

JSON and Markdown reports now show the observed UTC time range, login outcome counts, and per-provider time ranges and counts, using accepted events after deduplication. An empty input has no observed range and is explicitly flagged in Markdown. These observations do not establish that logging was continuous or complete. See the [report contract](docs/input-contract.md#report-coverage).

Invalid input stops analysis by default. With `--skip-invalid`, valid records are analyzed, the report is marked incomplete, and the exit code remains `2`. Line-size and record-limit violations always stop the run.

## Rules

| Rule | Pattern | Default window / threshold | Severity |
| --- | --- | --- | --- |
| `ILT-001` | Failed logins to one account from one IP within a provider | 5 failures / 5 minutes | Medium |
| `ILT-002` | Failed logins to distinct accounts from one IP within a provider | 5 accounts / 5 minutes | High |
| `ILT-003` | Successful login after account failures, including from different IPs | 3 preceding failures / 15 minutes | High |

These thresholds and severities are engineering defaults, not a trained model or a vendor recommendation. A rule crossing is a reason to investigate. It is not proof that an attacker obtained access.

## Design choices

- Timestamps must have an explicit time zone and are normalized to UTC.
- Events are sorted before detection. At an identical timestamp, failures are processed before successes. Coarse timestamp resolution can therefore affect the correlation.
- Duplicate event IDs are scoped to their provider. Reusing an ID with different content is an input error. If no ID is supplied, exact normalized duplicates are removed.
- Windows include events exactly at the starting boundary. Repeated-failure and cross-account findings fire on threshold crossings, avoiding one alert per event while a threshold stays exceeded.
- A successful login closes its account's correlation sequence, including sequences below threshold.
- Evidence is bounded in reports, while total evidence counts are retained. The trigger event is always kept.
- Only selected normalized fields enter the report. Extra input fields, such as access tokens, are discarded. User and IP fields remain visible.

See [detection design](docs/detection-design.md) for the pipeline, complexity and failure cases.

## Validation and scope

The repository includes automated tests covering time-zone equivalence, exact window boundaries, reordered events, duplicates, identifier conflicts, invalid input, provider isolation, evidence truncation, output handling and Markdown escaping. The initial 48 tests passed locally on Python 3.12. Coverage regressions additionally check empty inputs, partial input, duplicate records, provider isolation, and the reproducible sample report. The GitHub Actions workflow is configured for Python 3.11, 3.12 and 3.13; its live results are available in the repository's Actions tab after publication.

No detection-rate, false-positive-rate or production-readiness claim is made. The fixtures are synthetic and no customer, employer or organizational logs are included.

### Limits

- Input is normalized JSONL, not native EVTX, CSV, syslog or a direct identity-provider connection. `event_code` can map Windows 4624/4625 outcomes after you export and map the other fields.
- Account names and provider names are case-sensitive. Normalize aliases consistently in your export pipeline.
- A shared source IP can create false positives. Distributed attempts and attempts below thresholds can be missed.
- Missing successes, failures or incorrect clocks change the sequence. The tool cannot establish that the input covers all activity.
- This is an in-memory batch analyzer. The default maximum is 100,000 nonblank input records and 65,536 characters per line.
- It does not enrich IP addresses, verify MFA, disable accounts, terminate sessions or open tickets.
- Removing duplicates without stable event IDs can collapse distinct events with identical timestamps and fields. Supply provider event IDs when available.

## Development

```sh
python -m unittest discover -s tests -v
python -m identity_log_triage examples/events.jsonl --format markdown --fail-on none --output docs/sample-report.md
```

New rules should include a boundary case, a benign counterexample, and traceable evidence. See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## Author and provenance

Muhammad Ibrar · [GitHub](https://github.com/RanaAbrar521) · [Google Scholar](https://scholar.google.com/citations?user=0T4rB38AAAAJ)

This is an independent portfolio project. The initial implementation and documentation were developed with AI assistance. The tests and sample are executable review material; they are not evidence of operational deployment. [PROVENANCE.md](PROVENANCE.md) records data origins and external references.

Licensed under [MIT](LICENSE).
