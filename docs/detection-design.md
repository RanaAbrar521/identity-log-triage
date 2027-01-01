# Detection design

## Pipeline

```mermaid
flowchart TD
    A[Local JSONL] --> B[Validate and normalize]
    B --> C[Deduplicate and sort]
    B --> X[Reject or mark incomplete]
    C --> D[Account and source windows]
    D --> E[Failure threshold rules]
    D --> F[Success correlation]
    E --> G[Evidence and explanations]
    F --> G
    G --> H[JSON or Markdown report]
```

All processing is local. The command neither contacts an identity provider nor performs remediation.

## Windows and episodes

For a record at time `t` and a configured duration `w`, the window includes `[t-w, t]`. Events at exactly the boundary remain eligible.

`ILT-001` maintains a window for each provider, account and source IP. `ILT-002` maintains a window for each provider and source IP, plus per-account occurrence counters. Each emits when its count crosses from below its threshold to at least that threshold. As a result, a continuous stream above threshold creates one finding. Once enough old events expire and the count drops below threshold, a later crossing creates another.

`ILT-003` maintains preceding failures per provider and account, across IP addresses. A success with enough preceding failures creates a finding including that success. Every success closes its current sequence so that repeated successes do not reuse old failures.

A success does not clear the separate failure or spray windows. A mixed sequence can therefore yield both a correlation finding and a later threshold crossing. Findings are not distinct incidents and their counts must not be summed as a count of attackers.

## Ordering

Events sort by UTC timestamp, with failures before successes at equal timestamps, then provider, account, normalized address and event ID. This makes detection independent of input file order. If source timestamps are coarse, a failure and success at the same instant cannot establish actual order; the policy is explicit so analysts can inspect that ambiguity.

Original line numbers remain attached to the evidence. Moving lines in a file changes those references but not the normalized event IDs or rule decisions.

## Observed coverage

The report aggregates accepted events once, maintaining overall and per-provider earliest/latest timestamps and success/failure counts. Provider rows sort by name; the aggregation is independent of event ordering and adds O(n + p log p) time and O(p) working state for p observed providers. It never infers missing intervals or actual collection completeness. Existing findings and rule decisions are unchanged.

## Resource handling

The loader bounds each line and the number of nonblank records. Sorting uses `O(n log n)` time. Per-record window maintenance is amortized `O(n)` across the three rule families. Source-account counters avoid scanning every prior failure just to count distinct accounts. Constructing a finding also visits its contributing window to produce a stable ID; reported evidence is capped by configuration. Memory is `O(n)` for accepted events and state, plus emitted findings.

This is a batch tool, so it does not claim constant memory or real-time throughput. Increase `--max-records` only with enough memory and an understanding of the report size.

## Failure cases to investigate

| Situation | Consequence |
| --- | --- |
| A shared VPN or proxy connects many users | Cross-account source pattern can be benign |
| A service still uses an old password | Repeated failures can be operational noise |
| A person succeeds after correcting a password | Success correlation can be benign |
| Attacker rotates IPs for every account | Source-based rules may miss the pattern |
| Events are missing or arrive from misaligned clocks | Correlations may be incomplete or incorrect |
| Account aliases differ across log sources | The tool treats them as different accounts |
| Identical records have no source event IDs | Deduplication can reduce the observed attempt count |

Thresholds should be calibrated on authorized, representative data before operational use. This repository has no such production dataset.
