# Access Log Analyzer

[![Python checks](https://github.com/wglaris/access-log-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/wglaris/access-log-analyzer/actions/workflows/ci.yml)

**Turn unordered door-access records into a clear timeline and a short list of locations to review.**

Access logs can contain incomplete records, repeated failures and events arriving out of order. Reviewing individual rows makes it difficult to reconstruct what happened at a particular entrance or spot a burst involving several different credential identifiers.

This Python tool validates the records, finds each location's earliest successful access, builds chronological timelines and flags locations with at least three distinct denied identifiers within a configurable time window.

## Example result

The included synthetic dataset contains 16 records across three locations:

| Output | Result |
| --- | --- |
| Data quality | 13 accepted records; 3 rejected with a reason and input index |
| Earliest Lobby access | Minute 540, `badge-101`; equal-time entries retain input order |
| Location requiring review | `Archive`: three distinct denied identifiers within five minutes |
| Repeated single-identifier failures | `Store` is not flagged by the distinct-identifier rule |

See the [full generated report](examples/report.json). These are demonstration results from synthetic data.

## Run it

Python 3.10 or newer is required. Running from the repository needs no installation or third-party packages.

```sh
git clone https://github.com/wglaris/access-log-analyzer.git
cd access-log-analyzer
python3 -m access_log_analyzer examples/access_logs.json --window 5
```

Limit the timeline to one location:

```sh
python3 -m access_log_analyzer examples/access_logs.json --location Lobby
```

Use `--event DOOR_OPEN --event DOOR_CLOSED` to select event types. Records outside that selection are excluded and listed as rejected for that run. `--location` changes only the timeline; the other report sections still cover the full selected dataset. Output is formatted JSON and can be redirected to a file.

## Input

A JSON array containing `[time, location, event, credential_identifier]` records:

```json
[
  [540, "Lobby", "ACCESS_GRANTED", "badge-101"],
  [541, "Lobby", "DOOR_OPEN", ""]
]
```

- `time`: a positive integer timestamp in minutes; the example uses minutes since midnight. Zero is rejected by this input contract.
- `location`: a non-empty string.
- `event`: `ACCESS_GRANTED`, `ACCESS_DENIED`, `DOOR_OPEN` or `DOOR_CLOSED`.
- `credential_identifier`: a string of at least four characters for access events; door events may use an empty string. The examples use fictional badge labels.

Duplicate records are preserved. Invalid records remain in the report but do not enter the analysis. Use one continuous time axis when combining records; the format has no date or timezone field.

## Implementation

| Function | Responsibility |
| --- | --- |
| `get_invalid_logs` | Check record shape, field types and event-specific requirements |
| `first_successful_time` | Find the earliest allowed grant for each location, with a stable tie rule |
| `location_timeline` | Sort a location's events by time and format them for review |
| `brute_force_locations` | Apply a defensive review rule using a sorted sliding window and identifier counts |

The window includes both endpoints. It counts distinct identifiers across the entire window, so repeated entries between different identifiers cannot hide a qualifying pattern. Sorting and window scanning take **O(n log n)** time overall, with **O(n)** storage.

The original analysis functions have been combined into one runnable package, with a JSON interface, validation diagnostics, synthetic examples and regression tests. The implementation handles equal timestamps, malformed rows and interspersed repeated identifiers. See [design notes](docs/design.md) and [source](access_log_analyzer/analysis.py).

## Verification and scope

```sh
python3 -m unittest discover -s tests -v
```

There are **32 automated tests**, including command-line checks and 150 seeded datasets checked against an independent exhaustive three-event reference. GitHub Actions runs the suite on Python 3.10 and 3.12.

This is a local, rule-based review tool for offline records. A flag identifies a pattern to investigate; it does not establish an intrusion. The project has no live door-controller integration, persistent database or measured production detection accuracy. Large-file streaming and date-aware ingestion are possible extensions.

Input conventions and interface provenance are documented in [Acknowledgements](ACKNOWLEDGEMENTS.md).
