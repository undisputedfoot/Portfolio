# Architecture

```text
Log file / pasted text
  -> sentinel.parsers (JSONL, OpenSSH auth, Apache/Nginx access)
  -> normalized events with timestamps when available
  -> sentinel.analyzer (AUTH-001, AUTH-002, WEB-001, WEB-002)
  -> JSON / spreadsheet-safe CSV findings export
  -> optional AI explanation
  -> sentinel.evaluation (labeled synthetic regression corpus)
```

## Design choices
- Deterministic, testable detection rules; AI is not required for detection.
- Each finding includes rule ID, severity, confidence, description, evidence, and defensive recommendations.
- Raw source lines are not passed to the optional AI explainer.
- Findings are investigation leads, not proof of compromise.

## Temporal analysis
- AUTH-001 and WEB-002 use rolling event-count windows when all events in the source group have parseable timestamps.
- AUTH-002 requires a successful SSH login to follow the configured number of failures from the same source within its correlation window.
- ISO-8601, Apache access-log timestamps, and common OpenSSH syslog timestamps are parsed.
- If any event in a source group lacks a usable timestamp, the relevant detector falls back to aggregate counts. This is less precise than time-windowed analysis.

## Current limitations
OpenSSH syslog timestamps do not contain a year or timezone; this prototype assumes the current UTC year and UTC timezone. Year-boundary interpretation and local timezone offsets need a configurable ingestion policy. The synthetic evaluation corpus is small and is intended for regression tests, not claims about real-world accuracy. Future work should add timezone-aware ingestion, larger independently labeled datasets, analyst-reviewed false-positive analysis, and organization-specific baselines.
