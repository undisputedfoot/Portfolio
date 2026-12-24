# Architecture
```text
Log file / pasted text
  -> sentinel.parsers (JSONL, OpenSSH auth, Apache/Nginx access)
  -> normalized events
  -> sentinel.analyzer (AUTH-001, AUTH-002, WEB-001, WEB-002)
  -> JSON findings export / optional AI explanation
```
## Design choices
- Deterministic, testable detection rules; AI is not required for detection.
- Each finding includes rule ID, severity, confidence, description, evidence, and defensive recommendations.
- Raw source lines are not passed to the optional AI explainer.
- Findings are investigation leads, not proof of compromise.
## Current limitations
Timestamp normalization and cross-event temporal correlation are limited. AUTH-002 groups events by source IP and explicitly does not infer order. Thresholds are fixed defaults. Future work should add configurable windows, organization baselines, and a labeled evaluation dataset.
