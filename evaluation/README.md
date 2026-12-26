# SentinelAI evaluation corpus

This folder contains small, hand-authored synthetic cases used to catch regressions in the deterministic detection rules.

## Scope
- 12 synthetic cases cover SSH failure bursts, SSH success/failure ordering, HTTP error bursts, suspicious paths, ordinary traffic, and source separation.
- Cases use documentation-only IP ranges (RFC 5737) and fabricated event text.
- Expected labels are rule IDs at the case level. A case passes when the set of predicted rule IDs exactly matches the expected set.

## Metrics
Run `python evaluate.py` to calculate per-rule and micro-averaged precision, recall, and F1 from case-level labels.

## Limitations
- This is not a representative production dataset and does not measure real-world accuracy.
- The corpus is small, synthetic, and authored alongside the rules; results are likely optimistic.
- Case-level labels do not count multiple findings for the same rule within one case.
- It does not assess alert fatigue, analyst agreement, calibration, drift, or performance on real log formats.
- Before making operational claims, collect authorized and privacy-reviewed examples, label them independently, record disagreements, and maintain separate development and holdout sets.
