from __future__ import annotations
from collections import defaultdict
from typing import Any
from sentinel.analyzer import analyze_events

def evaluate_cases(cases: list[dict[str, Any]], thresholds: dict[str, int] | None = None) -> dict[str, Any]:
    """Evaluate rule IDs against case-level labels using micro-averaged counts."""
    totals = defaultdict(lambda: {"true_positive": 0, "false_positive": 0, "false_negative": 0})
    case_results = []
    for case in cases:
        expected = set(case.get("expected_rule_ids", []))
        predicted = {finding["rule_id"] for finding in analyze_events(case["events"], thresholds)}
        for rule_id in expected | predicted:
            totals[rule_id]["true_positive"] += int(rule_id in expected and rule_id in predicted)
            totals[rule_id]["false_positive"] += int(rule_id in predicted and rule_id not in expected)
            totals[rule_id]["false_negative"] += int(rule_id in expected and rule_id not in predicted)
        case_results.append({"case_id": case["case_id"], "expected": sorted(expected), "predicted": sorted(predicted), "passed": expected == predicted})
    metrics = {}
    aggregate = {"true_positive": 0, "false_positive": 0, "false_negative": 0}
    for rule_id, counts in sorted(totals.items()):
        tp, fp, fn = counts["true_positive"], counts["false_positive"], counts["false_negative"]
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        metrics[rule_id] = {**counts, "precision": precision, "recall": recall, "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0}
        for key in aggregate:
            aggregate[key] += counts[key]
    tp, fp, fn = aggregate["true_positive"], aggregate["false_positive"], aggregate["false_negative"]
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {
        "case_count": len(cases),
        "passed_cases": sum(result["passed"] for result in case_results),
        "failed_cases": sum(not result["passed"] for result in case_results),
        "micro": {**aggregate, "precision": precision, "recall": recall, "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0},
        "per_rule": metrics,
        "cases": case_results,
        "limitations": ["Metrics describe only this small synthetic case set.", "Labels are rule-ID expectations at case level, not event-level ground truth.", "They do not establish real-world detection performance or generalization."]
    }
