import json
from pathlib import Path
import pytest
from sentinel.analyzer import analyze_events
from sentinel.evaluation import evaluate_cases

def test_thresholds_can_be_overridden():
    events = [{"type":"ssh_failed","source_ip":"192.0.2.1","raw":"failed"} for _ in range(3)]
    assert analyze_events(events) == []
    assert any(item["rule_id"] == "AUTH-001" for item in analyze_events(events, {"ssh_failed": 3}))

@pytest.mark.parametrize("bad", [0, -1, True, "5"])
def test_invalid_threshold_is_rejected(bad):
    with pytest.raises(ValueError):
        analyze_events([], {"ssh_failed": bad})

def test_synthetic_evaluation_corpus():
    cases = json.loads(Path("evaluation/cases.json").read_text(encoding="utf-8"))
    result = evaluate_cases(cases)
    assert result["case_count"] == 12
    assert result["failed_cases"] == 0
    assert result["micro"]["precision"] == 1.0
    assert result["micro"]["recall"] == 1.0
