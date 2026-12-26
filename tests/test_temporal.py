from datetime import datetime, timedelta, timezone

from sentinel.analyzer import analyze_events
from sentinel.parsers import parse_log_text


def _stamp(seconds: int) -> str:
    return (datetime(2026, 12, 26, 10, 0, tzinfo=timezone.utc) + timedelta(seconds=seconds)).isoformat()


def test_ssh_burst_must_fit_inside_time_window():
    events = [
        {"type": "ssh_failed", "source_ip": "192.0.2.40", "timestamp": _stamp(i * 120), "raw": "failed"}
        for i in range(5)
    ]
    assert not any(item["rule_id"] == "AUTH-001" for item in analyze_events(events))


def test_ssh_burst_inside_window_is_detected():
    events = [
        {"type": "ssh_failed", "source_ip": "192.0.2.41", "timestamp": _stamp(i * 20), "raw": "failed"}
        for i in range(5)
    ]
    findings = analyze_events(events)
    assert any(item["rule_id"] == "AUTH-001" and item["temporal_mode"] == "rolling_window" for item in findings)


def test_success_must_follow_failures_inside_correlation_window():
    failures = [
        {"type": "ssh_failed", "source_ip": "192.0.2.42", "timestamp": _stamp(i * 10), "raw": "failed"}
        for i in range(3)
    ]
    success = {"type": "ssh_success", "source_ip": "192.0.2.42", "timestamp": _stamp(40), "raw": "accepted"}
    findings = analyze_events(failures + [success])
    assert any(item["rule_id"] == "AUTH-002" and item["temporal_mode"] == "rolling_window" for item in findings)


def test_success_before_failures_is_not_correlated():
    success = {"type": "ssh_success", "source_ip": "192.0.2.43", "timestamp": _stamp(0), "raw": "accepted"}
    failures = [
        {"type": "ssh_failed", "source_ip": "192.0.2.43", "timestamp": _stamp(30 + i * 10), "raw": "failed"}
        for i in range(3)
    ]
    assert not any(item["rule_id"] == "AUTH-002" for item in analyze_events([success] + failures))


def test_http_error_burst_uses_rolling_window():
    events = [
        {"type": "http", "source_ip": "192.0.2.44", "status": 404, "timestamp": _stamp(i * 60), "path": "/missing", "raw": "404"}
        for i in range(10)
    ]
    assert not any(item["rule_id"] == "WEB-002" for item in analyze_events(events))


def test_ssh_parser_preserves_timestamp():
    line = "Dec 24 10:00:00 host sshd[123]: Failed password for root from 203.0.113.5 port 22 ssh2"
    events, warnings = parse_log_text(line)
    assert not warnings
    assert events[0]["timestamp"] == "Dec 24 10:00:00"


def test_missing_timestamps_are_reported_as_count_fallback():
    events = [
        {"type": "ssh_failed", "source_ip": "192.0.2.45", "raw": "failed"}
        for _ in range(5)
    ]
    findings = analyze_events(events)
    finding = next(item for item in findings if item["rule_id"] == "AUTH-001")
    assert finding["temporal_mode"] == "count_fallback"
    assert "timestamps were incomplete" in finding["description"]
