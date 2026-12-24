from sentinel.analyzer import analyze_events
from sentinel.parsers import parse_log_text
def test_ssh_failure_burst_is_high():
    raw="\n".join(f"Dec 24 10:00:{i:02d} host sshd[123]: Failed password for root from 203.0.113.9 port 22 ssh2" for i in range(5))
    events,warnings=parse_log_text(raw); findings=analyze_events(events)
    assert not warnings
    assert any(f["rule_id"]=="AUTH-001" and f["severity"]=="High" for f in findings)
def test_success_after_failures():
    events=[{"type":"ssh_failed","source_ip":"203.0.113.10","raw":"failed"} for _ in range(3)]+[{"type":"ssh_success","source_ip":"203.0.113.10","raw":"success"}]
    assert any(f["rule_id"]=="AUTH-002" for f in analyze_events(events))
def test_suspicious_web_path():
    events=[{"type":"http","source_ip":"203.0.113.11","path":"/.env","status":404,"raw":"GET /.env"}]
    assert any(f["rule_id"]=="WEB-001" for f in analyze_events(events))
def test_below_threshold_not_flagged():
    events=[{"type":"ssh_failed","source_ip":"203.0.113.12","raw":"failed"} for _ in range(2)]
    assert analyze_events(events)==[]
