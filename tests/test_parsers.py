from sentinel.parsers import parse_log_text
def test_parse_ssh_auth_line():
    text="Dec 24 10:00:00 host sshd[123]: Failed password for root from 203.0.113.5 port 22 ssh2"
    events,warnings=parse_log_text(text)
    assert not warnings and events[0]["type"]=="ssh_failed" and events[0]["source_ip"]=="203.0.113.5"
def test_parse_jsonl():
    events,warnings=parse_log_text('{"type":"ssh_failed","source_ip":"203.0.113.8","username":"root"}')
    assert not warnings and events[0]["source_ip"]=="203.0.113.8"
def test_invalid_line_warns():
    events,warnings=parse_log_text("{not-json}")
    assert events==[] and warnings
