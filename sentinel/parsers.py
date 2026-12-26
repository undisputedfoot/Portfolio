from __future__ import annotations

import json
import re
from typing import Any

SSH_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2}).*?"
    r"(?P<result>Failed password|Accepted password|Accepted publickey).*?"
    r"for (?P<user>invalid user )?(?P<username>[\w.@-]+) from (?P<ip>[0-9a-fA-F:.]+)"
)
WEB_RE = re.compile(
    r'^(?P<ip>[0-9a-fA-F:.]+)\s+\S+\s+\S+\s+\[(?P<timestamp>[^]]+)\]\s+'
    r'"(?P<method>[A-Z]+) (?P<path>\S+) [^"]+" (?P<status>\d{3})'
)


def _json_event(obj: dict[str, Any]) -> dict[str, Any] | None:
    kind = str(obj.get("type") or obj.get("event") or "").lower()
    ip = obj.get("source_ip") or obj.get("src_ip") or obj.get("ip")
    if not ip:
        return None
    if kind in {"ssh_failed", "login_failed", "failed_login"}:
        typ = "ssh_failed"
    elif kind in {"ssh_success", "login_success", "successful_login"}:
        typ = "ssh_success"
    elif "http" in kind or "web" in kind or "status" in obj:
        typ = "http"
    else:
        return None
    return {
        "type": typ,
        "source_ip": str(ip),
        "username": str(obj.get("username") or obj.get("user") or ""),
        "path": str(obj.get("path") or obj.get("url") or ""),
        "status": int(obj.get("status", 0) or 0),
        "timestamp": str(obj.get("timestamp") or ""),
        "raw": json.dumps(obj, ensure_ascii=False)[:500],
    }


def parse_log_text(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    events = []
    warnings = []
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        event = None
        if line.startswith("{"):
            try:
                event = _json_event(json.loads(line))
            except (json.JSONDecodeError, ValueError, TypeError):
                warnings.append(f"Line {number}: invalid JSON or unsupported event.")
        else:
            ssh = SSH_RE.search(line)
            web = WEB_RE.search(line)
            if ssh:
                event = {
                    "type": "ssh_failed" if ssh.group("result").startswith("Failed") else "ssh_success",
                    "source_ip": ssh.group("ip"),
                    "username": ssh.group("username"),
                    "path": "",
                    "status": 0,
                    "timestamp": f'{ssh.group("month")} {int(ssh.group("day")):02d} {ssh.group("time")}',
                    "raw": line[:500],
                }
            elif web:
                event = {
                    "type": "http",
                    "source_ip": web.group("ip"),
                    "username": "",
                    "path": web.group("path"),
                    "status": int(web.group("status")),
                    "timestamp": web.group("timestamp"),
                    "raw": line[:500],
                }
        if event:
            events.append(event)
        else:
            warnings.append(f"Line {number}: format not recognized; skipped.")
    return events, warnings
