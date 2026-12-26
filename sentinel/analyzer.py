from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

SUSPICIOUS_PATHS = (
    "../", "%2e%2e", "/.env", "/wp-config", "/phpmyadmin",
    "/admin", "/etc/passwd", "config.php",
)
DEFAULT_THRESHOLDS = {
    "ssh_failed": 5,
    "ssh_failed_with_success": 3,
    "http_error_burst": 10,
}
DEFAULT_WINDOWS = {
    "ssh_failed_seconds": 300,
    "ssh_success_seconds": 600,
    "http_error_seconds": 300,
}


def _parse_timestamp(value: str | None) -> datetime | None:
    if not value:
        return None
    text = str(value).strip()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        parsed = None
    if parsed is None:
        for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%b %d %H:%M:%S"):
            try:
                parsed = datetime.strptime(text, fmt)
                if fmt == "%b %d %H:%M:%S":
                    parsed = parsed.replace(year=datetime.now(timezone.utc).year, tzinfo=timezone.utc)
                break
            except ValueError:
                continue
    if parsed is None:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _has_complete_timestamps(events: list[dict[str, Any]]) -> bool:
    return bool(events) and all(_parse_timestamp(event.get("timestamp")) is not None for event in events)


def _within_window(events: list[dict[str, Any]], seconds: int) -> list[dict[str, Any]]:
    """Return the densest timestamped event group within a rolling window."""
    dated = [(stamp, event) for event in events if (stamp := _parse_timestamp(event.get("timestamp"))) is not None]
    if len(dated) != len(events) or not dated:
        return events
    dated.sort(key=lambda item: item[0])
    best: list[dict[str, Any]] = []
    left = 0
    for right, (stamp, _) in enumerate(dated):
        while (stamp - dated[left][0]).total_seconds() > seconds:
            left += 1
        candidate = [event for _, event in dated[left:right + 1]]
        if len(candidate) > len(best):
            best = candidate
    return best


def _success_after_failures(failures: list[dict[str, Any]], successes: list[dict[str, Any]], seconds: int, minimum_failures: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    dated_failures = [(stamp, event) for event in failures if (stamp := _parse_timestamp(event.get("timestamp"))) is not None]
    dated_successes = [(stamp, event) for event in successes if (stamp := _parse_timestamp(event.get("timestamp"))) is not None]
    if len(dated_failures) != len(failures) or len(dated_successes) != len(successes):
        return failures, successes
    for success_time, success_event in sorted(dated_successes, key=lambda item: item[0]):
        matched = [event for fail_time, event in dated_failures if timedelta(0) <= success_time - fail_time <= timedelta(seconds=seconds)]
        if len(matched) >= minimum_failures:
            return matched, [success_event]
    return [], []


def analyze_events(
    events: list[dict[str, Any]],
    thresholds: dict[str, int] | None = None,
    windows: dict[str, int] | None = None,
) -> list[dict[str, Any]]:
    """Analyze events with configurable counts and rolling windows in seconds."""
    configured = {**DEFAULT_THRESHOLDS, **(thresholds or {})}
    configured_windows = {**DEFAULT_WINDOWS, **(windows or {})}
    for key, value in configured.items():
        if not isinstance(value, int) or isinstance(value, bool) or value < 1:
            raise ValueError(f"Threshold {key!r} must be a positive integer.")
    for key, value in configured_windows.items():
        if not isinstance(value, int) or isinstance(value, bool) or value < 1:
            raise ValueError(f"Window {key!r} must be a positive integer.")

    findings = []
    failed: dict[str, list[dict[str, Any]]] = defaultdict(list)
    success: dict[str, list[dict[str, Any]]] = defaultdict(list)
    web: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        ip = event.get("source_ip", "")
        if event.get("type") == "ssh_failed":
            failed[ip].append(event)
        elif event.get("type") == "ssh_success":
            success[ip].append(event)
        elif event.get("type") == "http":
            web[ip].append(event)

    for ip, attempts in failed.items():
        burst = _within_window(attempts, configured_windows["ssh_failed_seconds"])
        auth_mode = "rolling_window" if _has_complete_timestamps(attempts) else "count_fallback"
        if len(burst) >= configured["ssh_failed"]:
            findings.append({
                "rule_id": "AUTH-001",
                "title": "Repeated SSH authentication failures",
                "severity": "High",
                "confidence": "High",
                "source": ip,
                "description": (f"{len(burst)} failed SSH authentication attempts were observed within the configured window." if auth_mode == "rolling_window" else f"{len(burst)} failed SSH authentication attempts were observed; timestamps were incomplete, so this is a count-only fallback."),
                "temporal_mode": auth_mode,
                "evidence": [event.get("raw", "") for event in burst[:5]],
                "recommendations": [
                    "Verify whether this source is expected to access the host.",
                    "Review account lockout, MFA, and SSH access policies.",
                    "Correlate with identity and endpoint telemetry before blocking the source.",
                ],
            })
        correlation_mode = "rolling_window" if _has_complete_timestamps(attempts + success.get(ip, [])) else "count_fallback"
        matched_failures, matched_successes = _success_after_failures(
            attempts, success.get(ip, []), configured_windows["ssh_success_seconds"], configured["ssh_failed_with_success"]
        )
        if len(matched_failures) >= configured["ssh_failed_with_success"] and matched_successes:
            findings.append({
                "rule_id": "AUTH-002",
                "title": "SSH failures followed by a successful login",
                "severity": "High",
                "confidence": "Medium",
                "source": ip,
                "description": ("A successful SSH login followed multiple failures from the same source within the configured correlation window." if correlation_mode == "rolling_window" else "A successful SSH login and multiple failures share a source; timestamps were incomplete, so event order and timing could not be verified."),
                "temporal_mode": correlation_mode,
                "evidence": [event.get("raw", "") for event in matched_failures[:3] + matched_successes[:1]],
                "recommendations": [
                    "Confirm the login with the account owner and review session activity.",
                    "Inspect endpoint telemetry and the authenticated account.",
                    "Revoke sessions and rotate credentials if activity is unauthorized.",
                ],
            })

    for ip, requests in web.items():
        suspicious = [
            event for event in requests
            if any(token in event.get("path", "").lower() for token in SUSPICIOUS_PATHS)
        ]
        if suspicious:
            findings.append({
                "rule_id": "WEB-001",
                "title": "Requests for sensitive or suspicious web paths",
                "severity": "Medium",
                "confidence": "Medium",
                "source": ip,
                "description": f"{len(suspicious)} request(s) matched sensitive or commonly probed paths.",
                "evidence": [f'{event.get("status")} {event.get("path")}' for event in suspicious[:5]],
                "recommendations": [
                    "Check whether requested paths exist and whether access succeeded.",
                    "Review application and WAF logs for related requests.",
                    "Ensure secrets and administrative interfaces are not publicly exposed.",
                ],
            })
        errors = [event for event in requests if event.get("status") in {401, 403, 404}]
        error_burst = _within_window(errors, configured_windows["http_error_seconds"])
        web_mode = "rolling_window" if _has_complete_timestamps(errors) else "count_fallback"
        if len(error_burst) >= configured["http_error_burst"]:
            counts = Counter(event.get("status") for event in error_burst)
            findings.append({
                "rule_id": "WEB-002",
                "title": "Burst of HTTP authorization or not-found errors",
                "severity": "Medium",
                "confidence": "Medium",
                "source": ip,
                "description": (f"{len(error_burst)} HTTP 401/403/404 responses were observed within the configured window." if web_mode == "rolling_window" else f"{len(error_burst)} HTTP 401/403/404 responses were observed; timestamps were incomplete, so this is a count-only fallback."),
                "temporal_mode": web_mode,
                "evidence": [f"HTTP {status}: {count}" for status, count in sorted(counts.items())],
                "recommendations": [
                    "Review request paths, user agents, and timestamps for scanning patterns.",
                    "Check authentication and rate-limiting controls.",
                    "Correlate with application and reverse-proxy logs.",
                ],
            })

    return sorted(findings, key=lambda finding: (
        {"High": 0, "Medium": 1, "Low": 2}.get(finding["severity"], 3),
        finding["rule_id"],
    ))
