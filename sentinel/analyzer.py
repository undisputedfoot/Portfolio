from __future__ import annotations

from collections import Counter, defaultdict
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


def analyze_events(
    events: list[dict[str, Any]],
    thresholds: dict[str, int] | None = None,
) -> list[dict[str, Any]]:
    """Return explainable findings; thresholds override documented defaults."""
    configured = {**DEFAULT_THRESHOLDS, **(thresholds or {})}
    for key, value in configured.items():
        if not isinstance(value, int) or isinstance(value, bool) or value < 1:
            raise ValueError(f"Threshold {key!r} must be a positive integer.")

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
        if len(attempts) >= configured["ssh_failed"]:
            findings.append({
                "rule_id": "AUTH-001",
                "title": "Repeated SSH authentication failures",
                "severity": "High",
                "confidence": "High",
                "source": ip,
                "description": f"{len(attempts)} failed SSH authentication attempts were observed from this source.",
                "evidence": [event.get("raw", "") for event in attempts[:5]],
                "recommendations": [
                    "Verify whether this source is expected to access the host.",
                    "Review account lockout, MFA, and SSH access policies.",
                    "Correlate with identity and endpoint telemetry before blocking the source.",
                ],
            })
        if success.get(ip) and len(attempts) >= configured["ssh_failed_with_success"]:
            findings.append({
                "rule_id": "AUTH-002",
                "title": "SSH failures and success share a source",
                "severity": "High",
                "confidence": "Medium",
                "source": ip,
                "description": (
                    "A successful SSH login and multiple failed attempts share a source IP. "
                    "This version does not establish event order or a time window."
                ),
                "evidence": [event.get("raw", "") for event in attempts[:3] + success[ip][:2]],
                "recommendations": [
                    "Confirm the login with the account owner and review session activity.",
                    "Inspect timestamps and endpoint telemetry to establish event order.",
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
        error_count = sum(event.get("status") in {401, 403, 404} for event in requests)
        if error_count >= configured["http_error_burst"]:
            counts = Counter(event.get("status") for event in requests)
            findings.append({
                "rule_id": "WEB-002",
                "title": "Burst of HTTP authorization or not-found errors",
                "severity": "Medium",
                "confidence": "Medium",
                "source": ip,
                "description": f"{error_count} HTTP 401/403/404 responses were observed from this source.",
                "evidence": [
                    f"HTTP {status}: {count}"
                    for status, count in sorted(counts.items())
                    if status in {401, 403, 404}
                ],
                "recommendations": [
                    "Review request paths, user agents, and timestamps for scanning patterns.",
                    "Check authentication and rate-limiting controls.",
                    "Correlate with application and reverse-proxy logs.",
                ],
            })

    return sorted(
        findings,
        key=lambda finding: (
            {"High": 0, "Medium": 1, "Low": 2}.get(finding["severity"], 3),
            finding["rule_id"],
        ),
    )
