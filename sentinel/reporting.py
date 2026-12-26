from __future__ import annotations

import csv
import io
from typing import Any

CSV_FIELDS = [
    "rule_id", "title", "severity", "confidence", "source",
    "description", "temporal_mode", "evidence", "recommendations",
]


def _spreadsheet_safe(value: str) -> str:
    if value.lstrip().startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


def export_findings_csv(findings: list[dict[str, Any]]) -> str:
    """Serialize findings as UTF-8-friendly CSV with list fields flattened."""
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=CSV_FIELDS, extrasaction="ignore")
    writer.writeheader()
    for finding in findings:
        row = dict(finding)
        row["evidence"] = _spreadsheet_safe(" | ".join(str(item) for item in finding.get("evidence", [])))
        row["recommendations"] = _spreadsheet_safe(" | ".join(str(item) for item in finding.get("recommendations", [])))
        for key, value in row.items():
            if isinstance(value, str):
                row[key] = _spreadsheet_safe(value)
        writer.writerow(row)
    return buffer.getvalue()
