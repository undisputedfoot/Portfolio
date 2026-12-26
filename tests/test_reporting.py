from sentinel.reporting import export_findings_csv


def test_csv_export_includes_headers_and_flattens_lists():
    csv_text = export_findings_csv([{
        "rule_id": "AUTH-001",
        "title": "Repeated SSH failures",
        "severity": "High",
        "evidence": ["line one", "line two"],
        "recommendations": ["check MFA", "review access"],
    }])
    assert "rule_id,title,severity" in csv_text
    assert "line one | line two" in csv_text
    assert "check MFA | review access" in csv_text


def test_csv_export_handles_empty_findings():
    csv_text = export_findings_csv([])
    assert csv_text.startswith("rule_id,title,severity")


def test_csv_export_neutralizes_spreadsheet_formulas():
    csv_text = export_findings_csv([{"title": "=HYPERLINK(\"https://example.invalid\")"}])
    assert "'=HYPERLINK" in csv_text
