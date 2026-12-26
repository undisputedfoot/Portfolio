from __future__ import annotations
import json, os
from pathlib import Path
import streamlit as st
from dotenv import load_dotenv
from sentinel.ai_explainer import explain_findings
from sentinel.analyzer import DEFAULT_THRESHOLDS, DEFAULT_WINDOWS, analyze_events
from sentinel.parsers import parse_log_text
from sentinel.reporting import export_findings_csv

load_dotenv()
st.set_page_config(page_title="SentinelAI", page_icon="🛡️", layout="wide")
st.title("🛡️ SentinelAI")
st.caption("Explainable security log triage for small organizations")
with st.sidebar:
    st.subheader("About")
    st.write("Analyze authentication and web-server logs locally using transparent detection rules.")
    st.info("Core analysis runs locally. Optional AI summaries send structured findings only—not raw log lines.")
    st.caption("Prototype: validate findings before taking action.")
    st.subheader("Detection thresholds")
    thresholds = {
        "ssh_failed": st.number_input("SSH failed logins", min_value=1, value=DEFAULT_THRESHOLDS["ssh_failed"]),
        "ssh_failed_with_success": st.number_input("SSH failures with a success", min_value=1, value=DEFAULT_THRESHOLDS["ssh_failed_with_success"]),
        "http_error_burst": st.number_input("HTTP 401/403/404 errors", min_value=1, value=DEFAULT_THRESHOLDS["http_error_burst"]),
    }
    st.subheader("Correlation windows (seconds)")
    windows = {
        "ssh_failed_seconds": st.number_input("SSH failure burst window", min_value=1, value=DEFAULT_WINDOWS["ssh_failed_seconds"]),
        "ssh_success_seconds": st.number_input("SSH success correlation window", min_value=1, value=DEFAULT_WINDOWS["ssh_success_seconds"]),
        "http_error_seconds": st.number_input("HTTP error burst window", min_value=1, value=DEFAULT_WINDOWS["http_error_seconds"]),
    }
uploaded = st.file_uploader("Upload a log file", type=["log", "txt", "jsonl"])
raw = uploaded.getvalue().decode("utf-8", errors="replace") if uploaded else ""
if not uploaded:
    if st.button("Load synthetic example"):
        st.session_state["log_input"] = Path("sample_logs/auth.log").read_text(encoding="utf-8")
    raw = st.text_area("Or paste log lines", height=220, key="log_input", placeholder="Paste authorized SSH or web-server logs here…")
if st.button("Analyze logs", type="primary", disabled=not raw.strip()):
    events, warnings = parse_log_text(raw)
    st.session_state["events"] = events
    st.session_state["findings"] = analyze_events(events, thresholds, windows)
    st.session_state["warnings"] = warnings
if "findings" in st.session_state:
    findings, events = st.session_state["findings"], st.session_state["events"]
    c1,c2,c3=st.columns(3)
    c1.metric("Events parsed",len(events))
    c2.metric("High severity",sum(f["severity"]=="High" for f in findings))
    c3.metric("Medium severity",sum(f["severity"]=="Medium" for f in findings))
    for w in st.session_state["warnings"]: st.warning(w)
    st.subheader("Findings")
    if not findings: st.success("No configured rule matched. This does not prove the system is secure.")
    for f in findings:
        with st.expander(f'{f["severity"]} · {f["title"]} · {f["source"] or "unknown source"}',expanded=True):
            st.write(f["description"])
            st.markdown("**Evidence**")
            for e in f["evidence"]: st.code(e)
            st.markdown("**Recommended defensive next steps**")
            for a in f["recommendations"]: st.write(f"- {a}")
            st.caption(f'Rule: {f["rule_id"]} · Confidence: {f["confidence"]} · Mode: {f.get("temporal_mode", "not applicable")}')
    st.download_button("Download findings as JSON",json.dumps(findings,indent=2),file_name="sentinelai-findings.json",mime="application/json")
    st.download_button("Download findings as CSV",export_findings_csv(findings),file_name="sentinelai-findings.csv",mime="text/csv")
    if findings:
        st.subheader("Optional AI explanation")
        if os.getenv("OPENAI_API_KEY"):
            if st.button("Generate plain-language summary"):
                with st.spinner("Summarizing structured findings…"):
                    try: st.write(explain_findings(findings))
                    except Exception as exc: st.error(f"AI summary unavailable: {exc}")
        else: st.caption("Set OPENAI_API_KEY to enable optional summaries. Rule-based analysis works without it.")
