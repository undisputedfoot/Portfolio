# SentinelAI

**A privacy-conscious security log triage assistant for small organizations.**

SentinelAI turns common authentication and web-server logs into explainable security findings. It is designed for small teams that need a practical first layer of security monitoring without deploying a full SIEM.

> **Status:** Early-stage portfolio project. The rule engine is functional; validate it against your own environment before operational use.

## What it does
- Accepts JSON Lines, common SSH authentication logs, and Apache/Nginx access logs.
- Detects repeated failed logins, repeated failures and a successful login from the same source, suspicious web paths, and bursts of HTTP errors.
- Assigns transparent severity and confidence levels, with evidence and recommended defensive next steps.
- Optionally asks an OpenAI model to summarize structured findings. Raw log lines are not sent to the model.
- Runs locally; no account or cloud service is required for core analysis.

## Quick start
```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
streamlit run app.py
```
Open the local URL printed by Streamlit, then upload a `.log`, `.txt`, or `.jsonl` file. A synthetic example is in `sample_logs/auth.log`.

## Optional AI summaries
Copy `.env.example` to `.env`, add your API key, and optionally set `OPENAI_MODEL`. AI summaries are optional; deterministic analysis works without an API key. Only structured finding summaries are sent for AI explanation, not uploaded log lines. Never upload secrets, credentials, tokens, or personal data.

## Tests
```bash
pytest -q
```

## Detection coverage
| Detection | Signal | Default severity |
|---|---|---|
| SSH authentication burst | Multiple failed SSH logins from one source | High |
| Success after failures | Successful SSH login from a source with repeated failures | High |
| Suspicious web path | Requests for traversal, environment, or admin-sensitive paths | Medium |
| HTTP error burst | Repeated 401/403/404 responses from one client | Medium |

## Limitations and safe use
This is a triage aid, not an intrusion-prevention system, forensic tool, or substitute for a qualified security review. Findings can be false positives or miss attacks. Correlate with endpoint, identity, network, and application telemetry. IP addresses can be shared or proxied. Sample logs are synthetic. Use only logs you are authorized to access and analyze.

See [SECURITY.md](SECURITY.md) and [docs/architecture.md](docs/architecture.md).

## Roadmap
- [ ] Configurable time windows and thresholds
- [ ] Exportable JSON/CSV incident reports
- [ ] Detection tuning and allowlists
- [ ] Evaluation corpus with precision/recall measurements
- [ ] Optional integrations with common log collectors

## Fellowship portfolio note
SentinelAI demonstrates applied software engineering, security analytics, explainable detection logic, privacy-aware AI integration, testing, and documentation. It is an independent prototype and is not affiliated with OpenAI or any nonprofit host.
