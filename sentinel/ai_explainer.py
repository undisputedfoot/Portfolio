from __future__ import annotations
import json,os
from openai import OpenAI
def explain_findings(findings:list[dict])->str:
    """Summarize structured findings only; never send raw source log lines."""
    key=os.getenv("OPENAI_API_KEY")
    if not key:raise RuntimeError("OPENAI_API_KEY is not configured.")
    safe=[{k:f.get(k) for k in ("rule_id","title","severity","confidence","description","recommendations")} for f in findings[:20]]
    client=OpenAI(api_key=key)
    response=client.responses.create(model=os.getenv("OPENAI_MODEL","gpt-4.1-mini"),instructions="You are a cautious defensive-security analyst. Explain findings plainly. Distinguish observed evidence from hypotheses. Never claim compromise is confirmed. Prioritize safe verification and defensive actions. Do not invent facts or provide offensive instructions.",input=json.dumps(safe,ensure_ascii=False))
    return response.output_text
