import json
from types import SimpleNamespace

from sentinel import ai_explainer


def test_ai_explainer_sends_only_structured_finding_metadata(monkeypatch):
    captured = {}

    class FakeResponses:
        def create(self, **kwargs):
            captured.update(kwargs)
            return SimpleNamespace(output_text="A cautious summary.")

    class FakeClient:
        def __init__(self, api_key):
            self.responses = FakeResponses()

    monkeypatch.setattr(ai_explainer, "OpenAI", FakeClient)
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    monkeypatch.setenv("OPENAI_MODEL", "test-model")

    result = ai_explainer.explain_findings([{
        "rule_id": "AUTH-001",
        "title": "Repeated SSH failures",
        "severity": "High",
        "confidence": "High",
        "description": "Five failures observed.",
        "recommendations": ["Review access policy."],
        "evidence": ["SENSITIVE RAW LOG LINE"],
        "raw": "SENSITIVE RAW LOG LINE",
        "source": "192.0.2.1",
    }])

    sent = json.loads(captured["input"])
    assert result == "A cautious summary."
    assert captured["model"] == "test-model"
    assert "SENSITIVE RAW LOG LINE" not in captured["input"]
    assert "evidence" not in sent[0]
    assert "raw" not in sent[0]
    assert "source" not in sent[0]
