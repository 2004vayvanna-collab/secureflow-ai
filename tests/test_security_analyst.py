
import json
from unittest.mock import MagicMock

import pytest
import requests

from app.agents import security_analyst as analyst


DEMO_SEMGREP = [{
    "Rule": "demo.security.rule",
    "Severity": "WARNING",
    "File": "app/example.py",
    "Line": 12,
    "Message": "Possible hardcoded credential",
}]

DEMO_TRIVY = [{
    "CVE / Advisory": "DEMO-ADVISORY-0001",
    "Package": "example-package",
    "Installed": "1.0.0",
    "Fixed": "1.0.1",
    "Severity": "HIGH",
}]


# Test 1: Scanner evidence stays separate
def test_prepare_findings():

    result = analyst.prepare_findings({
        "semgrep_findings": DEMO_SEMGREP,
        "trivy_findings": DEMO_TRIVY,
    })

    evidence = json.loads(result["evidence"])
    findings = evidence["scanner_findings"]

    assert len(findings) == 2

    assert findings[0]["scanner"] == "Semgrep"
    assert findings[0]["file"] == "app/example.py"

    assert findings[1]["scanner"] == "Trivy"
    assert findings[1]["package"] == "example-package"


# Test 2: Empty findings are rejected
def test_empty_findings():

    with pytest.raises(ValueError):
        analyst.analyze_security_findings([], [])


# Test 3: Basic token redaction
def test_redaction():

    value = "Authorization: Bearer ghp_TEST123456"

    result = analyst.clean_value(value)

    assert "ghp_TEST123456" not in result
    assert "[REDACTED]" in result


# Test 4: Full LangGraph execution
def test_security_analyst_graph(monkeypatch):

    captured = {}

    def fake_post(url, **kwargs):
        captured["request"] = kwargs["json"]

        response = MagicMock()
        response.json.return_value = {
            "message": {
                "content": "Two separate findings reported."
            }
        }
        return response

    monkeypatch.setattr(
        analyst.requests,
        "post",
        fake_post,
    )

    result = analyst.analyze_security_findings(
        DEMO_SEMGREP,
        DEMO_TRIVY,
    )

    assert result == "Two separate findings reported."

    messages = captured["request"]["messages"]

    assert "Semgrep" in messages[1]["content"]
    assert "Trivy" in messages[1]["content"]
    assert "Keep Semgrep and Trivy findings separate" in (
        messages[0]["content"]
    )


# Test 5: Ollama connection failure
def test_ollama_failure(monkeypatch):

    def fake_post(*args, **kwargs):
        raise requests.ConnectionError("Connection refused")

    monkeypatch.setattr(
        analyst.requests,
        "post",
        fake_post,
    )

    with pytest.raises(
        RuntimeError,
        match="Could not contact Ollama",
    ):
        analyst.analyze_security_findings(
            DEMO_SEMGREP,
            DEMO_TRIVY,
        )
