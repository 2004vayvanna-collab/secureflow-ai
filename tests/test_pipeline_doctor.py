
from unittest.mock import MagicMock

import pytest
import requests

from app.agents import pipeline_doctor as doctor


# TEST 1: REDACT COMMON SECRETS
def test_log_redaction():
    log = (
        "Authorization: Bearer ghp_ABC123XYZ\n"
        "password=my-secret\n"
        "ERROR: test failed"
    )

    result = doctor.prepare_log({"log": log})
    safe_log = result["safe_log"]

    assert "ghp_ABC123XYZ" not in safe_log
    assert "my-secret" not in safe_log
    assert "[REDACTED]" in safe_log
    assert "ERROR: test failed" in safe_log


# TEST 2: LIMIT LOG SIZE
def test_log_size_limit():
    log = "A" * 10000

    result = doctor.prepare_log({"log": log})

    assert len(result["safe_log"]) <= 3500


# TEST 3: LANGGRAPH EXECUTION
def test_pipeline_doctor_graph(monkeypatch):
    captured = {}

    def fake_post(url, **kwargs):
        captured["url"] = url
        captured["payload"] = kwargs["json"]

        response = MagicMock()
        response.json.return_value = {
            "message": {
                "content": "Likely missing dependency."
            }
        }
        return response

    monkeypatch.setattr(
        doctor.requests,
        "post",
        fake_post,
    )

    result = doctor.analyze_job_log(
        "ModuleNotFoundError: No module named 'requests'"
    )

    assert result == "Likely missing dependency."
    assert captured["url"] == doctor.OLLAMA_URL
    assert captured["payload"]["model"] == doctor.MODEL
    assert captured["payload"]["stream"] is False


# TEST 4: EMPTY LOG
def test_empty_log():
    with pytest.raises(ValueError):
        doctor.analyze_job_log("   ")


# TEST 5: OLLAMA CONNECTION FAILURE
def test_ollama_unavailable(monkeypatch):

    def fake_post(*args, **kwargs):
        raise requests.ConnectionError(
            "Connection refused"
        )

    monkeypatch.setattr(
        doctor.requests,
        "post",
        fake_post,
    )

    with pytest.raises(
        RuntimeError,
        match="Could not contact Ollama",
    ):
        doctor.analyze_job_log(
            "ERROR: Build failed"
        )
