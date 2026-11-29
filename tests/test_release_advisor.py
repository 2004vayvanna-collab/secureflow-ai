
from unittest.mock import MagicMock

import pytest
import requests

from app.agents import release_advisor as advisor
from app.agents.release_advisor_ui import (
    demo_evidence,
    github_release_evidence,
)


# TEST 1-3: OUR THREE RELEASE SCENARIOS

@pytest.mark.parametrize(
    "scenario,expected",
    [
        ("All checks passed", "REVIEW_REQUIRED"),
        ("Critical vulnerability", "BLOCKED"),
        ("Missing Trivy evidence", "INCOMPLETE"),
    ],
)
def test_release_scenarios(scenario, expected):
    evidence = demo_evidence(scenario)

    result = advisor.check_release_policy({
        "evidence": evidence
    })

    assert result["policy"]["status"] == expected
    assert result["policy"]["human_approval_required"] is True


# TEST 4: LANGGRAPH + MOCKED OLLAMA

def test_release_advisor_graph(monkeypatch):

    captured = {}

    def fake_post(url, **kwargs):
        captured["payload"] = kwargs["json"]

        response = MagicMock()
        response.json.return_value = {
            "message": {
                "content": "Human review is still required."
            }
        }
        return response

    monkeypatch.setattr(
        advisor.requests,
        "post",
        fake_post,
    )

    result = advisor.run_release_advisor(
        demo_evidence("All checks passed")
    )

    assert result["policy"]["status"] == "REVIEW_REQUIRED"
    assert result["explanation"] == (
        "Human review is still required."
    )

    assert captured["payload"]["model"] == advisor.MODEL
    assert captured["payload"]["stream"] is False


# TEST 5: OLLAMA UNAVAILABLE

def test_ollama_failure(monkeypatch):

    def fake_post(*args, **kwargs):
        raise requests.ConnectionError("Connection refused")

    monkeypatch.setattr(
        advisor.requests,
        "post",
        fake_post,
    )

    with pytest.raises(
        RuntimeError,
        match="Could not contact Ollama",
    ):
        advisor.run_release_advisor(
            demo_evidence("All checks passed")
        )


# HELPER: FAKE GITHUB EVIDENCE

def github_data(test_commit):
    sha = "abcdef1234567890"

    repository = {"name": "example/repo"}

    workflows = {
        "runs": [
            {
                "id": 100,
                "name": "Security Scan - Semgrep and Trivy",
                "commit": sha,
                "status": "completed",
                "conclusion": "success",
            },
            {
                "id": 101,
                "name": "Python Unit Tests",
                "commit": test_commit,
                "status": "completed",
                "conclusion": "success",
            },
        ]
    }

    reports = {
        "context": ("example/repo", 100),
        "semgrep": {
            "findings": [],
            "scan_errors": [],
        },
        "trivy": {
            "dependency_inventory_found": True,
            "vulnerabilities": [],
        },
    }

    return repository, workflows, reports


# TEST 6: GITHUB EVIDENCE FROM SAME COMMIT

def test_matching_github_commit():

    repository, workflows, reports = github_data(
        "abcdef1234567890"
    )

    evidence, warning = github_release_evidence(
        repository,
        workflows,
        reports,
    )

    assert warning is None

    policy = advisor.check_release_policy({
        "evidence": evidence
    })["policy"]

    assert policy["status"] == "REVIEW_REQUIRED"


# TEST 7: DIFFERENT COMMITS MUST NOT PASS

def test_mismatched_github_commit():

    repository, workflows, reports = github_data(
        "different-commit"
    )

    evidence, warning = github_release_evidence(
        repository,
        workflows,
        reports,
    )

    policy = advisor.check_release_policy({
        "evidence": evidence
    })["policy"]

    assert policy["status"] == "INCOMPLETE"
    assert policy["human_approval_required"] is True
