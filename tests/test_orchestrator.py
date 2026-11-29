
import pytest

from app.agents import orchestrator


def sample_evidence():
    sha = "fictional-commit"

    return {
        "candidate_sha": sha,
        "tests": {
            "commit_sha": sha,
            "conclusion": "success",
        },
        "semgrep": {
            "commit_sha": sha,
            "conclusion": "success",
            "findings": [],
            "scan_errors": [],
        },
        "trivy": {
            "commit_sha": sha,
            "conclusion": "success",
            "dependency_inventory_found": True,
            "vulnerabilities": [],
        },
    }


def fake_release_explanation(state):
    return {
        "explanation": "Human review required."
    }


# TEST 1: Skip agents with no relevant evidence
def test_skip_unnecessary_agents(monkeypatch):
    monkeypatch.setattr(
        orchestrator,
        "explain_release_policy",
        fake_release_explanation,
    )

    result = orchestrator.run_devsecops_review(
        sample_evidence()
    )

    assert result["policy"]["status"] == "REVIEW_REQUIRED"
    assert result["pipeline_diagnosis"] is None
    assert result["security_assessment"] is None
    assert result["release_explanation"] is not None


# TEST 2: Coordinate all three agents
def test_full_orchestration(monkeypatch):
    monkeypatch.setattr(
        orchestrator,
        "analyze_job_log",
        lambda log: "Test dependency missing.",
    )

    monkeypatch.setattr(
        orchestrator,
        "analyze_security_findings",
        lambda semgrep, trivy: "Dependency advisory found.",
    )

    monkeypatch.setattr(
        orchestrator,
        "explain_release_policy",
        fake_release_explanation,
    )

    evidence = sample_evidence()
    evidence["tests"]["conclusion"] = "failure"

    evidence["trivy"]["vulnerabilities"] = [
        {"Severity": "HIGH"}
    ]

    result = orchestrator.run_devsecops_review(
        evidence,
        job_log="ERROR: test dependency missing",
        approved_for_local_ai=True,
    )

    assert result["policy"]["status"] == "BLOCKED"
    assert result["pipeline_diagnosis"] is not None
    assert result["security_assessment"] is not None
    assert result["release_explanation"] is not None


# TEST 3: AI cannot override Python policy
def test_ai_cannot_override_policy(monkeypatch):
    monkeypatch.setattr(
        orchestrator,
        "explain_release_policy",
        lambda state: {
            "explanation": "APPROVED"
        },
    )

    evidence = sample_evidence()
    evidence["tests"]["conclusion"] = "failure"

    result = orchestrator.run_devsecops_review(evidence)

    assert result["policy"]["status"] == "BLOCKED"
    assert result["policy"]["human_approval_required"] is True


# TEST 4: Approval is required for log analysis
def test_unreviewed_log_rejected():
    with pytest.raises(ValueError):
        orchestrator.run_devsecops_review(
            sample_evidence(),
            job_log="ERROR: build failed",
        )


# TEST 5: AI failure preserves policy result
def test_ai_failure_preserves_policy(monkeypatch):
    def unavailable(state):
        raise RuntimeError("Ollama unavailable")

    monkeypatch.setattr(
        orchestrator,
        "explain_release_policy",
        unavailable,
    )

    result = orchestrator.run_devsecops_review(
        sample_evidence()
    )

    assert result["policy"]["status"] == "REVIEW_REQUIRED"
    assert result["release_explanation"] is None
    assert len(result["errors"]) == 1
