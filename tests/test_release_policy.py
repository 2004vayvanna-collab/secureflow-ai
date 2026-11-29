
from copy import deepcopy

from app.services.release_policy import evaluate_release


def valid_evidence():
    commit = "abc123def456"

    return {
        "candidate_sha": commit,

        "tests": {
            "commit_sha": commit,
            "conclusion": "success",
        },

        "semgrep": {
            "commit_sha": commit,
            "conclusion": "success",
            "findings": [],
            "scan_errors": [],
        },

        "trivy": {
            "commit_sha": commit,
            "conclusion": "success",
            "dependency_inventory_found": True,
            "vulnerabilities": [],
        },
    }


def test_release_requires_review():
    result = evaluate_release(valid_evidence())

    assert result["status"] == "REVIEW_REQUIRED"
    assert result["human_approval_required"] is True


def test_failed_tests_block_release():
    data = deepcopy(valid_evidence())
    data["tests"]["conclusion"] = "failure"

    result = evaluate_release(data)

    assert result["status"] == "BLOCKED"


def test_critical_vulnerability_blocks_release():
    data = deepcopy(valid_evidence())

    data["trivy"]["vulnerabilities"] = [
        {"Severity": "CRITICAL"}
    ]

    result = evaluate_release(data)

    assert result["status"] == "BLOCKED"


def test_semgrep_error_blocks_release():
    data = deepcopy(valid_evidence())

    data["semgrep"]["findings"] = [
        {"Severity": "ERROR"}
    ]

    result = evaluate_release(data)

    assert result["status"] == "BLOCKED"


def test_missing_evidence():
    data = deepcopy(valid_evidence())
    data["trivy"] = None

    result = evaluate_release(data)

    assert result["status"] == "INCOMPLETE"


def test_different_commit():
    data = deepcopy(valid_evidence())
    data["tests"]["commit_sha"] = "othercommit"

    result = evaluate_release(data)

    assert result["status"] == "INCOMPLETE"


def test_missing_dependency_inventory():
    data = deepcopy(valid_evidence())
    data["trivy"]["dependency_inventory_found"] = False

    result = evaluate_release(data)

    assert result["status"] == "INCOMPLETE"
