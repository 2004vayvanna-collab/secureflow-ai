
from unittest.mock import MagicMock

import pytest

from app.services import github_service as github


# ======================================
# TEST HELPER
# ======================================

def mock_github_response(
    monkeypatch,
    payload=None,
    status=200,
    chunks=None,
):
    """Replace GitHub HTTP requests with fake responses."""

    response = MagicMock()
    response.status_code = status
    response.json.return_value = payload or {}
    response.iter_content.return_value = chunks or []
    response.__enter__.return_value = response

    monkeypatch.setattr(
        github.requests,
        "get",
        lambda *args, **kwargs: response,
    )

    return response


# ======================================
# TEST 1: REPOSITORY INFORMATION
# ======================================

def test_get_public_repository(monkeypatch):

    mock_github_response(
        monkeypatch,
        payload={
            "full_name": "example/cloudcart",
            "description": "Demo application",
            "language": "Java",
            "stargazers_count": 12,
            "forks_count": 3,
            "default_branch": "main",
            "html_url": "https://github.com/example/cloudcart",
        },
    )

    result = github.get_public_repository(
        "https://github.com/example/cloudcart"
    )

    assert result["name"] == "example/cloudcart"
    assert result["language"] == "Java"
    assert result["stars"] == 12
    assert result["default_branch"] == "main"


# ======================================
# TEST 2: INVALID REPOSITORY URL
# ======================================

@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/owner/repo",
        "http://github.com/owner/repo",
        "https://github.com/owner",
    ],
)
def test_invalid_repository_url(url):

    with pytest.raises(ValueError):
        github.get_public_repository(url)


# ======================================
# TEST 3: WORKFLOW RUNS
# ======================================

def test_get_workflow_runs(monkeypatch):

    mock_github_response(
        monkeypatch,
        payload={
            "total_count": 1,
            "workflow_runs": [
                {
                    "id": 123,
                    "name": "CI",
                    "run_number": 7,
                    "head_branch": "main",
                    "head_sha": "abc123456789",
                    "status": "completed",
                    "conclusion": "success",
                    "event": "push",
                    "created_at": "2026-01-01T10:00:00Z",
                    "html_url": "https://github.com/example/repo/actions/runs/123",
                }
            ],
        },
    )

    result = github.get_workflow_runs(
        "example/repo"
    )

    assert result["total_count"] == 1
    assert len(result["runs"]) == 1
    assert result["runs"][0]["name"] == "CI"
    assert result["runs"][0]["conclusion"] == "success"


# ======================================
# TEST 4: WORKFLOW JOBS
# ======================================

def test_get_workflow_jobs(monkeypatch):

    mock_github_response(
        monkeypatch,
        payload={
            "total_count": 1,
            "jobs": [
                {
                    "id": 456,
                    "name": "Unit Tests",
                    "status": "completed",
                    "conclusion": "failure",
                    "started_at": None,
                    "completed_at": None,
                    "html_url": "https://github.com/example/repo",
                    "steps": [
                        {
                            "number": 1,
                            "name": "Run tests",
                            "status": "completed",
                            "conclusion": "failure",
                        }
                    ],
                }
            ],
        },
    )

    result = github.get_workflow_jobs(
        "example/repo",
        123,
    )

    assert result["total_count"] == 1
    assert result["jobs"][0]["name"] == "Unit Tests"
    assert result["jobs"][0]["conclusion"] == "failure"
    assert result["jobs"][0]["steps"][0]["name"] == "Run tests"


# ======================================
# TEST 5: JOB LOGS
# ======================================

def test_get_job_logs(monkeypatch):

    mock_github_response(
        monkeypatch,
        chunks=[
            b"Starting build\n",
            b"ERROR: Unit test failed\n",
            b"Build stopped\n",
        ],
    )

    result = github.get_job_logs(
        "example/repo",
        456,
    )

    assert "Starting build" in result["text"]
    assert "ERROR: Unit test failed" in result["text"]
    assert len(result["error_lines"]) == 1
    assert result["truncated"] is False


# ======================================
# TEST 6: MISSING LOGS
# ======================================

def test_missing_job_logs(monkeypatch):

    mock_github_response(
        monkeypatch,
        status=404,
    )

    with pytest.raises(RuntimeError):
        github.get_job_logs(
            "example/repo",
            456,
        )


# ======================================
# TEST 7: API RATE LIMIT
# ======================================

def test_github_rate_limit(monkeypatch):

    mock_github_response(
        monkeypatch,
        status=403,
    )

    with pytest.raises(RuntimeError):
        github.get_public_repository(
            "https://github.com/example/repo"
        )

