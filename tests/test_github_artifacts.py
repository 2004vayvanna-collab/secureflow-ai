
import io
import zipfile
from unittest.mock import MagicMock

import pytest

from app.services import github_artifacts_service as service


def fake_response(status=200, payload=None, content=b""):
    response = MagicMock()
    response.status_code = status
    response.json.return_value = payload or {}
    response.iter_content.return_value = [content]
    response.__enter__.return_value = response
    return response


def test_list_artifacts(monkeypatch):
    response = fake_response(
        payload={
            "artifacts": [
                {"id": 123, "name": "semgrep-security-report"}
            ]
        }
    )

    monkeypatch.setattr(
        service.requests, "get", lambda *a, **k: response
    )

    artifacts = service.get_run_artifacts(
        "example/repo", 456
    )

    assert len(artifacts) == 1
    assert artifacts[0]["id"] == 123


def test_access_denied(monkeypatch):
    response = fake_response(status=403)

    monkeypatch.setattr(
        service.requests, "get", lambda *a, **k: response
    )

    with pytest.raises(RuntimeError):
        service.get_run_artifacts("example/repo", 456)


def test_download_json(monkeypatch):
    expected = b'{"results": [], "errors": []}'

    buffer = io.BytesIO()

    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("semgrep-report.json", expected)

    response = fake_response(content=buffer.getvalue())

    monkeypatch.setattr(
        service.requests, "get", lambda *a, **k: response
    )

    result = service.download_artifact_json(
        "example/repo",
        123,
        "semgrep-report.json",
    )

    assert result == expected


def test_invalid_artifact_id():
    with pytest.raises(ValueError):
        service.download_artifact_json(
            "example/repo",
            -1,
            "trivy-report.json",
        )


def test_invalid_zip(monkeypatch):
    response = fake_response(content=b"not a ZIP file")

    monkeypatch.setattr(
        service.requests, "get", lambda *a, **k: response
    )

    with pytest.raises(ValueError):
        service.download_artifact_json(
            "example/repo",
            123,
            "trivy-report.json",
        )
