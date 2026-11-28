
import io
import re
import zipfile

import requests


MAX_ZIP_SIZE = 15 * 1024 * 1024
MAX_JSON_SIZE = 10 * 1024 * 1024

HEADERS = {
    "Accept": "application/vnd.github+json",
}


def validate_inputs(repo, identifier):
    if not re.fullmatch(
        r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+",
        repo,
    ):
        raise ValueError("Invalid repository name.")

    if type(identifier) is not int or identifier <= 0:
        raise ValueError("Invalid GitHub identifier.")


def get_headers(token=None):
    headers = HEADERS.copy()

    if token:
        headers["Authorization"] = f"Bearer {token}"

    return headers


def check_response(response):
    if response.status_code in (401, 403):
        raise RuntimeError(
            "GitHub denied access. Artifact downloads "
            "may require an Actions read token."
        )

    if response.status_code in (404, 410):
        raise RuntimeError(
            "Artifact not found, unavailable or expired."
        )

    if response.status_code != 200:
        raise RuntimeError(
            f"GitHub returned HTTP {response.status_code}."
        )


def get_run_artifacts(repo, run_id, token=None):
    """List artifacts belonging to one workflow run."""

    validate_inputs(repo, run_id)

    url = (
        f"https://api.github.com/repos/{repo}"
        f"/actions/runs/{run_id}/artifacts"
    )

    try:
        response = requests.get(
            url,
            headers=get_headers(token),
            params={"per_page": 100},
            timeout=20,
        )
    except requests.RequestException as exc:
        raise RuntimeError(
            "Could not connect to GitHub."
        ) from exc

    check_response(response)

    return response.json().get("artifacts", [])


def download_artifact_json(
    repo,
    artifact_id,
    expected_filename,
    token=None,
):
    """Download a GitHub artifact ZIP and read one JSON file."""

    validate_inputs(repo, artifact_id)

    if expected_filename not in {
        "semgrep-report.json",
        "trivy-report.json",
    }:
        raise ValueError("Unexpected report filename.")

    url = (
        f"https://api.github.com/repos/{repo}"
        f"/actions/artifacts/{artifact_id}/zip"
    )

    content = bytearray()

    try:
        with requests.get(
            url,
            headers=get_headers(token),
            timeout=(5, 30),
            stream=True,
        ) as response:

            check_response(response)

            for chunk in response.iter_content(
                chunk_size=8192
            ):
                if not chunk:
                    continue

                if len(content) + len(chunk) > MAX_ZIP_SIZE:
                    raise ValueError("Artifact ZIP is too large.")

                content.extend(chunk)

    except requests.RequestException as exc:
        raise RuntimeError(
            "Could not download the artifact."
        ) from exc

    try:
        with zipfile.ZipFile(io.BytesIO(content)) as archive:

            matching = [
                item for item in archive.infolist()
                if item.filename == expected_filename
                and not item.is_dir()
            ]

            if len(matching) != 1:
                raise ValueError(
                    "Expected JSON report not found in artifact."
                )

            if matching[0].file_size > MAX_JSON_SIZE:
                raise ValueError("JSON report is too large.")

            with archive.open(matching[0]) as file:
                data = file.read(MAX_JSON_SIZE + 1)

            if len(data) > MAX_JSON_SIZE:
                raise ValueError("JSON report is too large.")

            return data

    except zipfile.BadZipFile as exc:
        raise ValueError(
            "Downloaded artifact is not a valid ZIP file."
        ) from exc
