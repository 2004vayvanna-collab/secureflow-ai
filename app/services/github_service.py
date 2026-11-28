
import re
from urllib.parse import urlparse

import requests


HEADERS = {
    "Accept": "application/vnd.github+json"
}


def get_public_repository(repo_url: str) -> dict:
    """Retrieve public GitHub repository information."""

    parsed = urlparse(repo_url.strip())

    if (
        parsed.scheme != "https"
        or parsed.netloc.lower() != "github.com"
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Enter a valid HTTPS GitHub URL.")

    parts = parsed.path.strip("/").split("/")

    if len(parts) != 2:
        raise ValueError(
            "Use https://github.com/owner/repository"
        )

    owner, repo = parts

    if repo.endswith(".git"):
        repo = repo[:-4]

    if not re.fullmatch(r"[A-Za-z0-9-]+", owner):
        raise ValueError("Invalid repository owner.")

    if not re.fullmatch(r"[A-Za-z0-9_.-]+", repo):
        raise ValueError("Invalid repository name.")

    api_url = f"https://api.github.com/repos/{owner}/{repo}"

    try:
        response = requests.get(
            api_url,
            headers=HEADERS,
            timeout=15,
            allow_redirects=False,
        )
    except requests.RequestException as exc:
        raise RuntimeError(
            "Could not connect to GitHub."
        ) from exc

    if response.status_code == 404:
        raise RuntimeError("Repository not found.")

    if response.status_code in (403, 429):
        raise RuntimeError(
            "GitHub API access restricted or rate limit reached."
        )

    if response.status_code != 200:
        raise RuntimeError(
            f"GitHub returned HTTP {response.status_code}."
        )

    data = response.json()

    return {
        "name": data["full_name"],
        "description": data.get("description"),
        "language": data.get("language"),
        "stars": data.get("stargazers_count", 0),
        "forks": data.get("forks_count", 0),
        "default_branch": data.get("default_branch"),
        "url": data["html_url"],
    }


def get_workflow_runs(
    repository_full_name: str,
    limit: int = 10,
) -> dict:
    """Retrieve recent GitHub Actions workflow runs."""

    if not re.fullmatch(
        r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+",
        repository_full_name,
    ):
        raise ValueError("Invalid repository identifier.")

    if not 1 <= limit <= 100:
        raise ValueError("Limit must be between 1 and 100.")

    api_url = (
        f"https://api.github.com/repos/"
        f"{repository_full_name}/actions/runs"
    )

    try:
        response = requests.get(
            api_url,
            headers=HEADERS,
            params={"per_page": limit},
            timeout=15,
            allow_redirects=False,
        )
    except requests.RequestException as exc:
        raise RuntimeError(
            "Could not retrieve workflow runs."
        ) from exc

    if response.status_code == 404:
        raise RuntimeError(
            "GitHub Actions runs are unavailable."
        )

    if response.status_code in (403, 429):
        raise RuntimeError(
            "GitHub API access restricted or rate limit reached."
        )

    if response.status_code != 200:
        raise RuntimeError(
            f"GitHub returned HTTP {response.status_code}."
        )

    data = response.json()
    runs = []

    for run in data.get("workflow_runs", []):
        runs.append({
            "id": run["id"],
            "name": run.get("name") or "Unnamed workflow",
            "number": run.get("run_number"),
            "branch": run.get("head_branch"),
            "commit": run.get("head_sha") or "",
            "status": run.get("status"),
            "conclusion": run.get("conclusion"),
            "event": run.get("event"),
            "created_at": run.get("created_at"),
            "url": run.get("html_url"),
        })

    return {
        "total_count": data.get("total_count", 0),
        "runs": runs,
    }

def get_workflow_jobs(
    repository_full_name: str,
    run_id: int,
) -> dict:
    """Retrieve jobs and steps for a GitHub Actions run."""

    if not re.fullmatch(
        r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+",
        repository_full_name,
    ):
        raise ValueError("Invalid repository identifier.")

    if not isinstance(run_id, int) or run_id <= 0:
        raise ValueError("Invalid workflow run ID.")

    api_url = (
        f"https://api.github.com/repos/"
        f"{repository_full_name}/actions/runs/{run_id}/jobs"
    )

    try:
        response = requests.get(
            api_url,
            headers=HEADERS,
            params={"per_page": 100},
            timeout=15,
            allow_redirects=False,
        )
    except requests.RequestException as exc:
        raise RuntimeError(
            "Could not retrieve workflow jobs."
        ) from exc

    if response.status_code == 404:
        raise RuntimeError("Workflow jobs not found.")

    if response.status_code in (403, 429):
        raise RuntimeError(
            "GitHub API rate limit or access restriction."
        )

    if response.status_code != 200:
        raise RuntimeError(
            f"GitHub returned HTTP {response.status_code}."
        )

    data = response.json()
    jobs = []

    for job in data.get("jobs", []):
        steps = []

        for step in job.get("steps") or []:
            steps.append({
                "number": step.get("number"),
                "name": step.get("name"),
                "status": step.get("status"),
                "conclusion": step.get("conclusion"),
            })

        jobs.append({
            "id": job["id"],
            "name": job.get("name") or "Unnamed job",
            "status": job.get("status"),
            "conclusion": job.get("conclusion"),
            "started_at": job.get("started_at"),
            "completed_at": job.get("completed_at"),
            "url": job.get("html_url"),
            "steps": steps,
        })

    return {
        "total_count": data.get("total_count", 0),
        "jobs": jobs,
    }

def get_job_logs(
    repository_full_name: str,
    job_id: int,
    token: str | None = None,
) -> dict:
    """Retrieve a preview of GitHub Actions job logs."""

    if not re.fullmatch(
        r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+",
        repository_full_name,
    ):
        raise ValueError("Invalid repository name.")

    if type(job_id) is not int or job_id <= 0:
        raise ValueError("Invalid job ID.")

    api_url = (
        f"https://api.github.com/repos/"
        f"{repository_full_name}/actions/jobs/{job_id}/logs"
    )

    max_download_bytes = 2_000_000
    max_display_chars = 30_000

    content = bytearray()
    truncated = False
    
    request_headers = HEADERS.copy()

    if token:
        request_headers["Authorization"] = f"Bearer {token}"

    try:
        with requests.get(
            api_url,
            headers=request_headers,
            timeout=(5, 30),
            stream=True,
        ) as response:

            if response.status_code == 404:
                raise RuntimeError(
                    "Job logs not found or no longer available."
                )

            if response.status_code in (403, 429):
                raise RuntimeError(
                    "GitHub access restricted or rate limit reached."
                )

            if response.status_code != 200:
                raise RuntimeError(
                    f"GitHub returned HTTP {response.status_code}."
                )

            for chunk in response.iter_content(
                chunk_size=8192
            ):
                if not chunk:
                    continue

                remaining = max_download_bytes - len(content)

                if len(chunk) > remaining:
                    content.extend(chunk[:remaining])
                    truncated = True
                    break

                content.extend(chunk)

    except requests.RequestException as exc:
        raise RuntimeError(
            "Could not download GitHub job logs."
        ) from exc

    full_text = content.decode(
        "utf-8",
        errors="replace",
    )

    log_preview = full_text[-max_display_chars:]

    keywords = (
        "error",
        "failed",
        "failure",
        "exception",
        "fatal",
    )

    interesting_lines = []

    for line in log_preview.splitlines():
        if any(word in line.lower() for word in keywords):
            interesting_lines.append(line[:500])

    return {
        "text": log_preview,
        "error_lines": interesting_lines[-20:],
        "truncated": truncated,
    }
