# SecureFlow AI

**Local-first DevSecOps intelligence · GitHub Actions · Semgrep · Trivy · Multi-agent AI**

SecureFlow AI is a Streamlit-based PCD project that brings CI/CD inspection, security evidence, and AI-assisted release reviews into one workspace. It also includes a separate, research-oriented CVE prioritization module.

> **Status:** Development prototype. AI agent advice is read-only; it does not deploy, remediate, or approve releases. ML ranking scores are not exploitation probabilities.

## Platform preview

### Repository connection
Connect a GitHub repository and inspect its metadata and workflows.

![Repository connection](docs/screenshots/01-repository.png)

### CI/CD pipeline monitoring
Inspect GitHub Actions runs, jobs, status, commits, and logs.

![CI/CD pipelines](docs/screenshots/02-pipelines.png)

### Security Center
Load Semgrep and Trivy artifacts, inspect code findings and vulnerable dependencies, and check evidence coverage.

![Security Center](docs/screenshots/03-security-center.png)

### Coordinated AI review
The Security Analyst, Pipeline Doctor, and Release Advisor interpret the collected evidence while respecting the application's deterministic release policy and human-approval boundary.

![AI review](docs/screenshots/04-ai-review.png)

### CVE Intelligence (independent research module)
Look up a CVE using NVD, FIRST EPSS, and CISA KEV data. The app displays those external indicators separately from its experimental ML-based rankings.

![CVE Intelligence](docs/screenshots/05-cve-intelligence.png)

## Features

| Workspace | Function |
|---|---|
| Overview | Central entry point and workspace status |
| Repositories | GitHub repository connection and metadata |
| CI/CD Pipelines | Workflow run, job, and log inspection |
| Security Center | Semgrep and Trivy report ingestion and findings |
| AI Review | Coordinated analysis and human-gated release recommendations |
| CVE Intelligence | NVD/CVSS, EPSS, KEV lookups; research prioritization |
| Trivy ML Prioritizer | Experimental vulnerability ranking for scanner findings |

## Tech stack

Python · Streamlit · GitHub Actions · Semgrep · Trivy · LangGraph · local Ollama/Qwen models · scikit-learn · pandas

## Quick start (Windows)

Prerequisites: Python and Git. Install Ollama separately for local AI-agent inference; GitHub integration may require credentials with appropriate permissions.

```powershell
cd secureflow-ai
python -m venv .venv
.venv\Scripts\activate
python -m pip install -r requirements.txt
python -m streamlit run app/main.py
```

Open **http://localhost:8501**. Model artifacts and research datasets are **not included in the lightweight GitHub package**; ML functionality may require locally generated artifacts. The main DevSecOps workspace is kept separate from the ML module.

### Environment & security

Keep GitHub tokens, API keys, local secrets and other credentials in environment variables or an untracked `.streamlit/secrets.toml`. **Never commit them.** The `.gitignore` excludes secrets, local environments, model artifacts, datasets, and caches. Do not interpret an empty scan report as proof of security.

## Testing

```powershell
python -m pytest tests -q
```

The repository includes tests for GitHub integration, scanner adapters, agent orchestration, release policy and the ML research utilities. Passing tests are not claimed for this export; run them in your own environment.

## Repository structure

```text
app/
  agents/          # security, pipeline and release-review agents
  integrations/    # external vulnerability data
  services/        # GitHub, scanning, ML and release-policy services
  ui/              # Streamlit workspaces and styling
  main.py          # application entry point
.github/workflows/  # CI tests and scanner workflow
ml_training/        # independent ML experiments and scoring
 tests/             # unit and integration tests
 docs/screenshots/  # captured application pages
```

## Research and safety boundaries

- External EPSS probabilities, CVSS scores, CISA KEV catalog status, and custom-model ranking percentiles are **different signals** and must not be conflated.
- The experimental models have known historical-data limitations; they are not validated real-world exploitation probabilities.
- Automated analysis is advisory. Release approval remains with an authorized human.

## Project scope

Academic PCD / proof-of-concept. No license has been declared yet.
