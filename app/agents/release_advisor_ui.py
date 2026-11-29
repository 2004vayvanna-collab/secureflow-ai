
import hashlib
import json
from copy import deepcopy

import streamlit as st

from app.services.release_policy import evaluate_release
from app.agents.release_advisor import run_release_advisor


# ==========================================
# FICTIONAL EVIDENCE FOR TESTING
# ==========================================

def demo_evidence(scenario):
    sha = "fictional-demo-commit"

    evidence = {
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

    if scenario == "Critical vulnerability":
        evidence["trivy"]["vulnerabilities"] = [
            {"Severity": "CRITICAL"}
        ]

    elif scenario == "Missing Trivy evidence":
        evidence["trivy"] = None

    return evidence


# ==========================================
# BUILD EVIDENCE FROM GITHUB
# ==========================================

def github_release_evidence(repository, workflow_data, reports):
    """Associate tests and security reports with one commit."""

    if not repository or not workflow_data or not reports:
        return None, "Retrieve GitHub security reports first."

    context = reports.get("context")

    if (
        not isinstance(context, (tuple, list))
        or len(context) != 2
        or context[0] != repository["name"]
    ):
        return None, "Security reports belong to another repository."

    runs = workflow_data.get("runs", [])

    # Identify the exact security workflow run
    security_run = next(
        (
            run for run in runs
            if run["id"] == context[1]
            and "security" in run["name"].lower()
        ),
        None,
    )

    if security_run is None:
        return None, "The matching security run is unavailable."

    sha = security_run.get("commit")

    if not sha:
        return None, "Commit identifier is unavailable."

    evidence = {
        "candidate_sha": sha,
        "tests": None,
        "semgrep": None,
        "trivy": None,
    }

    # Find the Python Tests workflow for the same commit
    test_run = next(
        (
            run for run in runs
            if run.get("commit") == sha
            and run.get("name", "").lower()
            == "python unit tests"
        ),
        None,
    )

    if test_run is not None:
        evidence["tests"] = {
            "commit_sha": sha,
            "conclusion": test_run.get("conclusion"),
        }

    # A successful security workflow means its required
    # Semgrep and Trivy jobs completed successfully.
    # For a failed/incomplete workflow we cannot infer
    # which individual scanner succeeded.
    security_success = (
        security_run.get("status") == "completed"
        and security_run.get("conclusion") == "success"
    )

    if not security_success:
        return evidence, (
            "The security workflow did not complete "
            "successfully. Individual scanner results "
            "cannot be confirmed."
        )

    semgrep = reports.get("semgrep")
    trivy = reports.get("trivy")

    if isinstance(semgrep, dict):
        evidence["semgrep"] = {
            "commit_sha": sha,
            "conclusion": "success",
            "findings": semgrep["findings"],
            "scan_errors": semgrep["scan_errors"],
        }

    if isinstance(trivy, dict):
        evidence["trivy"] = {
            "commit_sha": sha,
            "conclusion": "success",
            "dependency_inventory_found": (
                trivy["dependency_inventory_found"]
            ),
            "vulnerabilities": trivy["vulnerabilities"],
        }

    return evidence, None


# ==========================================
# STREAMLIT INTERFACE
# ==========================================

def show_release_advisor(repository, workflow_data, reports):
    st.divider()
    st.header("Release Advisor")

    st.write(
        "Evaluate release readiness using deterministic "
        "rules, with optional local AI explanation."
    )

    mode = st.selectbox(
        "Evidence source",
        ["Fictional demonstration", "GitHub Actions"],
        key="release_advisor_mode",
    )

    if mode == "Fictional demonstration":
        scenario = st.selectbox(
            "Select a scenario",
            [
                "All checks passed",
                "Critical vulnerability",
                "Missing Trivy evidence",
            ],
            key="release_demo_scenario",
        )

        evidence = demo_evidence(scenario)

        st.info("Using fictional evidence, not a real release.")

    else:
        evidence, warning = github_release_evidence(
            repository,
            workflow_data,
            reports,
        )

        if warning:
            st.warning(warning)

        if evidence is None:
            return

    # Python determines the authoritative status.
    policy = evaluate_release(evidence)
    status = policy["status"]

    st.caption(
        f"Candidate commit: {policy['candidate_sha'][:12]}"
    )

    if status == "BLOCKED":
        st.error("Release policy: BLOCKED")

    elif status == "INCOMPLETE":
        st.warning("Release policy: INCOMPLETE")

    else:
        st.info("Release policy: REVIEW_REQUIRED")

    st.write("**Blockers:**", policy["blockers"])
    st.write(
        "**Missing evidence:**",
        policy["missing_evidence"],
    )
    st.write(
        "**Observations:**",
        policy["observations"],
    )

    st.write(
        "**Human approval required:**",
        policy["human_approval_required"],
    )

    # Prevent results from being confused across runs.
    fingerprint = hashlib.sha256(
        json.dumps(
            evidence, sort_keys=True
        ).encode("utf-8")
    ).hexdigest()

    if st.button("Explain with Release Advisor"):
        try:
            with st.spinner(
                "Qwen3 is explaining the policy result..."
            ):
                result = run_release_advisor(evidence)

            st.session_state.release_advisor_result = {
                "fingerprint": fingerprint,
                "explanation": result["explanation"],
            }

        except (ValueError, RuntimeError) as error:
            st.error(str(error))

    saved = st.session_state.get(
        "release_advisor_result"
    )

    if saved and saved["fingerprint"] == fingerprint:
        st.subheader("AI Explanation")
        st.markdown(saved["explanation"])

    st.caption(
        "This tool never approves or executes deployments. "
        "A human must review the release decision."
    )

