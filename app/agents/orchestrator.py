
from typing import TypedDict

from langgraph.graph import StateGraph, START, END

from app.services.release_policy import evaluate_release
from app.agents.pipeline_doctor import analyze_job_log
from app.agents.security_analyst import analyze_security_findings
from app.agents.release_advisor import explain_release_policy


class ReviewState(TypedDict, total=False):
    evidence: dict
    job_log: str
    policy: dict
    pipeline_diagnosis: str | None
    security_assessment: str | None
    release_explanation: str | None
    errors: list[str]


def get_findings(state):
    """Extract findings from the release evidence."""

    evidence = state["evidence"]
    semgrep = evidence.get("semgrep")
    trivy = evidence.get("trivy")

    semgrep = semgrep if isinstance(semgrep, dict) else {}
    trivy = trivy if isinstance(trivy, dict) else {}

    code_findings = semgrep.get("findings")
    dependency_findings = trivy.get("vulnerabilities")

    if not isinstance(code_findings, list):
        code_findings = []

    if not isinstance(dependency_findings, list):
        dependency_findings = []

    return code_findings, dependency_findings


# NODE 1: Evaluate release rules
def check_policy(state: ReviewState) -> dict:
    return {
        "policy": evaluate_release(state["evidence"])
    }


# NODE 2: Diagnose CI/CD failure
def run_pipeline_doctor(state: ReviewState) -> dict:
    try:
        return {
            "pipeline_diagnosis": analyze_job_log(
                state["job_log"]
            )
        }
    except RuntimeError:
        return {
            "errors": state.get("errors", []) + [
                "Pipeline Doctor could not complete."
            ]
        }


# NODE 3: Explain security findings
def run_security_analyst(state: ReviewState) -> dict:
    semgrep, trivy = get_findings(state)

    try:
        return {
            "security_assessment": analyze_security_findings(
                semgrep, trivy
            )
        }
    except RuntimeError:
        return {
            "errors": state.get("errors", []) + [
                "Security Analyst could not complete."
            ]
        }


# NODE 4: Explain the fixed policy
def run_release_advisor(state: ReviewState) -> dict:
    try:
        result = explain_release_policy({
            "policy": state["policy"]
        })

        return {
            "release_explanation": result["explanation"]
        }

    except RuntimeError:
        return {
            "errors": state.get("errors", []) + [
                "Release Advisor could not complete."
            ]
        }


# CONDITIONAL ROUTING
def after_policy(state: ReviewState) -> str:
    if state.get("job_log", "").strip():
        return "pipeline"

    semgrep, trivy = get_findings(state)
    return "security" if semgrep or trivy else "release"


def after_pipeline(state: ReviewState) -> str:
    semgrep, trivy = get_findings(state)
    return "security" if semgrep or trivy else "release"


# BUILD THE MULTI-AGENT GRAPH
builder = StateGraph(ReviewState)

builder.add_node("policy", check_policy)
builder.add_node("pipeline", run_pipeline_doctor)
builder.add_node("security", run_security_analyst)
builder.add_node("release", run_release_advisor)

builder.add_edge(START, "policy")

builder.add_conditional_edges(
    "policy",
    after_policy,
    {
        "pipeline": "pipeline",
        "security": "security",
        "release": "release",
    },
)

builder.add_conditional_edges(
    "pipeline",
    after_pipeline,
    {
        "security": "security",
        "release": "release",
    },
)

builder.add_edge("security", "release")
builder.add_edge("release", END)

review_graph = builder.compile()


def run_devsecops_review(
    evidence: dict,
    job_log: str = "",
    *,
    approved_for_local_ai: bool = False,
) -> dict:
    """Run a coordinated, read-only DevSecOps review."""

    if not isinstance(evidence, dict):
        raise ValueError("Invalid release evidence.")

    if not isinstance(job_log, str):
        raise ValueError("Job log must be text.")

    semgrep = evidence.get("semgrep")
    trivy = evidence.get("trivy")

    findings_present = (
        isinstance(semgrep, dict)
        and bool(semgrep.get("findings"))
    ) or (
        isinstance(trivy, dict)
        and bool(trivy.get("vulnerabilities"))
    )

    if (
        job_log.strip() or findings_present
    ) and not approved_for_local_ai:
        raise ValueError(
            "Review the log and security findings "
            "before authorizing local AI analysis."
        )

    result = review_graph.invoke({
        "evidence": evidence,
        "job_log": job_log,
        "errors": [],
    })

    return {
        "policy": result["policy"],
        "pipeline_diagnosis": result.get(
            "pipeline_diagnosis"
        ),
        "security_assessment": result.get(
            "security_assessment"
        ),
        "release_explanation": result.get(
            "release_explanation"
        ),
        "errors": result.get("errors", []),
    }
