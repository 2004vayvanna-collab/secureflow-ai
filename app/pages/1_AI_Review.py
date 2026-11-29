"""SecureFlow AI | Professional multi-agent review dashboard.

This page is automatically discovered by Streamlit's pages/ navigation.
Run from the project root: python -m streamlit run app/main.py
"""

import hashlib
import json

import streamlit as st

from app.agents.orchestrator import run_devsecops_review
from app.agents.release_advisor_ui import demo_evidence, github_release_evidence
from app.services.release_policy import evaluate_release


st.set_page_config(
    page_title="AI Review | SecureFlow AI",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Fixed CSS only: never interpolate repository content or AI output into HTML.
st.markdown(
    """
    <style>
      .block-container { max-width: 1250px; padding-top: 1.7rem; }
      .sf-hero {
        background: linear-gradient(110deg, #132840 0%, #0B3F45 100%);
        border: 1px solid #28505B; border-radius: 18px;
        padding: 26px 30px; margin: 0 0 20px;
      }
      .sf-eyebrow {
        font-size: 0.78rem; letter-spacing: 0.13em;
        color: #6EE7D2; font-weight: 700; margin-bottom: 8px;
      }
      .sf-hero h1 {
        color: #F8FAFC; font-size: 2.15rem;
        font-weight: 750; margin: 0 0 8px; line-height: 1.17;
      }
      .sf-hero p { color: #C2D8E2; margin: 0; font-size: 1rem; }
      div[data-testid="stMetric"] {
        background: #132035; border: 1px solid #2B3D55;
        border-radius: 14px; padding: 15px 18px;
      }
      div[data-testid="stMetricLabel"] { color: #C9D6E5; }
      div[data-testid="stMetricValue"] { color: #E7F7F4; }
      div[data-testid="stTabs"] button { font-weight: 600; }
    </style>
    """,
    unsafe_allow_html=True,
)

st.markdown(
    """
    <div class="sf-hero">
      <div class="sf-eyebrow">SECUREFLOW AI / DEVSECOPS COMMAND CENTER</div>
      <h1>Multi-Agent Review</h1>
      <p>One dashboard for CI/CD diagnostics, security findings and release readiness.</p>
    </div>
    """,
    unsafe_allow_html=True,
)

with st.sidebar:
    st.markdown("### 🛡️ SecureFlow AI")
    st.caption("Local-first · LangGraph · Ollama")
    st.divider()
    st.caption("**AI REVIEW**")
    st.write("Evidence → Policy → AI insights → Human decision")
    st.caption("This dashboard never deploys code or approves a release.")


DEMO_LOG = (
    "Run python -m pytest -v\n"
    "ModuleNotFoundError: No module named 'requests'\n"
    "ERROR: test collection interrupted\n"
    "Process completed with exit code 2."
)

DEMO_SEMGREP = {
    "Rule": "demo.security.hardcoded-credential",
    "File": "app/example.py",
    "Line": 12,
    "Severity": "WARNING",
    "Message": "Fictional possible hardcoded credential.",
}

DEMO_TRIVY = {
    "CVE / Advisory": "DEMO-ADVISORY-0001",
    "Package": "example-package",
    "Installed": "1.0.0",
    "Fixed": "1.0.1",
    "Severity": "HIGH",
}


def build_demo(scenario: str):
    """Return fictional test evidence and an optional fictional log."""
    evidence = demo_evidence("All checks passed")
    log = ""

    if scenario in ("CI failure", "Full incident"):
        evidence["tests"]["conclusion"] = "failure"
        log = DEMO_LOG

    if scenario in ("High-severity vulnerability", "Full incident"):
        evidence["semgrep"]["findings"] = [DEMO_SEMGREP.copy()]
        evidence["trivy"]["vulnerabilities"] = [DEMO_TRIVY.copy()]

    if scenario == "Missing Trivy evidence":
        evidence["trivy"] = None

    return evidence, log


def check_row(name: str, data: dict | None):
    if not isinstance(data, dict):
        return {"Check": name, "Conclusion": "missing", "Commit": "—"}
    return {
        "Check": name,
        "Conclusion": data.get("conclusion") or "unknown",
        "Commit": str(data.get("commit_sha") or "unknown")[:12],
    }


st.subheader("Review configuration")
mode = st.radio(
    "Evidence source",
    ["Fictional demonstration", "GitHub Actions"],
    horizontal=True,
    key="sf_review_mode",
)

if mode == "Fictional demonstration":
    scenario = st.selectbox(
        "Scenario",
        [
            "All checks passed",
            "CI failure",
            "High-severity vulnerability",
            "Full incident",
            "Missing Trivy evidence",
        ],
        key="sf_review_scenario",
    )
    evidence, job_log = build_demo(scenario)
    st.info("Demo mode: all findings and logs here are fictional.")
    approved = True

else:
    repository = st.session_state.get("repository")
    workflow_data = st.session_state.get("workflow_data")
    reports = st.session_state.get("automatic_security_data")

    evidence, warning = github_release_evidence(
        repository, workflow_data, reports
    )

    if warning:
        st.warning(warning)

    if evidence is None:
        st.info(
            "Open the main page, analyze a repository, and retrieve "
            "its Semgrep and Trivy artifacts. Then return here."
        )
        st.stop()

    selected_context = reports.get("context") if reports else None
    st.caption(f"Selected GitHub security run: {selected_context}")

    job_log = st.text_area(
        "Optional: paste a reviewed CI/CD error excerpt",
        height=110,
        placeholder="Do not paste credentials, tokens or private data.",
        key="sf_review_log",
    )
    approved = st.checkbox(
        "I reviewed the evidence for sensitive information and "
        "authorize local Ollama analysis.",
        value=False,
        key="sf_review_approval",
    )


# Calculate and display authoritative policy BEFORE running AI.
policy = evaluate_release(evidence)
semgrep = evidence.get("semgrep") or {}
trivy = evidence.get("trivy") or {}
tests = evidence.get("tests") or {}

semgrep_findings = semgrep.get("findings")
trivy_findings = trivy.get("vulnerabilities")

c1, c2, c3, c4 = st.columns(4)
c1.metric("Python tests", tests.get("conclusion") or "Missing")
c2.metric(
    "Semgrep findings",
    len(semgrep_findings) if isinstance(semgrep_findings, list) else "—",
)
c3.metric(
    "Trivy vulnerabilities",
    len(trivy_findings) if isinstance(trivy_findings, list) else "—",
)
c4.metric("Release status", policy["status"])

st.write("")
if policy["status"] == "BLOCKED":
    st.error("Release blocked by deterministic policy. No deployment is authorized.")
elif policy["status"] == "INCOMPLETE":
    st.warning("Release evidence is incomplete or not fully verified.")
else:
    st.info("Automated checks satisfy the policy. Human review is still required.")

fingerprint = hashlib.sha256(
    json.dumps(
        {"mode": mode, "evidence": evidence, "job_log": job_log},
        sort_keys=True,
        default=str,
    ).encode("utf-8")
).hexdigest()

st.write("")
if st.button(
    "▶ Run Multi-Agent Review",
    type="primary",
    use_container_width=True,
    disabled=not approved,
):
    try:
        with st.spinner("Running read-only local AI analysis..."):
            result = run_devsecops_review(
                evidence,
                job_log=job_log,
                approved_for_local_ai=approved,
            )
        st.session_state["sf_multi_review_result"] = {
            "fingerprint": fingerprint,
            "result": result,
        }
    except (ValueError, RuntimeError) as exc:
        st.error(f"Review couldn't finish: {exc}")

saved = st.session_state.get("sf_multi_review_result")
review = (
    saved["result"]
    if saved and saved.get("fingerprint") == fingerprint
    else None
)

overview_tab, agents_tab, evidence_tab = st.tabs(
    ["📊 Overview", "🧠 Agent insights", "📁 Evidence"]
)

with overview_tab:
    left, right = st.columns([1.2, 1])
    with left:
        st.subheader("Policy findings")
        with st.container(border=True):
            for title, values in (
                ("Blockers", policy["blockers"]),
                ("Missing evidence", policy["missing_evidence"]),
                ("Observations", policy["observations"]),
            ):
                st.markdown(f"**{title}**")
                if values:
                    for item in values:
                        st.write(f"• {item}")
                else:
                    st.caption("None")
        st.caption("The policy decision is made by Python, not the language model.")

    with right:
        st.subheader("Evidence consistency")
        st.dataframe(
            [
                check_row("Unit tests", evidence.get("tests")),
                check_row("Semgrep", evidence.get("semgrep")),
                check_row("Trivy", evidence.get("trivy")),
            ],
            hide_index=True,
            use_container_width=True,
        )
        st.caption("All checks must refer to the candidate commit.")

with agents_tab:
    if review is None:
        st.info("Run Multi-Agent Review to see the agents' analyses.")
    else:
        for label, key in (
            ("Pipeline Doctor", "pipeline_diagnosis"),
            ("Security Analyst", "security_assessment"),
            ("Release Advisor", "release_explanation"),
        ):
            with st.container(border=True):
                st.subheader(label)
                content = review.get(key)
                if content:
                    st.markdown(content)
                else:
                    st.caption("Skipped or unavailable for this evidence.")

        for error in review.get("errors", []):
            st.warning(error)
        st.caption("AI analysis may be inaccurate. No fixes were executed.")

with evidence_tab:
    with st.container(border=True):
        st.markdown("**Release candidate**")
        st.code(policy["candidate_sha"], language="text")
        st.write("Evidence source:", mode)
        st.write("Required human approval:", policy["human_approval_required"])
        st.write("Semgrep findings:",
                 len(semgrep_findings) if isinstance(semgrep_findings, list) else "Not available")
        st.write("Trivy vulnerabilities:",
                 len(trivy_findings) if isinstance(trivy_findings, list) else "Not available")
        st.caption(
            "A missing scan must not be treated as a clean scan. "
            "Results refer only to the selected commit and report set."
        )

st.divider()
st.caption("SecureFlow AI · Local-first DevSecOps · Human-controlled releases")
