
import hashlib
import json

import streamlit as st

from agents.security_analyst import analyze_security_findings


# Fictional findings for our first test
DEMO_SEMGREP = [
    {
        "Rule": "demo.security.hardcoded-secret",
        "Severity": "WARNING",
        "File": "app/example.py",
        "Line": 12,
        "Message": "Possible hardcoded credential.",
    }
]

DEMO_TRIVY = [
    {
        "CVE / Advisory": "DEMO-ADVISORY-0001",
        "Package": "example-package",
        "Installed": "1.0.0",
        "Fixed": "1.0.1",
        "Severity": "HIGH",
    }
]


def show_security_analyst(
    manual_semgrep=None,
    manual_trivy=None,
    automatic_reports=None,
):
    """Display the Security Analyst interface."""

    st.divider()
    st.header("Security Analyst — AI Assessment")

    st.write(
        "Explain scanner-reported security findings "
        "using LangGraph and local Ollama Qwen3."
    )

    sources = {
        "Fictional demonstration": {
            "semgrep": DEMO_SEMGREP,
            "trivy": DEMO_TRIVY,
            "context": "demo",
        }
    }

    # Manually uploaded reports
    if manual_semgrep is not None or manual_trivy is not None:
        sources["Uploaded JSON reports"] = {
            "semgrep": (
                manual_semgrep.get("findings", [])
                if manual_semgrep else []
            ),
            "trivy": (
                manual_trivy.get("vulnerabilities", [])
                if manual_trivy else []
            ),
            "context": "manual",
        }

    # Automatically retrieved GitHub reports
    if automatic_reports is not None:
        sources["GitHub Actions artifacts"] = {
            "semgrep": (
                automatic_reports.get("semgrep") or {}
            ).get("findings", []),
            "trivy": (
                automatic_reports.get("trivy") or {}
            ).get("vulnerabilities", []),
            "context": automatic_reports.get("context"),
        }

    source = st.selectbox(
        "Select findings source",
        options=list(sources.keys()),
        key="security_analyst_source",
    )

    selected = sources[source]

    semgrep_findings = selected["semgrep"]
    trivy_findings = selected["trivy"]

    col1, col2 = st.columns(2)

    col1.metric(
        "Semgrep Findings",
        len(semgrep_findings),
    )

    col2.metric(
        "Trivy Vulnerabilities",
        len(trivy_findings),
    )

    has_findings = bool(
        semgrep_findings or trivy_findings
    )

    # Associate approval and results with exact evidence
    evidence_id = hashlib.sha256(
        json.dumps(
            {
                "source": source,
                "context": selected["context"],
                "semgrep": semgrep_findings,
                "trivy": trivy_findings,
            },
            sort_keys=True,
            default=str,
        ).encode("utf-8")
    ).hexdigest()[:16]

    if source == "Fictional demonstration":
        approved = True
        st.info(
            "This demonstration uses fictional "
            "security findings."
        )
    else:
        st.warning(
            "Scanner reports are untrusted data. "
            "Review findings for sensitive information "
            "before sending them to local Ollama."
        )

        approved = st.checkbox(
            "I reviewed these findings and approve "
            "local AI analysis.",
            value=False,
            key=f"security_approval_{evidence_id}",
        )

    if not has_findings:
        st.info(
            "No findings available to analyze. "
            "You can select the fictional demonstration "
            "to test the agent."
        )

    if st.button(
        "Analyze with Security Analyst",
        disabled=not has_findings or not approved,
    ):
        try:
            with st.spinner(
                "Security Analyst is examining the findings..."
            ):
                diagnosis = analyze_security_findings(
                    semgrep_findings,
                    trivy_findings,
                )

        except (ValueError, RuntimeError) as error:
            st.error(str(error))

        else:
            st.session_state.security_analyst_result = {
                "evidence_id": evidence_id,
                "diagnosis": diagnosis,
            }

    saved = st.session_state.get(
        "security_analyst_result"
    )

    if saved and saved["evidence_id"] == evidence_id:
        st.success("Security analysis completed!")

        st.text_area(
            "Security Analyst Assessment",
            value=saved["diagnosis"],
            height=350,
        )

        st.caption(
            "AI recommendations require verification. "
            "No code changes or fixes were executed."
        )
