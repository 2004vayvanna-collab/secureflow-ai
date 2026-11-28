
import hashlib

import streamlit as st

from agents.pipeline_doctor import analyze_job_log


DEMO_LOG = """
Run python -m pytest -v

ImportError while importing test module.

ModuleNotFoundError: No module named 'requests'

ERROR: test collection interrupted

Process completed with exit code 2.
"""


def show_pipeline_doctor(
    repository: str,
    job_id: int,
    log_text: str,
):
    """Display Pipeline Doctor inside Streamlit."""

    st.divider()
    st.subheader("Pipeline Doctor — AI Diagnosis")

    st.write(
        "Analyze CI/CD errors using our local "
        "LangGraph agent and Ollama Qwen3 model."
    )

    use_demo = st.checkbox(
        "Use fictional test log",
        value=True,
        key="doctor_use_demo",
    )

    if use_demo:
        selected_log = DEMO_LOG
        approved = True
        st.info("Using fictional test data.")

    else:
        selected_log = log_text

        approved = st.checkbox(
            "I reviewed this log for secrets "
            "and approve local AI analysis.",
            key="doctor_log_approval",
        )

    # Identify the exact evidence being analyzed.
    fingerprint = hashlib.sha256(
        selected_log.encode("utf-8")
    ).hexdigest()

    context = (
        repository,
        job_id,
        use_demo,
        fingerprint,
    )

    if st.button(
        "Analyze with Pipeline Doctor",
        disabled=not approved,
    ):

        try:
            with st.spinner(
                "Pipeline Doctor is analyzing the log..."
            ):
                diagnosis = analyze_job_log(
                    selected_log
                )

        except (ValueError, RuntimeError) as error:
            st.error(str(error))

        else:
            st.session_state.doctor_result = {
                "context": context,
                "diagnosis": diagnosis,
            }

    saved = st.session_state.get("doctor_result")

    if saved and saved["context"] == context:

        st.success("AI analysis completed!")

        st.text_area(
            "Pipeline Doctor Diagnosis",
            value=saved["diagnosis"],
            height=300,
        )

        st.caption(
            "AI suggestions require verification. "
            "No commands or fixes were executed."
        )
