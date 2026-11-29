
import streamlit as st
from services.semgrep_service import parse_semgrep_report

from services.trivy_service import parse_trivy_report


import os

from services.github_artifacts_service import (
    get_run_artifacts,
    download_artifact_json,
)

from services.github_service import (
    get_public_repository,
    get_workflow_runs,
    get_workflow_jobs,
    get_job_logs,
)


from agents.pipeline_doctor_ui import show_pipeline_doctor

from agents.security_analyst_ui import show_security_analyst

from app.agents.release_advisor_ui import show_release_advisor

# ==========================================
# PAGE CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="SecureFlow AI",
    page_icon="🛡️",
    layout="wide",
)

st.title("🛡️ SecureFlow AI")
st.subheader("Intelligent DevSecOps Platform")

st.write(
    "A platform combining DevOps, DevSecOps, "
    "AI Agents, and Machine Learning."
)

st.divider()


# ==========================================
# PLATFORM MODULES
# ==========================================

col1, col2 = st.columns(2)

with col1:
    st.header("DevSecOps Intelligence")
    st.write("GitHub Actions monitoring")
    st.write("Semgrep and Trivy security analysis")
    st.write("LangGraph AI Agents")

with col2:
    st.header("Exploit Intelligence")
    st.write("CVE vulnerability analysis")
    st.write("Custom-trained ML model")
    st.write("CVSS, EPSS and CISA KEV")

st.divider()


# ==========================================
# SESSION STATE
# ==========================================

if "repository" not in st.session_state:
    st.session_state.repository = None

if "workflow_data" not in st.session_state:
    st.session_state.workflow_data = None

if "jobs_data" not in st.session_state:
    st.session_state.jobs_data = None

if "jobs_run_id" not in st.session_state:
    st.session_state.jobs_run_id = None

if "job_log_data" not in st.session_state:
    st.session_state.job_log_data = None

if "job_log_id" not in st.session_state:
    st.session_state.job_log_id = None


# ==========================================
# GITHUB REPOSITORY ANALYZER
# ==========================================

st.header("GitHub Repository Analyzer")

st.write(
    "Enter a public GitHub repository URL "
    "to retrieve its information and CI/CD history."
)

with st.form("repository_form"):

    repo_url = st.text_input(
        "GitHub Repository URL",
        placeholder="https://github.com/owner/repository",
    )

    submitted = st.form_submit_button(
        "Analyze Repository"
    )


# ==========================================
# FETCH REPOSITORY AND WORKFLOWS
# ==========================================

if submitted:

    # Clear previous repository results
    st.session_state.repository = None
    st.session_state.workflow_data = None
    st.session_state.jobs_data = None
    st.session_state.jobs_run_id = None
    st.session_state.job_log_data = None
    st.session_state.job_log_id = None

    try:
        with st.spinner("Connecting to GitHub..."):

            repo = get_public_repository(repo_url)

            st.session_state.repository = repo

    except (ValueError, RuntimeError) as error:
        st.error(str(error))

    else:
        try:
            with st.spinner("Loading workflow runs..."):

                workflow_result = get_workflow_runs(
                    repo["name"],
                    limit=10,
                )

                st.session_state.workflow_data = (
                    workflow_result
                )

        except (ValueError, RuntimeError) as error:
            st.warning(
                f"Repository loaded, but workflow "
                f"data is unavailable: {error}"
            )


# ==========================================
# DISPLAY REPOSITORY INFORMATION
# ==========================================

repo = st.session_state.repository
workflow_data = st.session_state.workflow_data

if repo is not None:

    st.success("Repository retrieved successfully!")

    st.subheader(repo["name"])

    st.write(
        repo["description"]
        or "No description available."
    )

    col1, col2, col3 = st.columns(3)

    col1.metric(
        "Stars",
        repo["stars"],
    )

    col2.metric(
        "Forks",
        repo["forks"],
    )

    col3.metric(
        "Language",
        repo["language"] or "Unknown",
    )

    st.write(
        "Default branch:",
        repo["default_branch"],
    )

    st.link_button(
        "Open Repository",
        repo["url"],
    )

    st.divider()


    # ======================================
    # GITHUB ACTIONS WORKFLOW RUNS
    # ======================================

    st.header("CI/CD — GitHub Actions")

    if workflow_data is None:

        st.info(
            "Workflow information is not available."
        )

    else:

        runs = workflow_data["runs"]

        st.metric(
            "Total Workflow Runs",
            workflow_data["total_count"],
        )

        if not runs:

            st.info(
                "No GitHub Actions workflow runs found."
            )

        else:

            run_rows = []

            for run in runs:

                run_rows.append({
                    "Workflow": run["name"],
                    "Run #": run["number"],
                    "Branch": run["branch"] or "Unknown",
                    "Status": run["status"] or "Unknown",
                    "Result": run["conclusion"] or "Pending",
                    "Commit": run["commit"][:7],
                    "Created (UTC)": run["created_at"],
                    "GitHub": run["url"],
                })

            st.dataframe(
                run_rows,
                hide_index=True,
                use_container_width=True,
                column_config={
                    "GitHub": st.column_config.LinkColumn(
                        "GitHub",
                        display_text="Open",
                    ),
                },
            )

            st.divider()


            # ==============================
            # WORKFLOW RUN SELECTION
            # ==============================

            st.subheader("Inspect a Workflow Run")

            run_lookup = {
                run["id"]: run
                for run in runs
            }

            selected_run_id = st.selectbox(
                "Select a workflow run",
                options=list(run_lookup.keys()),
                format_func=lambda run_id: (
                    f"{run_lookup[run_id]['name']} "
                    f"#{run_lookup[run_id]['number']} "
                    f"({run_lookup[run_id]['conclusion'] or 'Pending'})"
                ),
                key=f"run_{repo['name']}",
            )

            if st.button("Load Jobs"):

                st.session_state.jobs_data = None
                st.session_state.jobs_run_id = None
                st.session_state.job_log_data = None
                st.session_state.job_log_id = None

                try:

                    with st.spinner(
                        "Loading workflow jobs..."
                    ):

                        jobs_result = get_workflow_jobs(
                            repo["name"],
                            selected_run_id,
                        )

                    st.session_state.jobs_data = (
                        jobs_result
                    )

                    st.session_state.jobs_run_id = (
                        selected_run_id
                    )

                except (ValueError, RuntimeError) as error:

                    st.error(str(error))


            # ==============================
            # DISPLAY WORKFLOW JOBS
            # ==============================

            jobs_result = st.session_state.jobs_data

            if (
                jobs_result is not None
                and st.session_state.jobs_run_id
                == selected_run_id
            ):

                jobs = jobs_result["jobs"]

                st.subheader("Workflow Jobs")

                st.metric(
                    "Total Jobs",
                    jobs_result["total_count"],
                )

                if not jobs:

                    st.info(
                        "No jobs found for this workflow run."
                    )

                else:

                    job_rows = []

                    for job in jobs:

                        job_rows.append({
                            "Job": job["name"],
                            "Status": job["status"] or "Unknown",
                            "Result": job["conclusion"] or "Pending",
                            "Started": job["started_at"],
                            "Completed": job["completed_at"],
                            "GitHub": job["url"],
                        })

                    st.dataframe(
                        job_rows,
                        hide_index=True,
                        use_container_width=True,
                        column_config={
                            "GitHub": st.column_config.LinkColumn(
                                "GitHub",
                                display_text="Open",
                            ),
                        },
                    )

                    st.divider()


                    # ==========================
                    # INDIVIDUAL JOB SELECTION
                    # ==========================

                    st.subheader("Inspect Job Steps")

                    job_lookup = {
                        job["id"]: job
                        for job in jobs
                    }

                    selected_job_id = st.selectbox(
                        "Select a job",
                        options=list(job_lookup.keys()),
                        format_func=lambda job_id: (
                            job_lookup[job_id]["name"]
                        ),
                        key=(
                            f"job_{repo['name']}_"
                            f"{selected_run_id}"
                        ),
                    )

                    selected_job = job_lookup[
                        selected_job_id
                    ]

                    st.write(
                        "**Selected job:**",
                        selected_job["name"],
                    )

                    st.write(
                        "**Job result:**",
                        selected_job["conclusion"] or "Pending",
                    )

                    steps = selected_job["steps"]

                    if steps:

                        step_rows = []

                        for step in steps:

                            step_rows.append({
                                "Step #": step["number"],
                                "Step": step["name"],
                                "Status": step["status"],
                                "Result": (
                                    step["conclusion"]
                                    or "Pending"
                                ),
                            })

                        st.dataframe(
                            step_rows,
                            hide_index=True,
                            use_container_width=True,
                        )

                    else:

                        st.info(
                            "No step information available."
                        )

                    st.divider()


                    # ==========================
                    # JOB LOG VIEWER
                    # ==========================

                    st.subheader("Job Log Viewer")

                    st.write(
                        "Retrieve the execution logs "
                        "of the selected GitHub Actions job."
                    )

                    if st.button("Load Job Logs"):

                        st.session_state.job_log_data = None
                        st.session_state.job_log_id = None

                        try:

                            with st.spinner(
                                "Downloading job logs..."
                            ):

                                
                                log_result = get_job_logs(
                                    repo["name"],
                                    selected_job_id,
                                    token=st.secrets.get(
                                        "GITHUB_TOKEN"
                                    ),
                                )


                            st.session_state.job_log_data = (
                                log_result
                            )

                            st.session_state.job_log_id = (
                                selected_job_id
                            )

                        except (ValueError, RuntimeError) as error:

                            st.error(str(error))


                    # ==========================
                    # DISPLAY JOB LOGS
                    # ==========================

                    log_result = st.session_state.job_log_data

                    if (
                        log_result is not None
                        and st.session_state.job_log_id
                        == selected_job_id
                    ):

                        if log_result["truncated"]:

                            st.warning(
                                "This log is too large. "
                                "Only a partial preview "
                                "was downloaded."
                            )

                        st.subheader(
                            "Potential Error Messages"
                        )

                        if log_result["error_lines"]:

                            st.code(
                                "\n".join(
                                    log_result["error_lines"]
                                ),
                                language="text",
                            )

                        else:

                            st.info(
                                "No error keywords found "
                                "in the downloaded log preview."
                            )

                        st.subheader(
                            "Job Log Preview"
                        )


                        st.code(
                            log_result["text"],
                            language="text",
                        )

                        # ==========================
                        # PIPELINE DOCTOR AI
                        # ==========================

                        show_pipeline_doctor(
                            repository=repo["name"],
                            job_id=selected_job_id,
                            log_text=log_result["text"],
                        )
manual_semgrep = None
manual_trivy = None


# ==========================================
# SEMGREP SECURITY CENTER
# ==========================================

st.divider()
st.header("Security Center")
st.subheader("Semgrep Security Report")

uploaded_file = st.file_uploader(
    "Upload semgrep-report.json",
    type=["json"],
)

if uploaded_file is not None:
    try:
        report = parse_semgrep_report(
            uploaded_file.getvalue()
        )
        manual_semgrep = report
    except ValueError as error:
        st.error(str(error))
    else:
        st.success("Semgrep report loaded!")

        col1, col2, col3 = st.columns(3)

        col1.metric(
            "Findings",
            report["total_findings"]
        )

        col2.metric(
            "Affected Files",
            report["affected_files"]
        )

        col3.metric(
            "Scanner Errors",
            len(report["scan_errors"])
        )

        st.subheader("Severity Distribution")

        if report["severity_counts"]:
            st.dataframe(
                [
                    {"Severity": severity, "Count": count}
                    for severity, count
                    in report["severity_counts"].items()
                ],
                hide_index=True,
            )

        st.subheader("Security Findings")

        if report["findings"]:
            st.dataframe(
                report["findings"],
                hide_index=True,
            )
        else:
            st.info(
                "No findings reported under the "
                "selected Semgrep rules."
            )

        if report["scan_errors"]:
            st.warning("Semgrep reported scanner errors.")
            for error in report["scan_errors"]:
                st.text(error)

        st.caption(
            "A successful scan or zero findings "
            "does not guarantee vulnerability-free code."
        )

# ==========================================
# TRIVY DEPENDENCY SECURITY DASHBOARD
# ==========================================

st.divider()

st.header("Trivy Dependency Analysis")

st.write(
    "Upload the Trivy JSON report generated "
    "by our GitHub Actions security workflow."
)

uploaded_trivy = st.file_uploader(
    "Upload trivy-report.json",
    type=["json"],
    key="trivy_report_upload",
)

if uploaded_trivy is not None:

    try:
        trivy_data = parse_trivy_report(
            uploaded_trivy.getvalue()
        )
        manual_trivy = trivy_data

    except ValueError as error:
        st.error(str(error))

    else:
        st.success("Trivy report loaded successfully!")

        # --------------------------
        # SUMMARY METRICS
        # --------------------------

        col1, col2, col3 = st.columns(3)

        col1.metric(
            "Packages Identified",
            trivy_data["package_count"],
        )

        col2.metric(
            "Vulnerabilities",
            trivy_data["vulnerability_count"],
        )

        col3.metric(
            "Python Scan Targets",
            len(trivy_data["targets"]),
        )

        st.caption(
            "Trivy version: "
            f"{trivy_data['scanner_version']}"
        )

        st.divider()

        # --------------------------
        # DEPENDENCY INVENTORY
        # --------------------------

        st.subheader("Identified Dependencies")

        if trivy_data["dependency_inventory_found"]:

            st.dataframe(
                trivy_data["packages"],
                hide_index=True,
                use_container_width=True,
            )

        else:
            st.warning(
                "No Python dependency inventory was "
                "identified. Vulnerability coverage "
                "cannot be confirmed."
            )

        st.divider()

        # --------------------------
        # VULNERABILITY ANALYSIS
        # --------------------------

        st.subheader("Dependency Vulnerabilities")

        vulnerabilities = trivy_data[
            "vulnerabilities"
        ]

        if vulnerabilities:

            st.dataframe(
                vulnerabilities,
                hide_index=True,
                use_container_width=True,
            )

            st.subheader("Severity Distribution")

            severity_rows = [
                {
                    "Severity": severity,
                    "Count": count,
                }
                for severity, count
                in trivy_data["severity_counts"].items()
            ]

            st.dataframe(
                severity_rows,
                hide_index=True,
            )

        elif trivy_data["dependency_inventory_found"]:

            st.info(
                "Trivy reported no known vulnerabilities "
                "for the identified Python dependencies."
            )

        st.caption(
            "No reported vulnerabilities does not "
            "guarantee that the dependencies are secure."
        )

# ==========================================
# AUTOMATIC SECURITY REPORT RETRIEVAL
# ==========================================

if "automatic_security_data" not in st.session_state:
    st.session_state.automatic_security_data = None

active_security_context = None

st.divider()
st.header("Automatic Security Report Retrieval")

repo = st.session_state.repository
workflow_data = st.session_state.workflow_data

if repo is None or workflow_data is None:
    st.info("Analyze a GitHub repository first.")

else:
    security_runs = [
        run for run in workflow_data["runs"]
        if "security" in run["name"].lower()
    ]

    if not security_runs:
        st.warning(
            "No security workflow runs found among "
            "the recently retrieved runs."
        )

    else:
        run_lookup = {
            run["id"]: run
            for run in security_runs
        }

        selected_run = st.selectbox(
            "Select security workflow run",
            options=list(run_lookup.keys()),
            format_func=lambda run_id: (
                f"{run_lookup[run_id]['name']} "
                f"#{run_lookup[run_id]['number']}"
            ),
            key="security_artifact_run",
        )

        active_security_context = (
            repo["name"],
            selected_run,
        )


        if st.button("Retrieve Security Reports"):
            
            st.session_state.automatic_security_data = {
                "context": active_security_context,
                "semgrep": None,
                "trivy": None,
            }

            token = st.secrets.get("GITHUB_TOKEN")

            try:
                with st.spinner("Connecting to GitHub Actions..."):
                    artifacts = get_run_artifacts(
                        repo["name"],
                        selected_run,
                        token,
                    )

                report_types = [
                    (
                        "Semgrep",
                        "semgrep-security-report",
                        "semgrep-report.json",
                        parse_semgrep_report,
                    ),
                    (
                        "Trivy",
                        "trivy-security-report",
                        "trivy-report.json",
                        parse_trivy_report,
                    ),
                ]

                for (
                    scanner,
                    artifact_name,
                    filename,
                    parser,
                ) in report_types:

                    matches = [
                        artifact
                        for artifact in artifacts
                        if artifact["name"] == artifact_name
                        and not artifact.get("expired", False)
                    ]

                    if not matches:
                        st.warning(
                            f"{scanner}: no available artifact "
                            "for this run."
                        )
                        continue

                    raw_json = download_artifact_json(
                        repo["name"],
                        matches[0]["id"],
                        filename,
                        token,
                    )

                    result = parser(raw_json)

                    st.session_state.automatic_security_data[
                        scanner.lower()
                    ] = result


                    st.subheader(f"{scanner} Results")

                    if scanner == "Semgrep":
                        st.metric(
                            "Findings",
                            result["total_findings"],
                        )

                        st.metric(
                            "Scanner Errors",
                            len(result["scan_errors"]),
                        )

                        if result["findings"]:
                            st.dataframe(
                                result["findings"],
                                hide_index=True,
                            )

                    else:
                        st.metric(
                            "Packages",
                            result["package_count"],
                        )

                        st.metric(
                            "Vulnerabilities",
                            result["vulnerability_count"],
                        )

                        if result["packages"]:
                            st.dataframe(
                                result["packages"],
                                hide_index=True,
                            )

                        if result["vulnerabilities"]:
                            st.dataframe(
                                result["vulnerabilities"],
                                hide_index=True,
                            )

                        if not result["dependency_inventory_found"]:
                            st.warning(
                                "No Python dependency inventory found."
                            )

                st.caption(
                    "Results come from the selected workflow "
                    "run, not necessarily the latest commit."
                )

            except (ValueError, RuntimeError) as error:
                st.error(str(error))

# ==========================================
# SECURITY ANALYST AI INTERFACE
# ==========================================

automatic_reports = st.session_state.get(
    "automatic_security_data"
)

# Use automatic reports only for the selected run
if automatic_reports is not None:
    if (
        automatic_reports["context"]
        != active_security_context
    ):
        automatic_reports = None

show_security_analyst(
    manual_semgrep=manual_semgrep,
    manual_trivy=manual_trivy,
    automatic_reports=automatic_reports,
)

# ==========================================
# RELEASE ADVISOR INTERFACE
# ==========================================

show_release_advisor(
    repository=st.session_state.repository,
    workflow_data=st.session_state.workflow_data,
    reports=st.session_state.get(
        "automatic_security_data"
    ),
)

# ==========================================
# FOOTER
# ==========================================

st.divider()

st.caption(
    "SecureFlow AI — Development Version 0.5"
)
