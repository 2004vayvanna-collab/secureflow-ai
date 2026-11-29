"""SecureFlow AI operational workspaces.

All integrations reuse the project's existing services and agents. This file
contains presentation and session-state logic, not independent security verdicts.
"""

import hashlib
import json

import requests
import streamlit as st

from services.github_service import (
    get_public_repository,
    get_workflow_runs,
    get_workflow_jobs,
    get_job_logs,
)
from services.github_artifacts_service import (
    get_run_artifacts,
    download_artifact_json,
)
from services.semgrep_service import parse_semgrep_report
from services.trivy_service import parse_trivy_report
from agents.pipeline_doctor_ui import show_pipeline_doctor
from app.agents.release_advisor_ui import demo_evidence, github_release_evidence
from app.services.release_policy import evaluate_release
from app.agents.orchestrator import run_devsecops_review
from ui.styles import agent_card, empty, header, metric, safe, section


DEFAULT_REPO = "https://github.com/2004vayvanna-collab/secureflow-ai"


def read_token():
    """Read local-only Streamlit credentials without displaying the token."""
    try:
        return st.secrets.get("GITHUB_TOKEN", None)
    except (FileNotFoundError, KeyError):
        return None
    except Exception:
        # Streamlit may raise a dedicated secret-file-not-found exception.
        return None


def _repo():
    return st.session_state.get("repository")


def _runs():
    return (st.session_state.get("workflow_data") or {}).get("runs", [])


def _latest_security_data():
    data = st.session_state.get("automatic_security_data")
    repo = _repo()
    if not data or not repo:
        return None
    context = data.get("context")
    if isinstance(context, (tuple, list)) and context[0] == repo.get("name"):
        return data
    return None


def _status(value):
    v = (value or "unknown").lower()
    if v == "success":
        return "Passed"
    if v == "failure":
        return "Failed"
    if v == "cancelled":
        return "Cancelled"
    if v in ("in_progress", "queued", "waiting", "pending"):
        return "Running / pending"
    return value or "Unknown"


def _run_rows(runs, limit=15):
    return [
        {
            "Workflow": run.get("name") or "Unnamed",
            "Run": f"#{run.get('number') or '—'}",
            "Result": _status(run.get("conclusion") or run.get("status")),
            "Branch": run.get("branch") or "—",
            "Commit": (run.get("commit") or "")[:8] or "—",
        }
        for run in runs[:limit]
    ]


def _format_run(run):
    label = run.get("name", "Workflow")
    return f"{label} · #{run.get('number', '—')} · {_status(run.get('conclusion') or run.get('status'))}"


def _data_summary(title, data, field, items):
    """Render scan metrics and exact scanner evidence without fabricating any."""
    section(title)
    if data is None:
        empty("Evidence not loaded", "Retrieve a workflow artifact or upload its JSON report to inspect findings.")
        return
    if field == "Semgrep":
        a, b, c = st.columns(3)
        with a:
            metric("Source-code findings", data.get("total_findings", "—"), "Semgrep rules")
        with b:
            metric("Affected files", data.get("affected_files", "—"), "Unique paths")
        with c:
            metric("Scanner errors", len(data.get("scan_errors", [])), "Parsing / scanning issues")
        if data.get("scan_errors"):
            st.warning("This report contains scanner errors; scan coverage may be incomplete.")
            with st.expander("Scanner errors"):
                for error in data["scan_errors"]:
                    st.code(str(error), language="text")
    else:
        a, b, c = st.columns(3)
        with a:
            metric("Packages found", data.get("package_count", "—"), "Resolved dependencies")
        with b:
            metric("Reported CVEs", data.get("vulnerability_count", "—"), "Known advisories")
        with c:
            metric("Scan targets", len(data.get("targets", [])), "Python inventory")
        if not data.get("dependency_inventory_found", False):
            st.warning("No Python dependency inventory identified. Coverage cannot be confirmed.")
    found = data.get(items, [])
    if found:
        st.dataframe(found, hide_index=True, use_container_width=True)
    else:
        st.info("No findings were reported in this loaded report. This does not guarantee security.")


def overview():
    header(
        "Workspace / Overview",
        "Security posture at a glance",
        "Monitor pipeline execution, vulnerability evidence and AI-assisted release assessments from one place.",
    )
    repo = _repo()
    runs = _runs()
    reports = _latest_security_data()
    sg = (reports or {}).get("semgrep")
    tv = (reports or {}).get("trivy")
    passing = sum(1 for r in runs if r.get("conclusion") == "success")

    if not repo:
        st.markdown(
            '<div class="sf-banner"><div class="sf-hero-label">GET STARTED</div>'
            '<div class="sf-hero-name">Connect a GitHub repository</div>'
            '<div class="sf-hero-desc">Link a public repository to load real CI runs, inspect jobs, and retrieve Semgrep and Trivy evidence. Your analysis stays on this local machine.</div></div>',
            unsafe_allow_html=True,
        )

    a, b, c, d = st.columns(4)
    with a:
        metric("Repository", repo["name"].split("/")[-1] if repo else "Not connected", "GitHub source")
    with b:
        metric("Workflow runs", len(runs) if repo else "—", f"{passing} completed successfully" if repo else "Connect to retrieve")
    with c:
        metric("Semgrep findings", sg.get("total_findings", 0) if sg is not None else "—", "Selected artifact" if sg is not None else "No report loaded")
    with d:
        metric("Trivy vulnerabilities", tv.get("vulnerability_count", 0) if tv is not None else "—", "Selected artifact" if tv is not None else "No report loaded")

    left, right = st.columns([1.85, 1], gap="large")
    with left:
        section("Recent CI activity")
        if runs:
            st.dataframe(_run_rows(runs, 8), hide_index=True, use_container_width=True)
            st.caption("GitHub Actions — most recently retrieved workflow runs")
        else:
            empty("No pipeline activity yet", "Open Repositories and connect a GitHub project to view its workflow history.")
    with right:
        section("Evidence coverage")
        with st.container(border=True):
            st.markdown("**Python CI**")
            test_runs = [r for r in runs if r.get("name", "").lower() == "python unit tests"]
            if test_runs:
                st.caption(f"Latest test workflow: {_status(test_runs[0].get('conclusion') or test_runs[0].get('status'))}")
            else:
                st.caption("Not loaded")
            st.divider()
            st.markdown("**Source scanning**")
            st.caption("Semgrep artifact loaded" if sg is not None else "No Semgrep artifact loaded")
            st.divider()
            st.markdown("**Dependencies**")
            st.caption("Trivy dependency inventory loaded" if tv is not None else "No Trivy artifact loaded")
            st.caption("Only matching-commit evidence can support release review.")

    section("Intelligence workspace")
    x, y, z = st.columns(3)
    with x:
        agent_card("Pipeline Doctor", "Investigates CI job failures and generates focused troubleshooting checks from logs.")
    with y:
        agent_card("Security Analyst", "Interprets Semgrep and Trivy findings while preserving scanner attribution.")
    with z:
        agent_card("Release Advisor", "Explains deterministic release decisions without approving or deploying code.")


def repositories():
    header("Workspace / Repositories", "Repository connection", "Select the source of truth for pipeline history, job logs and artifact inspection.")
    with st.container(border=True):
        with st.form("repository_form", clear_on_submit=False):
            value = st.text_input("GitHub repository URL", value=st.session_state.get("repo_url", DEFAULT_REPO), placeholder="https://github.com/owner/repository")
            submitted = st.form_submit_button("Connect repository", type="primary", use_container_width=False)
        if submitted:
            try:
                with st.spinner("Retrieving repository and GitHub Actions history..."):
                    repo = get_public_repository(value)
                    workflows = get_workflow_runs(repo["name"], limit=30)
            except (ValueError, RuntimeError) as exc:
                st.error(str(exc))
            else:
                st.session_state.repository = repo
                st.session_state.workflow_data = workflows
                st.session_state.repo_url = value
                st.session_state.jobs_data = None
                st.session_state.jobs_run_id = None
                st.session_state.job_log_data = None
                st.session_state.job_log_id = None
                st.session_state.automatic_security_data = None
                st.session_state.review_result = None
                st.success("Repository and workflow history loaded.")

    repo = _repo()
    if not repo:
        empty("No repository connected", "The application has not retrieved a repository yet.")
        return
    section("Connected repository")
    with st.container(border=True):
        st.markdown(f"**{safe(repo['name'])}**")
        st.caption(repo.get("description") or "No repository description supplied")
        a, b, c, d = st.columns(4)
        a.metric("Language", repo.get("language") or "—")
        b.metric("Stars", repo.get("stars", 0))
        c.metric("Forks", repo.get("forks", 0))
        d.metric("Default branch", repo.get("default_branch") or "—")
        st.link_button("Open repository on GitHub", repo["url"], icon=":material/open_in_new:")
    section("Loaded workflow history")
    runs = _runs()
    if runs:
        st.dataframe(_run_rows(runs, 15), hide_index=True, use_container_width=True)
    else:
        empty("No runs found", "GitHub reported no workflow executions for this repository.")


def pipelines():
    header("Operations / Pipelines", "CI/CD monitoring", "Inspect GitHub Actions history, job steps and execution logs. Diagnostic analysis is available on demand.")
    repo, runs = _repo(), _runs()
    if not repo:
        empty("Connect a repository first", "Use the Repositories workspace to load GitHub Actions data.")
        return
    with st.container(border=True):
        x, y = st.columns([3, 1])
        with x:
            st.markdown(f"**{safe(repo['name'])}**")
            st.caption(f"{len(runs)} workflow runs loaded")
        with y:
            if st.button("Refresh runs", icon=":material/refresh:"):
                try:
                    st.session_state.workflow_data = get_workflow_runs(repo["name"], limit=30)
                    st.rerun()
                except (ValueError, RuntimeError) as exc:
                    st.error(str(exc))
    if not runs:
        empty("No workflow runs", "Nothing to inspect yet. Trigger a workflow on GitHub, then refresh.")
        return
    st.dataframe(_run_rows(runs, 20), hide_index=True, use_container_width=True)
    section("Run inspection")
    lookup = {r["id"]: r for r in runs}
    run_id = st.selectbox("Workflow execution", options=list(lookup), format_func=lambda i: _format_run(lookup[i]))
    selected = lookup[run_id]
    a, b, c = st.columns(3)
    with a:
        metric("Result", _status(selected.get("conclusion") or selected.get("status")), "GitHub Actions")
    with b:
        metric("Branch", selected.get("branch") or "—", "Source branch")
    with c:
        metric("Commit", (selected.get("commit") or "")[:10] or "—", "Reviewed revision")
    st.link_button("Open this run on GitHub", selected.get("url") or repo["url"], icon=":material/open_in_new:")
    if st.button("Load jobs", type="primary"):
        try:
            with st.spinner("Loading jobs and steps..."):
                response = get_workflow_jobs(repo["name"], run_id)
            st.session_state.jobs_data = response
            st.session_state.jobs_run_id = run_id
            st.session_state.job_log_data = None
            st.session_state.job_log_id = None
        except (ValueError, RuntimeError) as exc:
            st.error(str(exc))
    if st.session_state.get("jobs_run_id") != run_id:
        st.info("Load jobs to view the steps of the selected workflow execution.")
        return
    jobs = (st.session_state.get("jobs_data") or {}).get("jobs", [])
    if not jobs:
        empty("No job records", "GitHub returned no jobs for this run.")
        return
    job_lookup = {j["id"]: j for j in jobs}
    job_id = st.selectbox("Job", options=list(job_lookup), format_func=lambda i: f"{job_lookup[i].get('name', 'Job')} · {_status(job_lookup[i].get('conclusion') or job_lookup[i].get('status'))}")
    job = job_lookup[job_id]
    section("Execution steps")
    steps = job.get("steps", [])
    if steps:
        st.dataframe([{"Step": s.get("number", "—"), "Name": s.get("name"), "State": _status(s.get("conclusion") or s.get("status"))} for s in steps], hide_index=True, use_container_width=True)
    else:
        st.info("No step details were returned.")
    section("Job output")
    if st.button("Load job log", icon=":material/article:"):
        try:
            with st.spinner("Downloading job output..."):
                log_result = get_job_logs(repo["name"], job_id, token=read_token())
            st.session_state.job_log_data = log_result
            st.session_state.job_log_id = job_id
        except (ValueError, RuntimeError) as exc:
            st.error(str(exc))
    log = st.session_state.get("job_log_data")
    if log and st.session_state.get("job_log_id") == job_id:
        if log.get("truncated"):
            st.warning("GitHub log preview was truncated.")
        errors = log.get("error_lines", [])
        if errors:
            with st.expander(f"Potential error lines ({len(errors)})", expanded=True):
                st.code("\n".join(errors), language="text")
        with st.expander("Job log excerpt", expanded=False):
            st.code(log.get("text", ""), language="text")
        with st.expander("Pipeline Doctor · optional focused analysis"):
            show_pipeline_doctor(repo["name"], job_id, log.get("text", ""))
        st.caption("Review logs for sensitive information before running local AI analysis.")
    else:
        st.info("Select a job and load its log output to investigate failures.")


def security_center():
    header("Security / Evidence", "Security Center", "Inspect scanner evidence and dependency inventories. Findings are not equivalent to confirmed exploitability.")
    repo, runs = _repo(), _runs()
    live = _latest_security_data()
    sg, tv = (live or {}).get("semgrep"), (live or {}).get("trivy")
    a, b, c, d = st.columns(4)
    with a:
        metric("Semgrep findings", sg.get("total_findings", "—") if sg is not None else "—", "Source-code analysis")
    with b:
        metric("Trivy CVEs", tv.get("vulnerability_count", "—") if tv is not None else "—", "Dependency advisories")
    with c:
        metric("Dependencies", tv.get("package_count", "—") if tv is not None else "—", "Resolved packages")
    with d:
        metric("Coverage", "Available" if sg is not None and tv is not None else "Partial", "Selected run artifacts")
    tab_live, tab_manual = st.tabs(["GitHub Actions artifacts", "Manual report upload"])
    with tab_live:
        if not repo:
            empty("Repository not connected", "Connect a GitHub repository before retrieving workflow artifacts.")
        else:
            security_runs = [r for r in runs if "security" in (r.get("name") or "").lower()]
            if not security_runs:
                empty("No security workflow runs", "The latest retrieved history contains no security scanning workflows.")
            else:
                lookup = {r["id"]: r for r in security_runs}
                run_id = st.selectbox("Security workflow execution", options=list(lookup), format_func=lambda i: _format_run(lookup[i]))
                selected_context = (repo["name"], run_id)
                if st.button("Retrieve scanner artifacts", type="primary"):
                    data = {"context": selected_context, "semgrep": None, "trivy": None}
                    try:
                        with st.spinner("Listing workflow artifacts..."):
                            artifacts = get_run_artifacts(repo["name"], run_id, token=read_token())
                        for key, artifact_name, filename, parser in (
                            ("semgrep", "semgrep-security-report", "semgrep-report.json", parse_semgrep_report),
                            ("trivy", "trivy-security-report", "trivy-report.json", parse_trivy_report),
                        ):
                            matches = [a for a in artifacts if a.get("name") == artifact_name and not a.get("expired", False)]
                            if not matches:
                                st.warning(f"{key.title()}: no valid artifact found for this run.")
                                continue
                            try:
                                with st.spinner(f"Downloading {key.title()}..."):
                                    raw = download_artifact_json(repo["name"], matches[0]["id"], filename, token=read_token())
                                data[key] = parser(raw)
                            except (ValueError, RuntimeError) as exc:
                                st.warning(f"{key.title()} could not be loaded: {exc}")
                        st.session_state.automatic_security_data = data
                    except (ValueError, RuntimeError) as exc:
                        st.error(str(exc))
                current = st.session_state.get("automatic_security_data")
                if current and current.get("context") == selected_context:
                    if current.get("semgrep") is None and current.get("trivy") is None:
                        st.warning("No scanner reports were successfully retrieved for this run.")
                    else:
                        st.success("Artifacts loaded for the selected run. Use AI Review to assess matching-commit evidence.")
                    subtabs = st.tabs(["Semgrep findings", "Trivy dependencies"])
                    with subtabs[0]:
                        _data_summary("Source-code findings", current.get("semgrep"), "Semgrep", "findings")
                    with subtabs[1]:
                        _data_summary("Dependency vulnerabilities", current.get("trivy"), "Trivy", "vulnerabilities")
                else:
                    empty("Choose a scan run", "Select the execution you want to inspect, then retrieve its JSON artifacts.")
    with tab_manual:
        st.caption("Local JSON upload is available for debugging and reports outside the most recent GitHub runs.")
        x, y = st.columns(2)
        with x:
            semgrep_file = st.file_uploader("Semgrep report (JSON)", type=["json"], key="sf_semgrep_json")
        with y:
            trivy_file = st.file_uploader("Trivy report (JSON)", type=["json"], key="sf_trivy_json")
        manual = {"semgrep": None, "trivy": None}
        for key, file, parser in (
            ("semgrep", semgrep_file, parse_semgrep_report),
            ("trivy", trivy_file, parse_trivy_report),
        ):
            if file is not None:
                try:
                    manual[key] = parser(file.getvalue())
                except ValueError as exc:
                    st.error(f"{key.title()}: {exc}")
        st.session_state.manual_security_data = manual
        if manual["semgrep"] is not None or manual["trivy"] is not None:
            tabs = st.tabs(["Semgrep", "Trivy"])
            with tabs[0]:
                _data_summary("Semgrep report", manual["semgrep"], "Semgrep", "findings")
            with tabs[1]:
                _data_summary("Trivy report", manual["trivy"], "Trivy", "vulnerabilities")


def _demo_scenario(scenario):
    if scenario == "Full incident":
        evidence = demo_evidence("Critical vulnerability")
        evidence["tests"]["conclusion"] = "failure"
        evidence["semgrep"]["findings"] = [{
            "Rule": "demo.security.configuration",
            "Severity": "WARNING",
            "File": "app/example.py",
            "Line": 14,
            "Message": "Fictional insecure configuration flagged for review.",
        }]
        evidence["trivy"]["vulnerabilities"] = [{
            "CVE / Advisory": "DEMO-ADVISORY-0001",
            "Package": "example-package",
            "Installed": "1.0.0",
            "Fixed": "1.0.1",
            "Severity": "HIGH",
        }]
        log = "Run python -m pytest\nModuleNotFoundError: No module named 'requests'\nProcess completed with exit code 2."
        return evidence, log
    if scenario == "Critical dependency":
        evidence = demo_evidence("Critical vulnerability")
        return evidence, ""
    if scenario == "Missing evidence":
        return demo_evidence("Missing Trivy evidence"), ""
    return demo_evidence("All checks passed"), ""


def ai_review():
    header("Intelligence / Multi-agent", "Coordinated AI review", "One evidence set. Three specialized agents. A deterministic policy always owns the release outcome.")
    mode = st.segmented_control("Evidence source", ["Demonstration", "GitHub Actions"], default="Demonstration", key="sf_review_mode")
    if mode == "Demonstration":
        scenario = st.selectbox("Review scenario", ["Full incident", "All checks passed", "Critical dependency", "Missing evidence"], key="sf_review_scenario")
        evidence, log_text = _demo_scenario(scenario)
        st.info("Synthetic test data — these findings do not describe your actual repository.")
        consent = True
    else:
        reports = _latest_security_data()
        evidence, warning = github_release_evidence(_repo(), st.session_state.get("workflow_data"), reports)
        if warning:
            st.warning(warning)
        if evidence is None:
            empty("No verified evidence selected", "Connect a repository, then retrieve reports from Security Center to build a same-commit review.")
            return
        log_text = ""
        if st.checkbox("Include the previously loaded job log (review for secrets first)", value=False, key="sf_review_logs"):
            log_result = st.session_state.get("job_log_data")
            if log_result:
                log_text = log_result.get("text", "")
                st.warning("Confirm the job log belongs to the intended commit; this first version does not automatically verify the job-log SHA.")
            else:
                st.warning("No job log loaded. Open Pipelines and load a job first.")
        consent = st.checkbox("I reviewed the supplied log and findings and approve analysis by local Ollama", value=False, key="sf_review_consent")
    policy = evaluate_release(evidence)
    status = policy["status"]
    semgrep = evidence.get("semgrep") or {}
    trivy = evidence.get("trivy") or {}
    x, y, z, w = st.columns(4)
    with x:
        metric("Release status", status.replace("_", " ").title(), "Authoritative Python policy")
    with y:
        metric("Test execution", _status((evidence.get("tests") or {}).get("conclusion")), "Same-commit CI result")
    with z:
        metric("Semgrep", len(semgrep.get("findings", [])), "Report findings")
    with w:
        metric("Trivy", len(trivy.get("vulnerabilities", [])), "Dependency advisories")
    with st.container(border=True):
        st.markdown(f"**Candidate commit:** `{safe(policy['candidate_sha'][:18])}`")
        if status == "BLOCKED":
            st.error("Policy blocked — do not treat this candidate as release-ready.")
        elif status == "INCOMPLETE":
            st.warning("Missing or inconsistent evidence — release status cannot be confirmed.")
        else:
            st.info("No automated blockers from supplied evidence. Human approval is still required.")
        l, r = st.columns(2)
        with l:
            st.markdown("**Blockers**")
            st.write(policy["blockers"] or "None recorded")
        with r:
            st.markdown("**Missing evidence**")
            st.write(policy["missing_evidence"] or "None recorded")
        if policy["observations"]:
            st.markdown("**Review observations**")
            st.write(policy["observations"])
    with st.expander("Inspect input evidence", expanded=False):
        st.json(evidence, expanded=False)
        if log_text:
            st.code(log_text[:4000], language="text")
    payload_id = hashlib.sha256(json.dumps({"evidence": evidence, "log": log_text}, sort_keys=True, default=str).encode()).hexdigest()
    if st.button("Run coordinated review", type="primary", disabled=not consent):
        try:
            with st.spinner("Running relevant AI agents sequentially via local Ollama..."):
                result = run_devsecops_review(evidence, log_text, approved_for_local_ai=consent)
            st.session_state.review_result = {"fingerprint": payload_id, "result": result}
            st.success("Review completed. The release policy has not been modified.")
        except (ValueError, RuntimeError) as exc:
            st.error(str(exc))
    stored = st.session_state.get("review_result")
    if stored and stored["fingerprint"] == payload_id:
        result = stored["result"]
        section("Agent insights")
        tabs = st.tabs(["Release Advisor", "Pipeline Doctor", "Security Analyst"])
        with tabs[0]:
            st.markdown("**Authoritative status:** " + str(result["policy"]["status"]))
            st.write(result.get("release_explanation") or "Explanation not available.")
        with tabs[1]:
            st.write(result.get("pipeline_diagnosis") or "Skipped — no job log provided (or the agent could not complete).")
        with tabs[2]:
            st.write(result.get("security_assessment") or "Skipped — no findings supplied (or the agent could not complete).")
        for error in result.get("errors", []):
            st.warning(error)
        st.download_button("Export review JSON", json.dumps(result, indent=2), file_name="secureflow-review.json", mime="application/json")
    st.caption("Read-only workflow · Local Ollama inference · No deployment, automatic remediation, or release approval")


def exploit_intelligence():
    header("Intelligence / Research", "Exploit Intelligence", "Independent CVE prioritization — a separately trained ML model, distinct from the DevSecOps agents.")
    st.markdown(
        '<div class="sf-banner"><div class="sf-hero-label">UPCOMING MODULE</div>'
        '<div class="sf-hero-name">Evidence-led vulnerability prioritization</div>'
        '<div class="sf-hero-desc">This module will accept a CVE identifier, retrieve public vulnerability information, and use a custom-trained, evaluated model to rank exploitation priority.</div></div>',
        unsafe_allow_html=True,
    )
    x, y, z = st.columns(3)
    with x:
        agent_card("NVD / CVSS", "Vulnerability metadata and technical severity; not exploitation probability.")
    with y:
        agent_card("FIRST / EPSS", "Published 30-day exploitation likelihood from the official EPSS model.")
    with z:
        agent_card("CISA / KEV", "Known-exploited vulnerability catalog status, not a complete record of exploitation.")
    section("Planned model architecture")
    st.markdown("**Input:** CVE ID or vulnerability description")
    st.markdown("**Features:** TF-IDF description + available structured metadata at prediction time")
    st.markdown("**Model:** Trained classifier/ranker with temporal evaluation against clear baselines")
    st.markdown("**Output:** Model score or calibrated probability (only if justified), risk band, influential terms, official CVSS, EPSS and KEV listed separately")
    st.info("The ML model has not been trained or integrated yet. This page does not output fabricated CVE risk scores.")
