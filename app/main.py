"""SecureFlow AI — modular, professional Streamlit application entrypoint.

Run from project root: python -m streamlit run app/main.py
The original GitHub, scanner, LangGraph and release-policy modules are reused.
"""

import streamlit as st

from ui import screens
from ui.styles import apply_style


st.set_page_config(
    page_title="SecureFlow AI | DevSecOps workspace",
    page_icon=":material/shield:",
    layout="wide",
    initial_sidebar_state="expanded",
    menu_items={"About": "SecureFlow AI — local-first DevSecOps intelligence"},
)
apply_style()

for key, value in {
    "repository": None,
    "workflow_data": None,
    "jobs_data": None,
    "jobs_run_id": None,
    "job_log_data": None,
    "job_log_id": None,
    "automatic_security_data": None,
    "manual_security_data": None,
    "review_result": None,
}.items():
    if key not in st.session_state:
        st.session_state[key] = value

# Native multipage router. It intentionally replaces the legacy app/pages menu.
PAGES = {
    "Overview": st.Page(screens.overview, title="Overview", icon=":material/dashboard:", default=True),
    "Repositories": st.Page(screens.repositories, title="Repositories", icon=":material/account_tree:", url_path="repositories"),
    "Pipelines": st.Page(screens.pipelines, title="CI/CD pipelines", icon=":material/lan:", url_path="pipelines"),
    "Security": st.Page(screens.security_center, title="Security Center", icon=":material/security:", url_path="security"),
    "Review": st.Page(screens.ai_review, title="AI Review", icon=":material/psychology:", url_path="review"),
    "Exploit": st.Page(screens.exploit_intelligence, title="Exploit Intelligence", icon=":material/biotech:", url_path="exploit"),
}
page = st.navigation(list(PAGES.values()), position="hidden")

with st.sidebar:
    st.markdown(
        '<div class="sf-brand"><div class="sf-brand-mark">S/</div><div>'
        '<div class="sf-brand-name">SecureFlow <span style="color:#64d5bb">AI</span></div>'
        '<div class="sf-brand-sub">SECURITY OPERATIONS</div></div></div>',
        unsafe_allow_html=True,
    )
    st.markdown('<div class="sf-nav-label">WORKSPACE</div>', unsafe_allow_html=True)
    for name in ("Overview", "Repositories", "Pipelines"):
        st.page_link(PAGES[name], label=PAGES[name].title, icon=PAGES[name].icon)
    st.markdown('<div class="sf-nav-label">INTELLIGENCE</div>', unsafe_allow_html=True)
    for name in ("Security", "Review", "Exploit"):
        st.page_link(PAGES[name], label=PAGES[name].title, icon=PAGES[name].icon)
    st.markdown(
        '<div class="sf-side-footer"><p><span class="sf-online"></span>'
        '<strong style="color:#dfede9">Local-first workspace</strong><br>'
        'Ollama / Qwen3 · Read-only GitHub<br>'
        '<span style="color:#758ca3">v0.9 · Development build</span></p></div>',
        unsafe_allow_html=True,
    )

page.run()
