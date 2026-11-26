
import streamlit as st

st.set_page_config(
    page_title="SecureFlow AI",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ SecureFlow AI")

st.subheader("Intelligent DevSecOps Platform")

st.write(
    "A platform combining DevOps, DevSecOps, "
    "AI Agents, and Machine Learning."
)

st.divider()

col1, col2 = st.columns(2)

with col1:
    st.header("DevSecOps Intelligence")
    st.write("GitHub Actions monitoring")
    st.write("Semgrep and Trivy security analysis")
    st.write("LangGraph AI Agents")
    st.info("Module under development")

with col2:
    st.header("Exploit Intelligence")
    st.write("CVE vulnerability analysis")
    st.write("Custom-trained ML model")
    st.write("CVSS, EPSS and CISA KEV")
    st.info("Module under development")

st.divider()

st.caption("SecureFlow AI — Development Version 0.1")
