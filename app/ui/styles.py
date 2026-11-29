"""Visual design system for SecureFlow AI. No external assets required."""

import html

import streamlit as st


CSS = r"""
<style>
:root {
  --sf-bg: #090d14;
  --sf-panel: #111925;
  --sf-panel-alt: #141f2d;
  --sf-border: #253142;
  --sf-text: #eef2f7;
  --sf-muted: #99a7ba;
  --sf-accent: #53ceb6;
  --sf-accent-dim: rgba(83,206,182,0.10);
}
html, body, [data-testid="stAppViewContainer"], .stApp {
  background: var(--sf-bg) !important;
  color: var(--sf-text) !important;
}
header[data-testid="stHeader"] { background: transparent !important; }
[data-testid="stToolbar"] { opacity: .75; }
[data-testid="stMainBlockContainer"], .block-container {
  max-width: 1450px !important;
  padding: 2.0rem 3.0rem 4.5rem !important;
}
[data-testid="stSidebar"] {
  background: #0d131e !important;
  border-right: 1px solid #212c3b;
}
[data-testid="stSidebar"] > div:first-child { padding-top: 1.4rem; }
[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p { margin: 0; }
[data-testid="stSidebar"] a[data-testid="stPageLink-NavLink"],
[data-testid="stSidebar"] [data-testid="stPageLink"] a {
  border-radius: 9px;
  font-weight: 550;
  font-size: 0.92rem;
  padding-top: .48rem;
  padding-bottom: .48rem;
}
[data-testid="stSidebar"] a:hover { background: #192637 !important; }
[data-testid="stSidebar"] a[aria-current="page"] { background: #203a3b !important; }
.sf-brand {
  display: flex; align-items: center; gap: 12px;
  margin: 0 0 22px;
}
.sf-brand-mark {
  width: 38px; height: 38px; display: flex; justify-content:center;
  align-items:center; border: 1px solid #36857c;
  color:#9df2dd; border-radius: 11px; font-weight: 800;
  letter-spacing:-1px; background: #133131; font-size: 16px;
}
.sf-brand-name { font-size: 17px; font-weight: 730; color:#f2f7fc; letter-spacing:-.65px; line-height:1.15; }
.sf-brand-sub { font-size:10px; letter-spacing:1.8px; color:#879cae; margin-top:4px; font-weight:700; }
.sf-nav-label {
  font-size:10px; color:#788ba3; letter-spacing:1.8px;
  font-weight:750; margin: 23px 0 8px;
}
.sf-side-footer { margin-top:24px; padding: 15px 12px; background:#121d29; border:1px solid #243447; border-radius:12px; }
.sf-side-footer p { font-size:11px !important; line-height:1.7 !important; color:#9bafc0; }
.sf-online { display:inline-block; width:7px; height:7px; background:#56d3a9; border-radius:50%; margin-right:7px; }
.sf-kicker { font-size:10px; font-weight:750; color:var(--sf-accent); letter-spacing:2px; text-transform:uppercase; margin:0 0 11px; }
.sf-title { font-size:34px !important; line-height:1.18 !important; font-weight:720 !important; letter-spacing:-1.3px; margin:0 0 12px !important; color:#eef5fa; }
.sf-subtitle { color:#9faec0; max-width:680px; font-size:14px; line-height:1.7; margin-bottom:22px; }
.sf-header { border-bottom:1px solid #253142; padding-bottom:19px; margin-bottom:23px; }
.sf-head-right { color:#879bb0; font-size:12px; }
.sf-card {
  background: linear-gradient(140deg,#121c2a 0%,#101824 100%);
  border:1px solid var(--sf-border); border-radius:13px;
  padding:20px 21px; min-height:124px; margin-bottom:6px;
}
.sf-card-label { color:#9caec2; letter-spacing:.4px; font-size:12px; margin-bottom:13px; font-weight:580; }
.sf-card-value { color:#eef5fa; font-size:28px; font-weight:725; letter-spacing:-1.1px; line-height:1.2; overflow-wrap:anywhere; }
.sf-card-note { color:#8194a7; font-size:11px; margin-top:13px; line-height:1.4; }
.sf-rule { height:1px; background:#233143; margin: 12px 0 18px; }
.sf-section-title { margin:12px 0 13px; color:#e7edf5; font-size:18px; letter-spacing:-.3px; font-weight:680; }
.sf-inline-label { color:#93a6b8; font-size:12px; font-weight:640; margin-bottom:9px; }
.sf-pill { display:inline-block; font-size:11px; font-weight:690; line-height:1.4; padding:4px 9px;
  border-radius:7px; border:1px solid #3c5b58; color:#91e6cf; background:#17302e; }
.sf-pill.warn { color:#f5c778; background:#312819; border-color:#65512d; }
.sf-pill.danger { color:#fa9b9d; background:#361c26; border-color:#67343e; }
.sf-pill.neutral { color:#b3c1d4; background:#1b2635; border-color:#314156; }
.sf-empty {
  border:1px dashed #304155; border-radius:12px; background:#101824;
  padding:27px 25px; color:#a4b2c3; margin: 10px 0;
}
.sf-empty-title { font-size:15px; font-weight:680; color:#e4edf5; margin-bottom:7px; }
.sf-empty-copy { font-size:13px; color:#91a3b7; line-height:1.65; }
.sf-mini { font-size:12px; line-height:1.6; color:#95a8ba; }
.sf-agent {
  min-height:145px; border:1px solid #273549; border-radius:12px;
  padding:17px 18px; background: #111a28;
}
.sf-agent-name {font-weight:690; font-size:14px; color:#e7f0f8; margin-bottom:6px}
.sf-agent-desc {font-size:12px; color:#91a3b6; line-height:1.6}
.sf-hero-label {font-size:11px; letter-spacing:1.2px; color:#91decf; margin-bottom:12px; font-weight:700}
.sf-hero-name {font-size:23px; font-weight:710; letter-spacing:-.7px; margin-bottom:8px}
.sf-hero-desc {font-size:13px; line-height:1.65; color:#a4b4c5; max-width:720px}
.sf-banner {background:linear-gradient(110deg,#17302f 0%,#111b28 78%); border:1px solid #32554f; border-radius:14px; padding:23px 27px; margin-bottom:24px;}
/* Streamlit primitives — consistent, subdued. */
[data-testid="stVerticalBlockBorderWrapper"] > div:has(> [data-testid="stVerticalBlock"]) {
  border-color: #293647;
}
[data-testid="stMetric"] { background:#121c2a; padding:14px 17px; border:1px solid #27364a; border-radius:10px; }
[data-testid="stMetricLabel"] p {color:#a8b8c9 !important; font-size:12px !important}
[data-testid="stMetricValue"] {font-size:23px !important}
button[kind="primary"] {background:#54d1b3 !important; color:#081d1b !important; border:none !important; font-weight:750 !important;}
button[kind="primary"]:hover {background:#81e2cc !important;}
[data-testid="stDataFrame"] {border:1px solid #283747; border-radius:10px; overflow:hidden}
[data-testid="stTabs"] button {font-size:13px !important}
h1,h2,h3 {letter-spacing:-.45px;}
h2 {font-size: 1.35rem !important;}
h3 {font-size: 1.07rem !important;}
hr {border-color:#283647 !important;}
@media (max-width:800px) {
 [data-testid="stMainBlockContainer"],.block-container {padding: 1.5rem 1rem 3rem !important;}
 .sf-title {font-size:25px !important;}
 .sf-card {padding:15px 13px; min-height:112px;}
 .sf-card-value {font-size:22px;}
}
</style>
"""


def apply_style():
    st.markdown(CSS, unsafe_allow_html=True)


def safe(value):
    return html.escape(str(value if value is not None else ""), quote=True)


def header(section, title, subtitle):
    st.markdown(
        f'<div class="sf-header"><div class="sf-kicker">{safe(section)}</div>'
        f'<div class="sf-title">{safe(title)}</div>'
        f'<div class="sf-subtitle">{safe(subtitle)}</div></div>',
        unsafe_allow_html=True,
    )


def metric(label, value, note=""):
    st.markdown(
        f'<div class="sf-card"><div class="sf-card-label">{safe(label)}</div>'
        f'<div class="sf-card-value">{safe(value)}</div>'
        f'<div class="sf-card-note">{safe(note)}</div></div>',
        unsafe_allow_html=True,
    )


def section(title):
    st.markdown(f'<div class="sf-section-title">{safe(title)}</div>', unsafe_allow_html=True)


def empty(title, description):
    st.markdown(
        f'<div class="sf-empty"><div class="sf-empty-title">{safe(title)}</div>'
        f'<div class="sf-empty-copy">{safe(description)}</div></div>',
        unsafe_allow_html=True,
    )


def pill(text, tone="neutral"):
    assert tone in ("neutral", "warn", "danger", "good")
    cls = "sf-pill" + (f" {tone}" if tone != "good" else "")
    return f'<span class="{cls}">{safe(text)}</span>'


def agent_card(name, description):
    st.markdown(
        f'<div class="sf-agent"><div class="sf-agent-name">{safe(name)}</div>'
        f'<div class="sf-agent-desc">{safe(description)}</div></div>',
        unsafe_allow_html=True,
    )
