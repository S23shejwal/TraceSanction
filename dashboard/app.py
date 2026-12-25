"""TraceSanction — Shadow AI Governance dashboard (Streamlit front-end).

Run:  streamlit run dashboard.py
Env:  TRACESANCTION_API_URL   (default http://127.0.0.1:8000)
      TRACESANCTION_POLICY    (default config/policies.yaml)
Needs Streamlit >= 1.40.
"""
from collections import Counter
from datetime import datetime, timezone
import html
import json
import logging
import os
from pathlib import Path
import uuid

import altair as alt
import numpy as np
import pandas as pd
import requests
import streamlit as st
import yaml

API_URL = os.getenv("TRACESANCTION_API_URL", "http://127.0.0.1:8000").rstrip("/")
POLICY_PATH = Path(os.getenv("TRACESANCTION_POLICY", "config/policies.yaml"))
ALERT_FETCH_LIMIT = 500
PAGE_SIZE = 30

log = logging.getLogger("tracesanction.ui")

# ---------------------------------------------------------------------------
# Graphite Dark Enterprise Security Palette
# ---------------------------------------------------------------------------
BG = "#0D0F12"
TEXT = "#F3F4F6"
MUTED = "#9CA3AF"
BORDER = "#262C38"

ACCENT = "#10B981"
CRIMSON = "#EF4444"   # BLOCK
AMBER = "#F59E0B"     # REROUTE
CYAN = "#0EA5E9"      # WARN
EMERALD = "#10B981"   # ALLOW

ACTIONS = ["BLOCK", "REROUTE", "WARN", "ALLOW"]
ACTION_COLORS = [CRIMSON, AMBER, CYAN, EMERALD]
ACTION_SCALE = alt.Scale(domain=ACTIONS, range=ACTION_COLORS)

HEADING_FONT = "Manrope"
BODY_FONT = "Inter"
MONO_FONT = "JetBrains Mono"

SORT_OPTIONS = ["API order", "Highest risk", "Lowest risk", "Newest first"]

st.set_page_config(
    page_title="TraceSanction | Shadow AI Governance",
    page_icon="🛡️",
    layout="wide",
)

esc = html.escape

BRAND_LOGO_SVG = (
    '<svg width="42" height="42" viewBox="0 0 40 40" fill="none" xmlns="http://www.w3.org/2000/svg" aria-label="TraceSanction logo" role="img">'
    '<rect width="40" height="40" rx="10" fill="#132520" stroke="#10B981" stroke-width="1.25"/>'
    '<path d="M20 9L29 13V19.6C29 24.9 25.1 29.7 20 31C14.9 29.7 11 24.9 11 19.6V13L20 9Z" '
    'stroke="#34D399" stroke-width="1.7" stroke-linejoin="round"/>'
    '<path d="M16.5 20L19 22.5L24 17.5" stroke="#F3F4F6" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>'
    "</svg>"
)


def md(markup: str) -> None:
    """Render raw HTML on one line so Markdown never mistakes it for a code block."""
    st.markdown(" ".join(line.strip() for line in markup.splitlines()), unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# Global styling
# ---------------------------------------------------------------------------
md(
    """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&family=Manrope:wght@600;700;800&display=swap');

:root {
  --bg:#0D0F12; --sidebar:#11141B; --surface:#151921; --surface2:#1C212B;
  --border:#262C38; --border-strong:#343D4D;
  --text:#F3F4F6; --text2:#D1D5DB; --muted:#9CA3AF; --subtle:#8A93A3;
  --accent:#10B981; --accent-soft:rgba(16,185,129,0.14);
  --red:#EF4444; --red-text:#FCA5A5; --red-soft:rgba(239,68,68,0.14);
  --amber:#F59E0B; --amber-text:#FCD34D; --amber-soft:rgba(245,158,11,0.14);
  --cyan:#0EA5E9; --cyan-text:#7DD3FC; --cyan-soft:rgba(14,165,233,0.14);
  --green:#10B981; --green-text:#6EE7B7; --green-soft:rgba(16,185,129,0.14);
  --heading:'Manrope', 'Segoe UI', system-ui, sans-serif;
  --sans:'Inter', 'Segoe UI', system-ui, -apple-system, sans-serif;
  --mono:'JetBrains Mono', ui-monospace, 'Cascadia Mono', Menlo, Consolas, monospace;
}

.stApp, .stApp p, .stApp li, .stApp td, .stApp th, .stApp input, .stApp textarea, .stApp button { font-family:var(--sans); color:var(--text); }
[data-testid="stIconMaterial"] { font-family:"Material Symbols Rounded" !important; }
.stApp { background:var(--bg); color:var(--text); }
header[data-testid="stHeader"] { background:transparent; }
.block-container { padding-top:1.5rem; padding-bottom:2.5rem; max-width:1440px; }
:focus-visible { outline:2px solid #34D399 !important; outline-offset:2px; }

h1, h2, h3, h4 { font-family:var(--heading) !important; font-weight:700 !important; letter-spacing:-0.02em; color:var(--text) !important; }
h3 { font-size:1.2rem !important; margin-bottom:0.5rem !important; }
.stCaption, [data-testid="stCaptionContainer"], [data-testid="stCaptionContainer"] p { font-family:var(--mono) !important; color:var(--muted) !important; font-size:0.8rem !important; }
hr { border-color:var(--border) !important; margin:1.25rem 0 !important; }
a { color:#6EE7B7; }

/* ---------- Inputs ---------- */
.stApp label, [data-testid="stWidgetLabel"] p { color:var(--text2) !important; font-weight:500 !important; font-size:0.85rem !important; }
[data-baseweb="input"] > div, [data-baseweb="textarea"] > div, [data-baseweb="select"] > div {
  background:#0B0D11 !important; border:1px solid var(--border-strong) !important; border-radius:8px !important; color:var(--text) !important;
}
[data-baseweb="input"]:focus-within > div, [data-baseweb="textarea"]:focus-within > div, [data-baseweb="select"]:focus-within > div { border-color:var(--accent) !important; }
[data-baseweb="input"] input, [data-baseweb="textarea"] textarea { color:var(--text) !important; caret-color:var(--accent) !important; }
[data-baseweb="input"] input::placeholder, [data-baseweb="textarea"] textarea::placeholder { color:var(--subtle) !important; opacity:1; }
[data-baseweb="select"] span, [data-baseweb="select"] div { color:var(--text) !important; }
[data-baseweb="select"] svg { fill:var(--muted) !important; }
[data-baseweb="popover"] [data-baseweb="menu"], [data-baseweb="popover"] ul { background:var(--surface2) !important; border:1px solid var(--border-strong); border-radius:8px; }
[data-baseweb="popover"] li, [data-baseweb="popover"] li * { color:var(--text) !important; }
[data-baseweb="popover"] li:hover, [data-baseweb="popover"] li[aria-selected="true"] { background:rgba(16,185,129,0.16) !important; }
[data-testid="stCheckbox"] label span { color:var(--text2) !important; font-size:0.85rem !important; }
[data-testid="stSlider"] [data-testid="stTickBarMin"], [data-testid="stSlider"] [data-testid="stTickBarMax"], [data-testid="stSlider"] [data-testid="stThumbValue"] { color:var(--text2) !important; font-family:var(--mono) !important; }

/* ---------- Buttons ---------- */
.stButton > button, .stDownloadButton > button {
  background:var(--surface2) !important; color:var(--text) !important; border:1px solid var(--border-strong) !important;
  border-radius:8px !important; font-weight:600 !important; font-size:0.86rem !important; min-height:2.5rem; transition:all .16s ease !important;
}
.stButton > button *, .stDownloadButton > button * { color:var(--text) !important; }
.stButton > button:hover, .stDownloadButton > button:hover { background:#242B38 !important; border-color:var(--accent) !important; transform:translateY(-1px); }
.stButton > button:active, .stDownloadButton > button:active { transform:translateY(0); }
.stButton > button[kind="primary"], .stButton > button[data-testid="stBaseButton-primary"] { background:var(--accent) !important; border-color:var(--accent) !important; font-weight:700 !important; }
.stButton > button[kind="primary"] *, .stButton > button[data-testid="stBaseButton-primary"] * { color:#052E1E !important; }
.stButton > button[kind="primary"]:hover, .stButton > button[data-testid="stBaseButton-primary"]:hover { background:#34D399 !important; border-color:#34D399 !important; }
.st-key-reset_yes button { border-color:var(--red) !important; background:rgba(239,68,68,0.16) !important; }
.st-key-reset_yes button * { color:#FECACA !important; }
.st-key-reset_yes button:hover { background:rgba(239,68,68,0.3) !important; border-color:#F87171 !important; }

/* ---------- Hero ---------- */
.hero { background:linear-gradient(125deg, #131720 0%, #151B24 55%, #0F231E 100%); border:1px solid var(--border); border-radius:16px; padding:24px 28px; margin-bottom:18px; box-shadow:0 8px 28px rgba(0,0,0,0.35); }
.hero-inner { display:flex; justify-content:space-between; align-items:center; gap:20px; flex-wrap:wrap; }
.hero-brand { display:flex; align-items:center; gap:16px; }
.hero-title { font-family:var(--heading); font-size:1.9rem; font-weight:800; line-height:1.1; letter-spacing:-0.03em; color:var(--text); }
.hero-sub { font-family:var(--mono); font-size:0.78rem; color:var(--muted); margin-top:6px; letter-spacing:0.015em; }
.hero-status { font-family:var(--mono); font-size:0.78rem; font-weight:500; color:var(--text2); display:inline-flex; align-items:center; gap:9px; padding:8px 15px; border:1px solid var(--border-strong); border-radius:999px; background:rgba(13,15,18,0.65); }
.pulse { width:8px; height:8px; border-radius:50%; background:#10B981; box-shadow:0 0 0 4px rgba(16,185,129,0.22); animation:ping 2s ease-out infinite; }
.pulse.off { background:#EF4444; box-shadow:0 0 0 4px rgba(239,68,68,0.22); animation:none; }
@keyframes ping { 0% { box-shadow:0 0 0 0 rgba(16,185,129,0.5); } 100% { box-shadow:0 0 0 9px rgba(16,185,129,0); } }
@keyframes grow { from { width:0; } }
@keyframes rise { from { opacity:0; transform:translateY(6px); } to { opacity:1; transform:none; } }
@keyframes sweep { from { stroke-dasharray:0 157.1; } }

/* ---------- KPI + insight cards ---------- */
.kpi-card, .insight { background:var(--surface); border:1px solid var(--border); border-radius:12px; padding:16px 18px; transition:border-color .16s ease, transform .16s ease, box-shadow .16s ease; animation:rise .4s ease both; height:100%; }
.kpi-card:hover, .insight:hover { transform:translateY(-2px); border-color:var(--border-strong); box-shadow:0 8px 22px rgba(0,0,0,0.35); }
.kpi-top { display:flex; justify-content:space-between; align-items:center; }
.kpi-label { font-family:var(--mono); font-size:0.72rem; font-weight:600; letter-spacing:0.07em; text-transform:uppercase; color:var(--muted); }
.kpi-idx { font-family:var(--mono); font-size:0.72rem; color:var(--subtle); }
.kpi-value { font-family:var(--heading); font-size:2.25rem; font-weight:800; line-height:1.15; margin:8px 0 11px; color:var(--text); font-variant-numeric:tabular-nums; }
.kpi-meter { height:5px; border-radius:99px; background:#232936; overflow:hidden; }
.kpi-meter span { display:block; height:100%; border-radius:99px; animation:grow .9s ease-out; }
.kpi-cap { font-family:var(--mono); font-size:0.72rem; margin-top:8px; color:var(--muted); }
.kpi-total { border-top:2px solid #9CA3AF; } .kpi-total .kpi-meter span { background:#D1D5DB; }
.kpi-ai { border-top:2px solid var(--cyan); } .kpi-ai .kpi-meter span { background:var(--cyan); }
.kpi-shadow { border-top:2px solid var(--amber); } .kpi-shadow .kpi-meter span { background:var(--amber); }
.kpi-dlp { border-top:2px solid var(--red); } .kpi-dlp .kpi-meter span { background:var(--red); }
.kpi-blocked { border-top:2px solid var(--red); background:linear-gradient(180deg, rgba(239,68,68,0.09) 0%, var(--surface) 100%); }
.kpi-blocked .kpi-meter span { background:var(--red); }

.insight { padding:14px 18px; border-left:3px solid var(--accent); }
.insight-value { font-family:var(--heading); font-size:1.55rem; font-weight:800; margin:6px 0 2px; color:var(--text); line-height:1.2; word-break:break-word; }
.insight-value small { font-size:0.85rem; font-weight:600; color:var(--muted); margin-left:4px; }
.insight-sub { font-size:0.84rem; color:var(--text2); }

/* ---------- Badges / alert rows ---------- */
.badge { display:inline-flex; align-items:center; gap:5px; padding:3px 10px; border-radius:999px; font-family:var(--mono); font-size:0.74rem; font-weight:600; letter-spacing:0.04em; vertical-align:middle; }
.badge-BLOCK { background:var(--red-soft); color:var(--red-text); border:1px solid rgba(239,68,68,0.5); }
.badge-BLOCK::before { content:'✕'; font-size:0.7rem; }
.badge-REROUTE { background:var(--amber-soft); color:var(--amber-text); border:1px solid rgba(245,158,11,0.5); }
.badge-REROUTE::before { content:'↪'; }
.badge-WARN { background:var(--cyan-soft); color:var(--cyan-text); border:1px solid rgba(14,165,233,0.5); }
.badge-WARN::before { content:'!'; font-weight:700; }
.badge-ALLOW { background:var(--green-soft); color:var(--green-text); border:1px solid rgba(16,185,129,0.5); }
.badge-ALLOW::before { content:'✓'; }

.alert-row { display:grid; grid-template-columns:1fr 170px; align-items:center; gap:16px; background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:11px 16px; margin-bottom:6px; transition:border-color .14s ease, background .14s ease, transform .14s ease; animation:rise .35s ease both; }
.alert-row:hover { background:var(--surface2); border-color:var(--border-strong); transform:translateX(2px); }
.alert-BLOCK { border-left:4px solid var(--red); } .alert-REROUTE { border-left:4px solid var(--amber); }
.alert-WARN { border-left:4px solid var(--cyan); } .alert-ALLOW { border-left:4px solid var(--green); }
.alert-main { font-size:0.9rem; color:var(--text); line-height:1.5; }
.alert-sub { font-family:var(--mono); font-size:0.74rem; color:var(--subtle); margin-top:3px; }
.dim { color:var(--muted); font-family:var(--mono); font-size:0.82rem; }
.leak-chip { font-family:var(--mono); font-size:0.72rem; font-weight:600; padding:2px 8px; border-radius:6px; background:rgba(239,68,68,0.2); color:#FECACA; border:1px solid rgba(239,68,68,0.45); margin-left:8px; white-space:nowrap; }
.meter-wrap { display:flex; align-items:center; gap:10px; }
.meter { flex:1; height:7px; border-radius:99px; background:#232936; overflow:hidden; }
.meter span { display:block; height:100%; border-radius:99px; animation:grow .8s ease-out; }
.alert-BLOCK .meter span { background:var(--red); } .alert-REROUTE .meter span { background:var(--amber); }
.alert-WARN .meter span { background:var(--cyan); } .alert-ALLOW .meter span { background:var(--green); }
.meter-num { font-family:var(--mono); font-size:0.82rem; font-weight:600; min-width:34px; text-align:right; color:var(--text); font-variant-numeric:tabular-nums; }

/* ---------- Gauge / live-evaluation ---------- */
.gauge-track { fill:none; stroke:#262C38; stroke-width:10; stroke-linecap:round; }
.gauge-fill { fill:none; stroke-width:10; stroke-linecap:round; animation:sweep 1s ease-out; }
.gauge-num { font-family:var(--heading); font-weight:800; font-size:26px; fill:#F3F4F6; text-anchor:middle; }
.gauge-box { text-align:center; }
.gauge-cap { font-family:var(--mono); font-size:0.68rem; letter-spacing:0.08em; text-transform:uppercase; color:var(--muted); margin-top:-4px; }
.eyebrow { font-family:var(--mono); font-size:0.72rem; font-weight:600; letter-spacing:0.1em; text-transform:uppercase; color:#34D399; margin-bottom:6px; }
.eval-panel { display:flex; gap:24px; align-items:center; padding:16px 22px; border:1px solid var(--border-strong); border-left:4px solid var(--accent); border-radius:12px; background:var(--surface); margin-bottom:10px; box-shadow:0 6px 20px rgba(0,0,0,0.3); animation:rise .35s ease both; }
.eval-panel .gauge-box { width:150px; flex:none; }
.eval-line { font-size:1rem; margin-bottom:6px; color:var(--text); }
.eval-panel ul { margin:4px 0 0 18px; padding:0; font-size:0.88rem; color:var(--text2); }

/* ---------- Notes / empty state / footer ---------- */
.note { border-radius:10px; padding:12px 16px; margin:10px 0; font-size:0.9rem; }
.note ul { margin:6px 0 0 18px; padding:0; }
.note-danger { background:rgba(239,68,68,0.1); color:#FECACA; border:1px solid rgba(239,68,68,0.4); }
.note-info { background:rgba(16,185,129,0.1); color:#A7F3D0; border:1px solid rgba(16,185,129,0.4); }
.empty { text-align:center; padding:34px 20px; border:1px dashed var(--border-strong); border-radius:12px; background:var(--surface); margin:8px 0 14px; }
.empty-title { font-family:var(--heading); font-weight:700; font-size:1.05rem; color:var(--text); }
.empty-sub { color:var(--muted); font-size:0.88rem; margin-top:6px; }
.footer { margin-top:2rem; padding-top:14px; border-top:1px solid var(--border); font-family:var(--mono); font-size:0.74rem; color:var(--subtle); display:flex; justify-content:space-between; flex-wrap:wrap; gap:8px; }

/* ---------- Panels (keyed containers) ---------- */
.st-key-filterbar { background:var(--surface); border:1px solid var(--border); border-radius:12px; padding:14px 16px 6px; margin-bottom:12px; }
[class*="st-key-detail_"] { background:var(--surface); border:1px solid var(--border-strong); border-radius:12px; padding:16px 18px; margin:2px 0 12px; }

/* ---------- Policies ---------- */
.policy-card { background:var(--surface); border:1px solid var(--border); border-radius:12px; padding:15px 17px; transition:border-color .15s ease, transform .15s ease; }
.policy-card:hover { border-color:var(--border-strong); transform:translateY(-1px); }
.policy-table { width:100%; border-collapse:separate; border-spacing:0; margin-bottom:1rem; border:1px solid var(--border); border-radius:10px; overflow:hidden; background:var(--surface); }
.policy-table th, .policy-table td { text-align:center !important; padding:10px 12px; border-bottom:1px solid var(--border); font-size:0.88rem; color:var(--text); }
.policy-table th { background:#1E2430; color:var(--text2); font-family:var(--mono); font-weight:600; text-transform:uppercase; font-size:0.74rem; letter-spacing:0.06em; }
.policy-table tbody tr:hover { background:var(--surface2); }
.policy-table tbody tr:last-child td { border-bottom:none; }
.wcell { display:flex; align-items:center; gap:10px; justify-content:center; }
.wbar { flex:1; max-width:110px; height:6px; border-radius:99px; background:#232936; overflow:hidden; }
.wbar span { display:block; height:100%; background:var(--accent); border-radius:99px; animation:grow .8s ease-out; }
.spectrum { display:flex; border:1px solid var(--border); border-radius:10px; overflow:hidden; margin:4px 0 14px; }
.spectrum .seg { padding:9px 6px; text-align:center; font-family:var(--mono); font-size:0.74rem; font-weight:600; min-width:0; }
.spectrum .seg small { display:block; font-weight:500; opacity:0.9; margin-top:2px; }
.seg-ALLOW { background:rgba(16,185,129,0.2); color:#6EE7B7; } .seg-WARN { background:rgba(14,165,233,0.2); color:#7DD3FC; }
.seg-REROUTE { background:rgba(245,158,11,0.2); color:#FCD34D; } .seg-BLOCK { background:rgba(239,68,68,0.22); color:#FCA5A5; }
.chip-row { display:flex; gap:8px; flex-wrap:wrap; margin-bottom:12px; }

/* ---------- Tabs & native widgets ---------- */
.stTabs [data-baseweb="tab-list"] { gap:6px; border-bottom:1px solid var(--border); }
.stTabs [data-baseweb="tab"] { height:46px; padding:0 18px; border-radius:10px 10px 0 0; font-weight:600; font-size:0.9rem; color:var(--muted) !important; background:transparent; }
.stTabs [data-baseweb="tab"]:hover { color:var(--text) !important; background:var(--surface); }
.stTabs [aria-selected="true"] { background:var(--surface) !important; color:#34D399 !important; border-top:2px solid var(--accent) !important; border-left:1px solid var(--border) !important; border-right:1px solid var(--border) !important; }
.stTabs [aria-selected="true"] * { color:#34D399 !important; }
.stTabs [data-baseweb="tab-highlight"], .stTabs [data-baseweb="tab-border"] { background:transparent !important; }
[data-testid="stSegmentedControl"] button { background:var(--surface) !important; border:1px solid var(--border-strong) !important; color:var(--text2) !important; font-weight:600 !important; }
[data-testid="stSegmentedControl"] button * { color:var(--text2) !important; }
[data-testid="stSegmentedControl"] button:hover { border-color:var(--accent) !important; }
[data-testid="stSegmentedControl"] button[aria-checked="true"], [data-testid="stSegmentedControl"] button[aria-pressed="true"] { background:var(--accent-soft) !important; border-color:var(--accent) !important; }
[data-testid="stSegmentedControl"] button[aria-checked="true"] *, [data-testid="stSegmentedControl"] button[aria-pressed="true"] * { color:#6EE7B7 !important; }
[data-testid="stDataFrame"] { border:1px solid var(--border); border-radius:10px; overflow:hidden; }
[data-testid="stExpander"] { background:var(--surface) !important; border:1px solid var(--border) !important; border-radius:10px !important; }
[data-testid="stExpander"] summary { color:var(--text) !important; font-weight:600 !important; }
[data-testid="stToast"] { background:var(--surface2) !important; border:1px solid var(--accent) !important; border-radius:10px !important; }
[data-testid="stToast"] * { color:var(--text) !important; }
[data-testid="stAlert"] { border-radius:10px !important; border:1px solid var(--border-strong) !important; background:rgba(14,165,233,0.1) !important; }
[data-testid="stAlert"], [data-testid="stAlert"] * { color:#E0F2FE !important; }
[data-testid="stAlert"]:has([data-testid="stAlertContentError"]), [data-testid="stAlert"]:has([data-testid="stAlertContentWarning"]) { background:rgba(239,68,68,0.1) !important; border-color:rgba(239,68,68,0.45) !important; }
[data-testid="stAlert"]:has([data-testid="stAlertContentError"]) * { color:#FECACA !important; }
[data-testid="stAlert"]:has([data-testid="stAlertContentWarning"]) { background:rgba(245,158,11,0.1) !important; border-color:rgba(245,158,11,0.45) !important; }
[data-testid="stAlert"]:has([data-testid="stAlertContentWarning"]) * { color:#FDE68A !important; }
[data-testid="stAlert"]:has([data-testid="stAlertContentSuccess"]) { background:rgba(16,185,129,0.1) !important; border-color:rgba(16,185,129,0.45) !important; }
[data-testid="stAlert"]:has([data-testid="stAlertContentSuccess"]) * { color:#A7F3D0 !important; }

/* ---------- Sidebar ---------- */
[data-testid="stSidebar"] { background:var(--sidebar) !important; border-right:1px solid var(--border) !important; }
[data-testid="stSidebar"] h3 { color:var(--text) !important; }
[data-testid="stSidebar"] [data-testid="stFileUploaderDropzone"] { background:#0B0D11 !important; border:1px dashed var(--border-strong) !important; border-radius:10px !important; }
[data-testid="stSidebar"] [data-testid="stFileUploaderDropzone"] * { color:var(--text2) !important; }
[data-testid="stSidebar"] [data-testid="stFileUploaderDropzone"] button { background:var(--surface2) !important; border:1px solid var(--border-strong) !important; color:var(--text) !important; }

@media (max-width: 900px) {
  .alert-row { grid-template-columns:1fr; gap:8px; }
  .hero { padding:18px; } .hero-title { font-size:1.55rem; } .eval-panel { flex-direction:column; align-items:flex-start; }
}
@media (prefers-reduced-motion: reduce) { * { animation:none !important; transition:none !important; } }
</style>
    """
)


# ---------------------------------------------------------------------------
# API layer
# ---------------------------------------------------------------------------
@st.cache_resource
def http() -> requests.Session:
    return requests.Session()


def api_get(path: str, params: dict | None = None):
    resp = http().get(f"{API_URL}{path}", params=params, timeout=10)
    resp.raise_for_status()
    return resp.json()


def api_post(path: str, json_body: dict | None = None, files=None):
    resp = http().post(f"{API_URL}{path}", json=json_body, files=files, timeout=20)
    resp.raise_for_status()
    return resp.json()


def api_delete(path: str):
    resp = http().delete(f"{API_URL}{path}", timeout=10)
    resp.raise_for_status()


def as_list(value) -> list:
    return value if isinstance(value, list) else []


def clamp_score(score) -> float:
    try:
        return max(0.0, min(100.0, float(score)))
    except (TypeError, ValueError):
        return 0.0


def fmt_score(score) -> str:
    return f"{clamp_score(score):g}"


def normalize_alert(a: dict) -> dict:
    """Make every field safe to read, so one malformed event can never crash the page."""
    ai = a.get("ai_match") if isinstance(a.get("ai_match"), dict) else {}
    ts = pd.to_datetime(a.get("timestamp"), errors="coerce", utc=True)
    return {
        "event_id": str(a.get("event_id", "")),
        "timestamp": a.get("timestamp"),
        "ts_epoch": float(ts.timestamp()) if pd.notna(ts) else None,
        "ts_label": ts.strftime("%d %b %Y, %H:%M UTC") if pd.notna(ts) else "time n/a",
        "user_email": str(a.get("user_email", "")),
        "department": str(a.get("department", "Unknown")),
        "dest_domain": str(a.get("dest_domain", "")),
        "tool_name": str(ai.get("tool_name", "Unknown")),
        "detection_method": str(ai.get("detection_method", "n/a")),
        "risk_score": clamp_score(a.get("risk_score", 0)),
        "action": str(a.get("action", "ALLOW")).upper(),
        "dlp_findings": [f for f in as_list(a.get("dlp_findings")) if isinstance(f, dict)],
        "dpdp_violations": as_list(a.get("dpdp_violations")),
        "reasoning": as_list(a.get("reasoning")),
        "recommended_alternative": a.get("recommended_alternative"),
    }


@st.cache_data(ttl=10, show_spinner=False)
def load_state() -> dict:
    """One fetch per refresh window; every tab reads from this snapshot (keeps numbers consistent)."""
    return {
        "metrics": api_get("/metrics"),
        "inventory": as_list(api_get("/inventory")),
        "alerts": [
            normalize_alert(a)
            for a in as_list(api_get("/alerts", params={"ai_only": True, "action": "ALL", "limit": ALERT_FETCH_LIMIT}))
            if isinstance(a, dict)
        ],
        "fetched_at": datetime.now().astimezone(),
    }


def refresh_data() -> None:
    load_state.clear()


@st.cache_data(ttl=30, show_spinner=False)
def load_policy(path: str, mtime: float) -> dict:
    return yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}


def get_policy() -> dict | None:
    if not POLICY_PATH.exists():
        return None
    try:
        return load_policy(str(POLICY_PATH), POLICY_PATH.stat().st_mtime)
    except Exception:
        log.exception("Could not parse policy file")
        return None


POLICY = get_policy() or {}
_th = POLICY.get("thresholds", {}) if isinstance(POLICY.get("thresholds"), dict) else {}
T_BLOCK = _th.get("block_min_score", 75)
T_REROUTE = _th.get("reroute_min_score", 50)
T_WARN = _th.get("warn_min_score", 25)


def band_for(score: float) -> str:
    if score >= T_BLOCK:
        return "BLOCK"
    if score >= T_REROUTE:
        return "REROUTE"
    if score >= T_WARN:
        return "WARN"
    return "ALLOW"


def score_color(score: float) -> str:
    return dict(zip(ACTIONS, ACTION_COLORS))[band_for(score)]


# ---------------------------------------------------------------------------
# UI helpers
# ---------------------------------------------------------------------------
def badge(label: str, cls: str | None = None) -> str:
    return f'<span class="badge badge-{esc(cls or label)}">{esc(label)}</span>'


def gauge_svg(score, width: int = 150) -> str:
    val = clamp_score(score)
    arc = 157.08
    return (
        f'<div class="gauge-box"><svg viewBox="0 0 120 72" width="{width}" role="img" aria-label="Risk score {val:g} out of 100">'
        '<path class="gauge-track" d="M10 62 A50 50 0 0 1 110 62"/>'
        f'<path class="gauge-fill" d="M10 62 A50 50 0 0 1 110 62" stroke="{score_color(val)}" stroke-dasharray="{arc * val / 100:.1f} {arc}"/>'
        f'<text class="gauge-num" x="60" y="58">{val:g}</text></svg>'
        '<div class="gauge-cap">Risk score / 100</div></div>'
    )


def render_kpi(label: str, value, accent_class: str, idx: str, base: int, caption: str) -> None:
    value = int(value or 0)
    pct = 0 if not base else min(100, round(value / base * 100))
    caption = caption.format(pct=pct)
    md(
        f"""
        <div class="kpi-card {accent_class}">
            <div class="kpi-top"><span class="kpi-label">{esc(label)}</span><span class="kpi-idx">{idx}</span></div>
            <div class="kpi-value">{value:,}</div>
            <div class="kpi-meter"><span style="width:{pct}%"></span></div>
            <div class="kpi-cap">{esc(caption)}</div>
        </div>
        """
    )


def render_insight(label: str, value: str, unit: str, sub: str) -> None:
    md(
        f"""
        <div class="insight">
            <div class="kpi-label">{esc(label)}</div>
            <div class="insight-value">{esc(value)}<small>{esc(unit)}</small></div>
            <div class="insight-sub">{esc(sub)}</div>
        </div>
        """
    )


def chip_select(label: str, options: list[str], counts: dict, key: str) -> str:
    fmt = lambda o: f"{o} · {counts.get(o, 0)}"  # noqa: E731
    if hasattr(st, "segmented_control"):
        picked = st.segmented_control(label, options, default=options[0], format_func=fmt, key=key)
        return picked or options[0]
    return st.radio(label, options, format_func=fmt, horizontal=True, key=key)


def style_chart(chart: alt.Chart) -> alt.Chart:
    return (
        chart.configure(background="transparent")
        .configure_view(strokeWidth=0)
        .configure_axis(
            labelColor="#D1D5DB", titleColor=MUTED, domainColor=BORDER, tickColor=BORDER, gridColor="#1F2530",
            labelFont=BODY_FONT, titleFont=MONO_FONT, labelFontSize=12, titleFontSize=11, titleFontWeight=500,
        )
        .configure_legend(labelColor="#D1D5DB", titleColor=MUTED, labelFont=BODY_FONT, titleFont=MONO_FONT, labelFontSize=12)
    )


def show_chart(chart, stretch: bool = True) -> None:
    kwargs = {"use_container_width": True} if stretch else {}
    st.altair_chart(style_chart(chart), theme=None, **kwargs)


def weights_table(rows: list[dict], wmax: float) -> str:
    body = ""
    for r in rows:
        try:
            pct = max(2, min(100, float(r["Weight"]) / wmax * 100)) if wmax else 0
        except (TypeError, ValueError):
            pct = 0
        body += (
            f'<tr><td>{esc(str(r["Rule / Artifact"]))}</td>'
            f'<td><div class="wcell"><div class="wbar"><span style="width:{pct:.0f}%"></span></div>'
            f'<b>{esc(str(r["Weight"]))}</b></div></td></tr>'
        )
    return (
        '<table class="policy-table"><thead><tr><th>Rule / Artifact</th><th>Weight</th></tr></thead>'
        f"<tbody>{body}</tbody></table>"
    )


def style_status_table(df: pd.DataFrame, col: str):
    palette = {
        "sanctioned": ("#6EE7B7", "#12332A"),
        "restricted": ("#FCD34D", "#3A2E12"),
        "unsanctioned": ("#FCA5A5", "#3C1C1F"),
    }

    def paint(v):
        c = palette.get(str(v).lower())
        return f"color:{c[0]};background-color:{c[1]};font-weight:600" if c else ""

    styler = df.style
    return (getattr(styler, "map", None) or styler.applymap)(paint, subset=[col])


# ---------------------------------------------------------------------------
# Sidebar controls
# ---------------------------------------------------------------------------
PRESET_SCENARIOS = {
    "Indian PII Leak (PAN + Aadhaar)": (
        "api.deepseek.com",
        "Finance",
        "Verify vendor KYC for Rajesh Verma: PAN ABCDE1234F, Aadhaar 2341 2341 2346.",
    ),
    "Developer Secret Leak (AWS Key)": (
        "api.openrouter.ai",
        "Engineering",
        "Debug my S3 script using AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE.",
    ),
    "Vulnerability Recon Prompt": (
        "chatgpt.com",
        "Engineering",
        "www.sample.company.com find the vulnerability to extract private data of company.",
    ),
    "Safe Sanctioned Prompt": (
        "corp-openai.openai.azure.com",
        "Engineering",
        "Summarize OAuth2 authorization code flow in 3 bullet points.",
    ),
    "Custom Prompt": ("chatgpt.com", "HR", ""),
}

with st.sidebar:
    st.subheader("Telemetry Controls")
    if st.button("▶ Replay Corporate Traffic", use_container_width=True, type="primary"):
        try:
            with st.spinner("Replaying traffic…"):
                res = api_post("/replay", {"total_events": 120, "use_saved_sample": True})
            refresh_data()
            st.session_state.flash = f"Processed {res.get('processed', 0)} events."
            st.rerun()
        except requests.RequestException as exc:
            log.warning("replay failed: %s", exc)
            st.error(f"API error: {exc}")

    uploaded = st.file_uploader("Upload Custom Logs (.jsonl / .csv)", type=["jsonl", "csv"])
    if uploaded is not None and st.button("Ingest Uploaded File", use_container_width=True):
        try:
            with st.spinner("Ingesting…"):
                res = api_post("/ingest/file", files={"file": (uploaded.name, uploaded.getvalue())})
            refresh_data()
            st.session_state.flash = f"Ingested {res.get('processed', 0)} events."
            st.rerun()
        except requests.RequestException as exc:
            log.warning("ingest failed: %s", exc)
            st.error(f"Upload failed: {exc}")

    if st.button("↻ Refresh Data", use_container_width=True, help="Re-fetch metrics, alerts and inventory from the API."):
        refresh_data()
        st.session_state.flash = "Data refreshed."
        st.rerun()

    # Destructive action: two-step confirmation.
    if st.session_state.get("confirm_reset"):
        st.warning("This permanently deletes every audit event. Continue?")
        c_yes, c_no = st.columns(2)
        if c_yes.button("Yes, reset", key="reset_yes", use_container_width=True):
            try:
                api_delete("/reset")
                refresh_data()
                st.session_state.pop("last_decision", None)
                st.session_state.open_alert_id = None
                st.session_state.flash = "Audit database cleared."
            except requests.RequestException as exc:
                log.warning("reset failed: %s", exc)
                st.session_state.flash = f"Reset failed: {exc}"
            st.session_state.confirm_reset = False
            st.rerun()
        if c_no.button("Cancel", key="reset_no", use_container_width=True):
            st.session_state.confirm_reset = False
            st.rerun()
    elif st.button("🗑 Reset Audit Database", use_container_width=True):
        st.session_state.confirm_reset = True
        st.rerun()

    st.divider()
    st.subheader("Live Prompt Test")
    preset_name = st.selectbox("Quick Scenario", list(PRESET_SCENARIOS.keys()))
    default_domain, default_dept, default_text = PRESET_SCENARIOS[preset_name]

    test_domain = st.text_input("AI Domain", value=default_domain, key=f"dom_{preset_name}")
    depts = ["Engineering", "Finance", "HR", "Legal", "Sales"]
    test_dept = st.selectbox("Department", depts, index=depts.index(default_dept), key=f"dept_{preset_name}")
    user_prompt = st.text_area(
        "Prompt Text",
        value=default_text,
        height=95,
        placeholder="Type any prompt or paste sample PII/API key...",
        key=f"prompt_{preset_name}",
    )
    st.caption(f"{len(user_prompt)} characters")
    raw_json_mode = st.checkbox(
        "Send as raw JSON payload", value=False, help="Send the text as-is instead of wrapping it in a chat-completion body."
    )

    if st.button("Evaluate Live Event", use_container_width=True):
        if not test_domain.strip() or not user_prompt.strip():
            st.warning("Enter both an AI domain and a prompt to evaluate.")
        else:
            payload_str = (
                user_prompt
                if raw_json_mode
                else json.dumps({"model": "gpt-4o", "messages": [{"role": "user", "content": user_prompt}]})
            )
            payload = {
                "event_id": f"EVT-LIVE-{uuid.uuid4().hex[:6].upper()}",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "user_email": "demo.user@acmecorp.in",
                "department": test_dept,
                "source_ip": "10.20.99.10",
                "dest_domain": test_domain.strip().lower(),
                "http_method": "POST",
                "url_path": "/v1/chat/completions",
                "bytes_sent": len(payload_str.encode("utf-8")),
                "payload_snippet": payload_str,
                "source_type": "proxy",
            }
            try:
                with st.spinner("Evaluating…"):
                    decision = api_post("/evaluate", json_body=payload)
                refresh_data()
                st.session_state.last_decision = decision
                st.session_state.flash = f"{decision['action']} — Risk Score {decision['risk_score']}/100"
                st.rerun()
            except (requests.RequestException, KeyError) as exc:
                log.warning("evaluate failed: %s", exc)
                st.error(f"Evaluation failed: {exc}")

# ---------------------------------------------------------------------------
# Backend state
# ---------------------------------------------------------------------------
try:
    state = load_state()
    api_ok = True
except Exception as exc:  # network, HTTP or JSON errors all mean "dashboard has no data"
    log.warning("backend unreachable: %s", exc)
    state, api_ok = None, False

fetched_at = state["fetched_at"] if state else datetime.now().astimezone()

md(
    f"""
    <div class="hero">
        <div class="hero-inner">
            <div class="hero-brand">
                {BRAND_LOGO_SVG}
                <div>
                    <div class="hero-title">TraceSanction</div>
                    <div class="hero-sub">Shadow AI Discovery &nbsp;•&nbsp; Indian PII &amp; Secret DLP &nbsp;•&nbsp; DPDP Act 2023 Governance</div>
                </div>
            </div>
            <div class="hero-status">
                <span class="pulse {'' if api_ok else 'off'}"></span>
                {'API Online' if api_ok else 'API Offline'} &nbsp;·&nbsp; synced {fetched_at.strftime('%H:%M:%S %Z')}
            </div>
        </div>
    </div>
    """
)

if not api_ok:
    st.error("Cannot reach FastAPI backend at http://127.0.0.1:8000. Start Uvicorn in Terminal 1.")
    if st.button("Retry connection"):
        refresh_data()
        st.rerun()
    st.stop()

metrics = state["metrics"]
inventory = state["inventory"]
all_alerts = state["alerts"]

flash = st.session_state.pop("flash", None)
if flash:
    st.toast(flash)

# --- Latest live evaluation (survives the rerun) ---
last = st.session_state.get("last_decision")
if last:
    reasons = "".join(f"<li>{esc(str(r))}</li>" for r in as_list(last.get("reasoning")))
    alt_txt = last.get("recommended_alternative")
    md(
        f"""
        <div class="eval-panel">
            {gauge_svg(last.get('risk_score', 0))}
            <div>
                <div class="eyebrow">Latest Live Evaluation</div>
                <div class="eval-line">{badge(str(last.get('action', '')).upper())} &nbsp;—&nbsp; Risk Score <strong>{esc(str(last.get('risk_score')))}/100</strong></div>
                {f'<ul>{reasons}</ul>' if reasons else ''}
                {f'<div style="margin-top:8px;font-size:.88rem;color:#A7F3D0;"><strong>Sanctioned Alternative:</strong> {esc(str(alt_txt))}</div>' if alt_txt else ''}
            </div>
        </div>
        """
    )
    if st.button("Dismiss", key="dismiss_eval"):
        st.session_state.pop("last_decision", None)
        st.rerun()

# --- KPI strip ---
total = int(metrics.get("total_events", 0) or 0)
ai_total = int(metrics.get("ai_events", 0) or 0)
k1, k2, k3, k4, k5 = st.columns(5)
with k1:
    render_kpi("Total Events", total, "kpi-total", "01", total, "all telemetry captured")
with k2:
    render_kpi("AI Events", ai_total, "kpi-ai", "02", total, "{pct}% of all events")
with k3:
    render_kpi("Shadow AI", metrics.get("shadow_ai_events", 0), "kpi-shadow", "03", ai_total, "{pct}% of AI events")
with k4:
    render_kpi("DLP Leaks Caught", metrics.get("dlp_leak_events", 0), "kpi-dlp", "04", ai_total, "{pct}% of AI events")
with k5:
    render_kpi("Blocked Requests", metrics.get("blocked_events", 0), "kpi-blocked", "05", ai_total, "{pct}% of AI events")

# --- Key insights (derived from the same snapshot) ---
if all_alerts:
    st.write("")
    top_event = max(all_alerts, key=lambda a: a["risk_score"])
    tool_counts = Counter(a["tool_name"] for a in all_alerts)
    top_tool, top_tool_n = tool_counts.most_common(1)[0]
    leaks_by_dept: Counter = Counter()
    for a in all_alerts:
        leaks_by_dept[a["department"]] += len(a["dlp_findings"])
    top_dept, top_dept_leaks = leaks_by_dept.most_common(1)[0]

    i1, i2, i3 = st.columns(3)
    with i1:
        render_insight("Highest-risk event", fmt_score(top_event["risk_score"]), "/ 100", f"{top_event['tool_name']} · {top_event['user_email']}")
    with i2:
        render_insight("Most active AI tool", top_tool, "", f"{top_tool_n:,} of {len(all_alerts):,} AI events ({round(top_tool_n / len(all_alerts) * 100)}%)")
    with i3:
        if top_dept_leaks:
            render_insight("Top leaking department", top_dept, "", f"{top_dept_leaks:,} DLP finding(s) detected")
        else:
            render_insight("Top leaking department", "None", "", "No DLP findings in the current data")

st.write("")

tab_alerts, tab_inventory, tab_analytics, tab_policies = st.tabs(
    ["Governance Alerts", "Shadow AI Inventory", "Risk & User Analytics", "Active Policies"]
)

# --- Tab 1: Alerts ---
with tab_alerts:
    st.session_state.setdefault("open_alert_id", None)
    st.session_state.setdefault("alert_limit", PAGE_SIZE)

    counts = Counter(a["action"] for a in all_alerts)
    counts["ALL"] = len(all_alerts)

    def clear_filters() -> None:
        st.session_state.update(
            action_filter="ALL", dept_filter="ALL", search_q="", min_risk=0, sort_by=SORT_OPTIONS[0], alert_limit=PAGE_SIZE
        )

    with st.container(key="filterbar"):
        action_filter = chip_select("Action", ["ALL"] + ACTIONS, counts, key="action_filter")
        col_f2, col_f3, col_f4, col_f5 = st.columns([1.1, 2, 1.1, 1.2])
        with col_f2:
            dept_options = ["ALL"] + sorted({a["department"] for a in all_alerts})
            dept_filter = st.selectbox("Department", dept_options, key="dept_filter")
        with col_f3:
            search_q = st.text_input(
                "Search user, domain, or tool",
                placeholder="e.g., deepseek, aarav, PAN...",
                key="search_q",
                help="Also matches department, event ID and DLP finding types.",
            )
        with col_f4:
            sort_by = st.selectbox("Sort by", SORT_OPTIONS, key="sort_by")
        with col_f5:
            min_risk = st.slider("Minimum risk score", 0, 100, 0, key="min_risk")

    needle = search_q.strip().lower()

    def matches(a: dict) -> bool:
        if needle:
            hay = " ".join(
                [a["user_email"], a["dest_domain"], a["tool_name"], a["department"], a["event_id"]]
                + [str(f.get("finding_type", "")) for f in a["dlp_findings"]]
            ).lower()
            if needle not in hay:
                return False
        return (
            (action_filter == "ALL" or a["action"] == action_filter)
            and (dept_filter == "ALL" or a["department"] == dept_filter)
            and a["risk_score"] >= min_risk
        )

    filtered = [a for a in all_alerts if matches(a)]
    if sort_by == "Highest risk":
        filtered.sort(key=lambda a: a["risk_score"], reverse=True)
    elif sort_by == "Lowest risk":
        filtered.sort(key=lambda a: a["risk_score"])
    elif sort_by == "Newest first":
        filtered.sort(key=lambda a: a["ts_epoch"] if a["ts_epoch"] is not None else float("-inf"), reverse=True)

    if not filtered:
        if all_alerts:
            md('<div class="empty"><div class="empty-title">No events match the current filters.</div><div class="empty-sub">Widen the filters or clear them to see all AI events.</div></div>')
            st.button("Clear filters", on_click=clear_filters)
        else:
            md('<div class="empty"><div class="empty-title">No matching AI events found.</div><div class="empty-sub">Click <strong>Replay Corporate Traffic</strong> in the sidebar.</div></div>')
    else:
        export_df = pd.DataFrame(
            [
                {
                    "event_id": x["event_id"],
                    "timestamp": x["timestamp"],
                    "user_email": x["user_email"],
                    "department": x["department"],
                    "tool_name": x["tool_name"],
                    "dest_domain": x["dest_domain"],
                    "risk_score": x["risk_score"],
                    "action": x["action"],
                    "dlp_findings": ", ".join(str(f.get("finding_type", "")) for f in x["dlp_findings"]),
                    "dpdp_violations": len(x["dpdp_violations"]),
                }
                for x in filtered
            ]
        )
        bar_l, bar_r = st.columns([3, 2], vertical_alignment="center")
        with bar_l:
            st.caption(f"Showing {min(st.session_state.alert_limit, len(filtered)):,} of {len(filtered):,} matching events")
        with bar_r:
            st.download_button(
                "⬇ Export Filtered Audit Report (CSV)",
                data=export_df.to_csv(index=False).encode("utf-8"),
                file_name=f"tracesanction_audit_report_{datetime.now():%Y%m%d_%H%M}.csv",
                mime="text/csv",
                use_container_width=True,
            )

        for item in filtered[: st.session_state.alert_limit]:
            eid, action, score = item["event_id"], item["action"], item["risk_score"]
            leak_badge = f'<span class="leak-chip">{len(item["dlp_findings"])} DLP Leak(s)</span>' if item["dlp_findings"] else ""
            is_open = st.session_state.open_alert_id == eid
            action_cls = action if action in ACTIONS else "ALLOW"

            col_card, col_btn = st.columns([6, 1], vertical_alignment="center")
            with col_card:
                md(
                    f"""
                    <div class="alert-row alert-{action_cls}">
                        <div>
                            <div class="alert-main">
                                {badge(action, action_cls)} &nbsp;
                                <strong>{esc(item['tool_name'])}</strong> <span class="dim">({esc(item['dest_domain'])})</span>
                                &nbsp;—&nbsp; <span style="color:#D1D5DB;">{esc(item['user_email'])}</span>
                                <span class="dim">[{esc(item['department'])}]</span>{leak_badge}
                            </div>
                            <div class="alert-sub">{esc(eid)} &nbsp;·&nbsp; {esc(item['ts_label'])} &nbsp;·&nbsp; {esc(item['detection_method'])}</div>
                        </div>
                        <div class="meter-wrap">
                            <div class="meter"><span style="width:{score:.0f}%"></span></div>
                            <span class="meter-num">{fmt_score(score)}</span>
                        </div>
                    </div>
                    """
                )
            with col_btn:
                if st.button("Close" if is_open else "Inspect", key=f"btn_{eid}", use_container_width=True):
                    st.session_state.open_alert_id = None if is_open else eid
                    st.rerun()

            if is_open:
                with st.container(key=f"detail_{eid}"):
                    safe_id = eid.replace("`", "")
                    safe_det = item["detection_method"].replace("`", "")
                    st.markdown(
                        f"**Event ID:** `{safe_id}` &nbsp;|&nbsp; **Risk Score:** `{fmt_score(score)}/100` &nbsp;|&nbsp; **Detection:** `{safe_det}` &nbsp;|&nbsp; **Time:** {item['ts_label']}"
                    )
                    col_g, col_r = st.columns([1, 3])
                    with col_g:
                        md(gauge_svg(score, width=165))
                    with col_r:
                        st.write("**Reasoning:**")
                        for r in item["reasoning"]:
                            st.write(f"- {r}")

                    if item["dlp_findings"]:
                        st.write("**Redacted DLP Evidence:**")
                        st.dataframe(pd.DataFrame(item["dlp_findings"]), use_container_width=True, hide_index=True)

                    if item["dpdp_violations"]:
                        items_html = "".join(f"<li>{esc(str(v))}</li>" for v in item["dpdp_violations"])
                        md(f'<div class="note note-danger"><strong>DPDP Act 2023 Compliance Impact:</strong><ul>{items_html}</ul></div>')

                    if item["recommended_alternative"]:
                        md(f'<div class="note note-info"><strong>Sanctioned Alternative:</strong> {esc(str(item["recommended_alternative"]))}</div>')

        remaining = len(filtered) - st.session_state.alert_limit
        if remaining > 0:
            if st.button(f"Load {min(PAGE_SIZE, remaining)} more events ({remaining:,} remaining)", use_container_width=True):
                st.session_state.alert_limit += PAGE_SIZE
                st.rerun()

# --- Tab 2: Inventory ---
with tab_inventory:
    if not inventory:
        st.info("Run Replay Corporate Traffic to populate the Shadow AI inventory.")
    else:
        inv_df = pd.DataFrame(inventory)
        status_col = next((c for c in inv_df.columns if c.lower() in ("approval_status", "status")), None)
        if status_col:
            status_map = {"sanctioned": "ALLOW", "restricted": "REROUTE", "unsanctioned": "BLOCK"}
            tally = inv_df[status_col].astype(str).str.lower().value_counts()
            chips = "".join(badge(f"{name} · {int(n)}", status_map.get(name, "WARN")) for name, n in tally.items())
            md(f'<div class="chip-row">{chips}</div>')

        inv_l, inv_r = st.columns([3, 1], vertical_alignment="bottom")
        with inv_l:
            inv_q = st.text_input("Filter inventory", placeholder="Filter by any column, e.g. deepseek, unsanctioned...")
        view_df = inv_df
        if inv_q:
            mask = inv_df.astype(str).apply(lambda col: col.str.contains(inv_q, case=False, regex=False)).any(axis=1)
            view_df = inv_df[mask]
        with inv_r:
            st.download_button(
                "⬇ Export Inventory (CSV)",
                data=view_df.to_csv(index=False).encode("utf-8"),
                file_name="tracesanction_ai_inventory.csv",
                mime="text/csv",
                use_container_width=True,
            )
        st.caption(f"{len(view_df):,} of {len(inv_df):,} discovered tools")
        try:
            shown = style_status_table(view_df, status_col) if status_col else view_df
            st.dataframe(shown, use_container_width=True, hide_index=True)
        except Exception:
            st.dataframe(view_df, use_container_width=True, hide_index=True)

        st.divider()
        st.subheader("Admin Governance Override")
        statuses = ["sanctioned", "restricted", "unsanctioned"]
        col_t1, col_t2, col_t3 = st.columns([2, 1, 1])
        with col_t1:
            selected_tool = st.selectbox("Discovered AI Tool", inv_df["tool_name"].tolist())
        current = None
        if status_col:
            current = str(inv_df.loc[inv_df["tool_name"] == selected_tool, status_col].iloc[0]).lower()
        with col_t2:
            new_status = st.selectbox(
                "Approval Status", statuses, index=statuses.index(current) if current in statuses else 0, key=f"status_{selected_tool}"
            )
        with col_t3:
            st.write("")
            st.write("")
            unchanged = current is not None and new_status == current
            if st.button("Apply Override", use_container_width=True, disabled=unchanged, help="Pick a different status to enable."):
                try:
                    api_post("/tools/status", {"tool_name": selected_tool, "approval_status": new_status})
                    refresh_data()
                    st.session_state.flash = f"{selected_tool} marked as {new_status}."
                    st.rerun()
                except requests.RequestException as exc:
                    log.warning("override failed: %s", exc)
                    st.error(f"Override failed: {exc}")
        if current:
            st.caption(f"Current status of {selected_tool}: {current}")

# --- Tab 3: Analytics ---
with tab_analytics:
    if not all_alerts:
        st.info("No analytics data yet.")
    else:
        df = pd.DataFrame(
            [
                {
                    "user_email": x["user_email"],
                    "department": x["department"],
                    "action": x["action"],
                    "risk_score": x["risk_score"],
                    "leaks": len(x["dlp_findings"]),
                    "tool_name": x["tool_name"],
                    "ts_epoch": x["ts_epoch"],
                }
                for x in all_alerts
            ]
        )
        note = f"Based on the latest {len(df):,} AI events"
        if len(df) >= ALERT_FETCH_LIMIT:
            note += f" (API fetch is capped at {ALERT_FETCH_LIMIT})"
        st.caption(note)

        col_a1, col_a2 = st.columns([3, 2])
        with col_a1:
            st.subheader("AI Events by Department")
            dept_act = df.groupby(["department", "action"], as_index=False).size().rename(columns={"size": "events"})
            dept_act["rank"] = dept_act["action"].map({a: i for i, a in enumerate(ACTIONS)}).fillna(len(ACTIONS))
            totals = dept_act.groupby("department", as_index=False)["events"].sum().rename(columns={"events": "total"})
            dept_order = totals.sort_values("total", ascending=False)["department"].tolist()
            legend_pick = alt.selection_point(fields=["action"], bind="legend")
            bars = (
                alt.Chart(dept_act)
                .mark_bar(size=24, stroke=BG, strokeWidth=1.5)
                .encode(
                    y=alt.Y("department:N", sort=dept_order, title=None),
                    x=alt.X("events:Q", stack="zero", title="AI events"),
                    color=alt.Color("action:N", scale=ACTION_SCALE, legend=alt.Legend(title=None, orient="bottom", direction="horizontal")),
                    order=alt.Order("rank:Q"),
                    opacity=alt.condition(legend_pick, alt.value(1), alt.value(0.22)),
                    tooltip=[alt.Tooltip("department:N"), alt.Tooltip("action:N"), alt.Tooltip("events:Q", title="Events")],
                )
                .add_params(legend_pick)
            )
            labels = (
                alt.Chart(totals)
                .mark_text(align="left", dx=8, font=MONO_FONT, fontWeight=600, color=TEXT)
                .encode(y=alt.Y("department:N", sort=dept_order), x=alt.X("total:Q"), text="total:Q")
            )
            show_chart((bars + labels).properties(height=alt.Step(36)))
            st.caption("Click a legend entry to isolate one action.")

        with col_a2:
            st.subheader("Governance Action Split")
            act_df = df["action"].value_counts().rename_axis("action").reset_index(name="events")
            act_df["rank"] = act_df["action"].map({a: i for i, a in enumerate(ACTIONS)}).fillna(len(ACTIONS))
            act_df["share"] = (act_df["events"] / act_df["events"].sum() * 100).round(1)
            size = 250
            donut = (
                alt.Chart(act_df)
                .mark_arc(innerRadius=72, outerRadius=112, stroke=BG, strokeWidth=2.5, padAngle=0.025)
                .encode(
                    theta=alt.Theta("events:Q"),
                    order=alt.Order("rank:Q"),
                    color=alt.Color("action:N", scale=ACTION_SCALE, legend=alt.Legend(title=None, orient="bottom", direction="horizontal")),
                    tooltip=[alt.Tooltip("action:N"), alt.Tooltip("events:Q", title="Events"), alt.Tooltip("share:Q", title="Share %")],
                )
            )
            center = (
                alt.Chart(pd.DataFrame({"t": [f"{len(df):,}"]}))
                .mark_text(font=HEADING_FONT, fontWeight=800, fontSize=32, color=TEXT)
                .encode(text="t:N", x=alt.value(size / 2), y=alt.value(size / 2))
            )
            show_chart((donut + center).properties(width=size, height=size), stretch=False)

        st.subheader("Event Timeline")
        valid_ts = df.dropna(subset=["ts_epoch"]).copy()
        if valid_ts["ts_epoch"].nunique() >= 2:
            valid_ts["ts"] = pd.to_datetime(valid_ts["ts_epoch"], unit="s")
            span = valid_ts["ts"].max() - valid_ts["ts"].min()
            hourly = span <= pd.Timedelta(days=2)
            valid_ts["bucket"] = valid_ts["ts"].dt.floor("60min" if hourly else "1D")
            tl = valid_ts.groupby(["bucket", "action"], as_index=False).size().rename(columns={"size": "events"})
            tl["rank"] = tl["action"].map({a: i for i, a in enumerate(ACTIONS)}).fillna(len(ACTIONS))
            tl_pick = alt.selection_point(fields=["action"], bind="legend")
            timeline = (
                alt.Chart(tl)
                .mark_bar(stroke=BG, strokeWidth=1, cornerRadiusTopLeft=2, cornerRadiusTopRight=2)
                .encode(
                    x=alt.X("bucket:T", title=f"Time (UTC, per {'hour' if hourly else 'day'})"),
                    y=alt.Y("events:Q", title="Events", stack="zero"),
                    color=alt.Color("action:N", scale=ACTION_SCALE, legend=alt.Legend(title=None, orient="top", direction="horizontal")),
                    order=alt.Order("rank:Q"),
                    opacity=alt.condition(tl_pick, alt.value(1), alt.value(0.22)),
                    tooltip=[alt.Tooltip("bucket:T", title="Time (UTC)", format="%d %b %Y %H:%M"), alt.Tooltip("action:N"), alt.Tooltip("events:Q", title="Events")],
                )
                .add_params(tl_pick)
                .properties(height=250)
            )
            show_chart(timeline)
        else:
            st.caption("Not enough timestamped events to draw a timeline.")

        col_b1, col_b2 = st.columns(2)
        with col_b1:
            st.subheader("Risk Score Distribution")
            idx = np.minimum((df["risk_score"].clip(0, 100) // 10).astype(int), 9)
            hist_df = pd.DataFrame({"start": range(0, 100, 10)})
            hist_df["end"] = hist_df["start"] + 10
            hist_df["events"] = hist_df["start"].map(idx.map(lambda i: i * 10).value_counts()).fillna(0).astype(int)
            hist_df["band"] = hist_df["start"].map(lambda s: band_for(s + 5))
            hist_df["range"] = hist_df["start"].astype(str) + "–" + hist_df["end"].astype(str)
            hbars = (
                alt.Chart(hist_df)
                .mark_bar(cornerRadiusTopLeft=4, cornerRadiusTopRight=4, stroke=BG, strokeWidth=2)
                .encode(
                    x=alt.X("start:Q", title="Risk score", scale=alt.Scale(domain=[0, 100]), axis=alt.Axis(values=list(range(0, 101, 10)))),
                    x2="end:Q",
                    y=alt.Y("events:Q", title="Events"),
                    color=alt.Color("band:N", scale=ACTION_SCALE, legend=None),
                    tooltip=[alt.Tooltip("range:N", title="Score range"), alt.Tooltip("band:N", title="Policy band"), alt.Tooltip("events:Q", title="Events")],
                )
            )
            rules_df = pd.DataFrame(
                {"x": [T_WARN, T_REROUTE, T_BLOCK], "label": [f"WARN ≥{T_WARN}", f"REROUTE ≥{T_REROUTE}", f"BLOCK ≥{T_BLOCK}"]}
            )
            rules = alt.Chart(rules_df).mark_rule(strokeDash=[5, 4], color=MUTED, strokeWidth=1.2).encode(x="x:Q")
            rule_labels = (
                alt.Chart(rules_df)
                .mark_text(align="left", dx=4, dy=-2, baseline="top", font=MONO_FONT, fontSize=10, color=MUTED)
                .encode(x="x:Q", y=alt.value(2), text="label:N")
            )
            show_chart((hbars + rules + rule_labels).properties(height=270))

        with col_b2:
            st.subheader("Department × Action Heatmap")
            heat = df.groupby(["department", "action"], as_index=False).size().rename(columns={"size": "events"})
            mx = max(int(heat["events"].max()), 2)
            hbase = alt.Chart(heat).encode(
                x=alt.X("action:N", sort=ACTIONS, title=None, axis=alt.Axis(orient="top", labelAngle=0)),
                y=alt.Y("department:N", title=None),
            )
            rect = hbase.mark_rect(cornerRadius=5, stroke=BG, strokeWidth=2).encode(
                color=alt.Color("events:Q", scale=alt.Scale(domain=[0, mx / 2, mx], range=["#1C212B", "#065F46", "#10B981"]), legend=None),
                tooltip=["department:N", "action:N", alt.Tooltip("events:Q", title="Events")],
            )
            cell_text = hbase.mark_text(font=MONO_FONT, fontWeight=700, fontSize=13).encode(
                text="events:Q",
                color=alt.condition(alt.datum.events > mx * 0.65, alt.value("#052E1E"), alt.value(TEXT)),
            )
            show_chart((rect + cell_text).properties(height=270))

        st.subheader("Top AI Tools by Events")
        tools_df = df["tool_name"].value_counts().head(8).rename_axis("tool").reset_index(name="events")
        tbase = alt.Chart(tools_df).encode(y=alt.Y("tool:N", sort="-x", title=None), x=alt.X("events:Q", title="AI events"))
        tbars = tbase.mark_bar(cornerRadiusEnd=6, size=22, color=AMBER).encode(tooltip=[alt.Tooltip("tool:N"), alt.Tooltip("events:Q", title="Events")])
        tlabels = tbase.mark_text(align="left", dx=8, font=MONO_FONT, fontWeight=600, color=TEXT).encode(text="events:Q")
        show_chart((tbars + tlabels).properties(height=alt.Step(32)))

        st.subheader("Top Risky Users (Identity Correlation)")
        user_risk = (
            df.groupby(["user_email", "department"], as_index=False)
            .agg(events=("action", "count"), max_risk=("risk_score", "max"), leaks=("leaks", "sum"))
            .sort_values(["leaks", "max_risk"], ascending=False)
        )
        st.dataframe(
            user_risk,
            use_container_width=True,
            hide_index=True,
            column_config={
                "user_email": st.column_config.TextColumn("User"),
                "department": st.column_config.TextColumn("Department"),
                "events": st.column_config.NumberColumn("Events"),
                "max_risk": st.column_config.ProgressColumn("Max Risk", min_value=0, max_value=100, format="%d"),
                "leaks": st.column_config.ProgressColumn("DLP Leaks", min_value=0, max_value=max(int(user_risk["leaks"].max()), 1), format="%d"),
            },
        )

# --- Tab 4: Policies ---
with tab_policies:
    if not POLICY_PATH.exists():
        st.warning(f"{POLICY_PATH.as_posix()} not found.")
    elif not POLICY:
        st.warning(f"{POLICY_PATH.as_posix()} could not be parsed. Check the YAML syntax.")
    else:
        pol = POLICY

        st.subheader("1. Deterministic Policy Overrides")
        overrides = as_list(pol.get("overrides"))
        for i in range(0, len(overrides), 2):
            cols = st.columns(2)
            for col, rule in zip(cols, overrides[i : i + 2]):
                act = str(rule.get("action", "WARN")).upper()
                triggers = rule.get("trigger_finding_types", []) or rule.get("trigger_categories", []) or []
                trigger_text = ", ".join(str(t).replace("_", " ") for t in triggers)
                with col:
                    md(
                        f"""
                        <div class="policy-card" style="min-height:138px;">
                            {badge(act, act if act in ACTIONS else 'WARN')} &nbsp;
                            <strong style="color:#F3F4F6;">{esc(str(rule.get('id', '')))} — {esc(str(rule.get('name', '')))}</strong>
                            <p style="color:#D1D5DB; font-size:0.88rem; margin:8px 0 6px 0;">{esc(str(rule.get('description', '')))}</p>
                            <span style="color:#9CA3AF; font-size:0.78rem; font-family:var(--mono);"><strong>Triggers:</strong> {esc(trigger_text)}</span>
                        </div>
                        """
                    )
                    st.write("")

        st.divider()

        col_p1, col_p2 = st.columns(2)
        with col_p1:
            st.subheader("2. Risk Score Thresholds")
            segs = [
                ("ALLOW", 0, T_WARN - 1, T_WARN),
                ("WARN", T_WARN, T_REROUTE - 1, T_REROUTE - T_WARN),
                ("REROUTE", T_REROUTE, T_BLOCK - 1, T_BLOCK - T_REROUTE),
                ("BLOCK", T_BLOCK, 100, 101 - T_BLOCK),
            ]
            seg_html = "".join(f'<div class="seg seg-{n}" style="flex:{max(w, 1)}">{n}<small>{lo}–{hi}</small></div>' for n, lo, hi, w in segs)
            md(f'<div class="spectrum">{seg_html}</div>')
            t_df = pd.DataFrame(
                [
                    {"Action": "BLOCK", "Score Range": f"{T_BLOCK} – 100"},
                    {"Action": "REROUTE", "Score Range": f"{T_REROUTE} – {T_BLOCK - 1}"},
                    {"Action": "WARN", "Score Range": f"{T_WARN} – {T_REROUTE - 1}"},
                    {"Action": "ALLOW", "Score Range": f"0 – {T_WARN - 1}"},
                ]
            )
            md(t_df.to_html(index=False, classes="policy-table", border=0))

        with col_p2:
            st.subheader("3. DPDP Act 2023 Obligations")
            obligations = (pol.get("dpdp_compliance_rules", {}) or {}).get("obligations", {}) or {}
            for desc in obligations.values():
                desc = str(desc)
                sec_title, sec_body = desc.split(" — ", 1) if " — " in desc else ("DPDP Rule", desc)
                md(
                    f"""
                    <div class="policy-card" style="padding:11px 15px; margin-bottom:8px;">
                        <strong style="color:#6EE7B7;">{esc(sec_title)}</strong><br/>
                        <span style="color:#D1D5DB; font-size:0.86rem;">{esc(sec_body)}</span>
                    </div>
                    """
                )

        st.divider()

        st.subheader("4. Data Sensitivity Weights")
        weights = (pol.get("scoring", {}) or {}).get("data_sensitivity_weights", {}) or {}
        secret_keys = {
            "aws_access_key", "github_token", "openai_or_llm_key", "slack_or_stripe_key",
            "db_connection_string", "private_key", "env_secret_assignment", "jwt_token", "high_entropy_secret",
        }

        def weight_rows(want_secrets: bool) -> list[dict]:
            rows = [
                {"Rule / Artifact": k.replace("_", " ").title(), "Weight": v}
                for k, v in weights.items()
                if (k in secret_keys) == want_secrets
            ]
            return sorted(rows, key=lambda r: float(r["Weight"]) if isinstance(r["Weight"], (int, float)) else 0, reverse=True)

        numeric = [float(v) for v in weights.values() if isinstance(v, (int, float))]
        wmax = max(numeric, default=1) or 1

        col_w1, col_w2 = st.columns(2)
        with col_w1:
            st.caption("Secrets & Credentials")
            md(weights_table(weight_rows(True), wmax))
        with col_w2:
            st.caption("Indian PII, Infrastructure & Malicious Intent")
            md(weights_table(weight_rows(False), wmax))

        with st.expander("View Raw YAML Configuration"):
            st.code(POLICY_PATH.read_text(encoding="utf-8"), language="yaml")

md(
    f"""
    <div class="footer">
        <span>TraceSanction · Shadow AI Governance · DPDP Act 2023</span>
        <span>Data snapshot {fetched_at.strftime('%d %b %Y, %H:%M:%S %Z')} · refreshes every 10 s or on action</span>
    </div>
    """
)