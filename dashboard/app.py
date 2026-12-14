from datetime import datetime, timezone
from pathlib import Path
import uuid

import pandas as pd
import requests
import streamlit as st
import yaml

API_URL = "http://127.0.0.1:8000"

st.set_page_config(
    page_title="TraceSanction | Shadow AI Governance",
    page_icon="🛡️",
    layout="wide",
)


def api_get(path: str, params: dict | None = None):
    resp = requests.get(f"{API_URL}{path}", params=params, timeout=10)
    resp.raise_for_status()
    return resp.json()


def api_post(path: str, json_body: dict | None = None, files=None):
    resp = requests.post(f"{API_URL}{path}", json=json_body, files=files, timeout=20)
    resp.raise_for_status()
    return resp.json()


st.title("🛡️ TraceSanction — Shadow AI Discovery & Governance")
st.caption("Network/Proxy AI Discovery • Indian PII & Secret DLP • DPDP Act 2023 Compliance")

# --- Sidebar Controls ---
with st.sidebar:
    st.header("Telemetry Controls")
    if st.button("▶ Replay Corporate Traffic", use_container_width=True, type="primary"):
        try:
            res = api_post("/replay", {"total_events": 120, "use_saved_sample": True})
            st.success(f"Processed {res['processed']} events.")
            st.rerun()
        except Exception as exc:
            st.error(f"API error: {exc}")

    uploaded = st.file_uploader("Upload Custom Logs (.jsonl / .csv)", type=["jsonl", "csv"])
    if uploaded is not None and st.button("Ingest Uploaded File", use_container_width=True):
        try:
            res = api_post("/ingest/file", files={"file": (uploaded.name, uploaded.getvalue())})
            st.success(f"Ingested {res['processed']} events from {uploaded.name}.")
            st.rerun()
        except Exception as exc:
            st.error(f"Upload failed: {exc}")

    if st.button("🗑 Reset Audit Database", use_container_width=True):
        requests.delete(f"{API_URL}/reset", timeout=10)
        st.warning("Audit database cleared.")
        st.rerun()

    st.divider()
    st.subheader("Live Prompt Test")
    test_domain = st.text_input("Destination Domain", value="api.deepseek.com")
    test_dept = st.selectbox("Department", ["Engineering", "Finance", "HR", "Legal", "Sales"])
    test_prompt = st.text_area(
        "Outbound Payload",
        value='{"model": "deepseek-chat", "messages": [{"role": "user", "content": "Check PAN ABCDE1234F"}]}',
        height=100,
    )
    if st.button("Evaluate Live Event", use_container_width=True):
        payload = {
            "event_id": f"EVT-LIVE-{uuid.uuid4().hex[:6].upper()}",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "user_email": "analyst.test@acmecorp.in",
            "department": test_dept,
            "source_ip": "10.20.99.10",
            "dest_domain": test_domain,
            "http_method": "POST",
            "url_path": "/v1/chat/completions",
            "bytes_sent": len(test_prompt.encode("utf-8")),
            "payload_snippet": test_prompt,
            "source_type": "proxy",
        }
        try:
            decision = api_post("/evaluate", json_body=payload)
            st.info(f"Action: **{decision['action']}** | Risk Score: **{decision['risk_score']}/100**")
            st.rerun()
        except Exception as exc:
            st.error(f"Evaluation failed: {exc}")

# --- Fetch Backend State ---
try:
    metrics = api_get("/metrics")
    inventory = api_get("/inventory")
except Exception:
    st.error("Cannot reach FastAPI backend at http://127.0.0.1:8000. Start Uvicorn first!")
    st.stop()

# --- KPI Strip ---
c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Total Events", metrics["total_events"])
c2.metric("AI Events", metrics["ai_events"])
c3.metric("Shadow AI Events", metrics["shadow_ai_events"])
c4.metric("DLP Leaks Caught", metrics["dlp_leak_events"])
c5.metric("Blocked Requests", metrics["blocked_events"])

tab_alerts, tab_inventory, tab_analytics, tab_policies = st.tabs(
    ["🚨 Governance Alerts", "🧭 Shadow AI Inventory", "📊 Department Analytics", "📜 Active Policies"]
)

with tab_alerts:
    col_f1, col_f2 = st.columns([1, 3])
    with col_f1:
        action_filter = st.selectbox("Filter Action", ["ALL", "BLOCK", "REROUTE", "WARN", "ALLOW"])
    alerts = api_get("/alerts", params={"ai_only": True, "action": action_filter, "limit": 200})

    if not alerts:
        st.info("No AI events in the database yet. Click **Replay Corporate Traffic** in the sidebar.")
    else:
        for item in alerts[:30]:
            score = item["risk_score"]
            action = item["action"]
            tool = item["ai_match"]["tool_name"]
            leak_badge = f" • {len(item['dlp_findings'])} DLP Leak(s)" if item["dlp_findings"] else ""
            header = f"[{action}] Score {score}/100 | {tool} ({item['dest_domain']}) — {item['user_email']} [{item['department']}]{leak_badge}"

            with st.expander(header, expanded=bool(item["dlp_findings"])):
                st.write("**Reasoning:**")
                for r in item["reasoning"]:
                    st.write(f"- {r}")

                if item["dlp_findings"]:
                    st.write("**Redacted DLP Findings:**")
                    st.dataframe(pd.DataFrame(item["dlp_findings"]), use_container_width=True, hide_index=True)

                if item["dpdp_violations"]:
                    st.error("**DPDP Act 2023 Compliance Impact:**\n" + "\n".join(f"- {v}" for v in item["dpdp_violations"]))

                if item.get("recommended_alternative"):
                    st.success(f"**Sanctioned Alternative:** {item['recommended_alternative']}")

with tab_inventory:
    if not inventory:
        st.info("Run Replay Corporate Traffic to populate the Shadow AI inventory.")
    else:
        inv_df = pd.DataFrame(inventory)
        st.dataframe(inv_df, use_container_width=True, hide_index=True)

        st.subheader("Update Tool Governance Status")
        col_t1, col_t2, col_t3 = st.columns([2, 1, 1])
        with col_t1:
            selected_tool = st.selectbox("Select Discovered Tool", inv_df["tool_name"].tolist())
        with col_t2:
            new_status = st.selectbox("New Status", ["sanctioned", "restricted", "unsanctioned"])
        with col_t3:
            st.write("")
            st.write("")
            if st.button("Apply Override"):
                api_post("/tools/status", {"tool_name": selected_tool, "approval_status": new_status})
                st.success(f"{selected_tool} marked as {new_status}.")
                st.rerun()

with tab_analytics:
    all_ai = api_get("/alerts", params={"ai_only": True, "action": "ALL", "limit": 500})
    if not all_ai:
        st.info("No analytics data yet.")
    else:
        df = pd.DataFrame(
            [
                {
                    "department": x["department"],
                    "action": x["action"],
                    "tool": x["ai_match"]["tool_name"],
                    "risk_score": x["risk_score"],
                }
                for x in all_ai
            ]
        )
        col_a1, col_a2 = st.columns(2)
        with col_a1:
            st.subheader("AI Events by Department")
            st.bar_chart(df["department"].value_counts())
        with col_a2:
            st.subheader("Governance Actions")
            st.bar_chart(df["action"].value_counts())

with tab_policies:
    pol_path = Path("config/policies.yaml")
    if pol_path.exists():
        st.code(pol_path.read_text(encoding="utf-8"), language="yaml")

        