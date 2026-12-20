import sys
import time
from pathlib import Path
import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.config import LOG_COLUMNS, LOG_FILE

st.set_page_config(page_title="Sentinel-IoT IDS", page_icon="🛡", layout="wide")

st.markdown("""
<style>
    .stApp { background-color: #0b1120; color: #f1f5f9; }
    .metric-box { background: #1e293b; border-radius: 8px; padding: 16px; border-left: 4px solid #38bdf8; }
    .metric-title { font-size: 11px; font-weight: 700; color: #94a3b8; text-transform: uppercase; }
    .metric-val { font-size: 26px; font-weight: 800; color: #ffffff; }
    .incident-item { background: #1e293b; border-left: 4px solid #ef4444; padding: 10px 14px; border-radius: 4px; margin-bottom: 6px; }
</style>
""", unsafe_allow_html=True)


def load_logs():
    if not LOG_FILE.exists() or LOG_FILE.stat().st_size == 0:
        return pd.DataFrame(columns=LOG_COLUMNS)
    try:
        df = pd.read_csv(LOG_FILE)
        if df.empty:
            return pd.DataFrame(columns=LOG_COLUMNS)
        df["Confidence_Num"] = df["Confidence"].astype(str).str.replace("%", "", regex=False).astype(float)
        df["Packets_Per_Sec"] = pd.to_numeric(df["Packets_Per_Sec"], errors="coerce").fillna(0.0)
        return df
    except Exception:
        return pd.DataFrame(columns=LOG_COLUMNS)


df = load_logs()

st.title("Sentinel-IoT Intrusion Detection Dashboard")
st.caption(f"Status: ONLINE | Last Sync: {time.strftime('%H:%M:%S')}")

total_flows = len(df)
threats = df[df["Status"] == "MALICIOUS"] if not df.empty else pd.DataFrame()
threat_count = len(threats)
avg_conf = df["Confidence_Num"].mean() if not df.empty else 0.0
velocity = df["Packets_Per_Sec"].iloc[-1] if not df.empty else 0.0

c1, c2, c3, c4 = st.columns(4)
c1.markdown(f'<div class="metric-box"><div class="metric-title">Total Flows</div><div class="metric-val">{total_flows}</div></div>', unsafe_allow_html=True)
c2.markdown(f'<div class="metric-box" style="border-left-color:#ef4444;"><div class="metric-title">Threats Detected</div><div class="metric-val" style="color:#f87171;">{threat_count}</div></div>', unsafe_allow_html=True)
c3.markdown(f'<div class="metric-box"><div class="metric-title">Avg Confidence</div><div class="metric-val">{avg_conf:.2f}%</div></div>', unsafe_allow_html=True)
c4.markdown(f'<div class="metric-box"><div class="metric-title">Current Velocity</div><div class="metric-val">{velocity:.1f} pkts/s</div></div>', unsafe_allow_html=True)

st.write("")
left, right = st.columns([2, 1])

with left:
    st.subheader("Traffic Velocity (pkts/s)")
    if not df.empty:
        st.line_chart(df["Packets_Per_Sec"].tail(35), height=240)
    else:
        st.info("Waiting for incoming traffic...")

with right:
    st.subheader("Benign vs Malicious")
    if total_flows > 0:
        ratio = pd.DataFrame({
            "Type": ["Benign", "Malicious"],
            "Count": [total_flows - threat_count, threat_count],
        }).set_index("Type")
        st.bar_chart(ratio, height=240)
    else:
        st.info("No flows yet.")

st.subheader("Recent Threat Alerts")
if threat_count > 0:
    for _, row in threats.tail(5).iloc[::-1].iterrows():
        st.markdown(f"""
        <div class="incident-item">
            <b style="color:#ef4444;">{row['Threat_Type']}</b>
            <span style="float:right;font-size:12px;color:#94a3b8;">{row['Timestamp']}</span><br>
            <span style="font-size:13px;color:#cbd5e1;">Flow #{row['Flow_ID']} | Source: <code>{row['Source_IP']}</code> | Confidence: <b>{row['Confidence']}</b></span>
        </div>
        """, unsafe_allow_html=True)
else:
    st.success("No threats detected.")

time.sleep(1.5)
st.rerun()
