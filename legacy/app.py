import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from pathlib import Path
from security_engine import (
    detect_threats, summarize_results, encrypt_file,
    REQUIRED_COLUMNS, generate_demo_logs
)

st.set_page_config(
    page_title="SentinelX | Big Data Security",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ---------------------------- THEME -----------------------------------------
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');
:root { color-scheme: dark; }
html, body, [class*="css"] { font-family: 'Inter', sans-serif; }
.stApp { background: #080f1d; color: #e8eef9; }
[data-testid="stHeader"] { background: rgba(8,15,29,0.92); }
[data-testid="stSidebar"] {
  background: linear-gradient(180deg,#101c30 0%,#0b1424 100%);
  border-right: 1px solid #20324b;
}
.block-container { padding-top: 1.35rem; padding-bottom: 2rem; max-width: 1600px; }
h1,h2,h3 { color: #f2f6ff !important; letter-spacing: -0.03em; }
p, label, .stMarkdown { color: #c4d0e2; }
div[data-testid="stMetric"] {
  background: linear-gradient(145deg,#14243b,#101c30);
  border: 1px solid #243b59; border-radius: 13px;
  padding: 17px 18px; min-height: 115px;
}
div[data-testid="stMetricLabel"] { color:#91a8c5 !important; font-size: .82rem; }
div[data-testid="stMetricValue"] { color:#f4f8ff !important; font-weight:800; }
div[data-testid="stMetricDelta"] { font-size:.78rem; }
div[data-testid="stFileUploader"] {
  background:#101d31; border:1px dashed #355273; border-radius:12px; padding:10px;
}
.stButton > button, .stDownloadButton > button {
  background: linear-gradient(90deg,#1677e8,#20a4e8);
  color:white; border:0; border-radius:9px; font-weight:700;
  min-height:42px; width:100%;
}
.stButton > button:hover, .stDownloadButton > button:hover {
  border:1px solid #7cc7ff; color:white; background:#176fc7;
}
div[data-testid="stDataFrame"] { border:1px solid #263b56; border-radius:10px; }
hr { border-color:#233650; }
.small-muted { color:#7f96b5; font-size:12px; }
.panel {
  background:linear-gradient(145deg,#111f34,#0e1a2d);
  border:1px solid #223852; border-radius:13px; padding:16px 18px;
}
.status-dot { color:#39d98a; font-size:12px; }
div[data-baseweb="select"] > div { background:#12223a; border-color:#29415f; }
</style>
""", unsafe_allow_html=True)

PLOT_BG = "#111f34"
PLOT_PAPER = "#111f34"
GRID = "#263a54"
TEXT = "#c8d5e7"

def style_fig(fig, height=300):
    fig.update_layout(
        height=height, paper_bgcolor=PLOT_PAPER, plot_bgcolor=PLOT_BG,
        font=dict(color=TEXT, family="Inter"),
        margin=dict(l=12,r=12,t=48,b=12),
        title=dict(font=dict(size=15, color="#edf4ff")),
        legend=dict(bgcolor="rgba(0,0,0,0)"),
        xaxis=dict(gridcolor=GRID, zerolinecolor=GRID),
        yaxis=dict(gridcolor=GRID, zerolinecolor=GRID),
    )
    return fig

def login():
    left, center, right = st.columns([1,1.15,1])
    with center:
        st.markdown("<div style='height:9vh'></div>", unsafe_allow_html=True)
        st.markdown("<div class='panel' style='padding:32px'>", unsafe_allow_html=True)
        st.markdown("<h1 style='text-align:center'>🛡️ SentinelX</h1>", unsafe_allow_html=True)
        st.markdown("<p style='text-align:center;color:#8fa8c8'>BIG DATA SECURITY OPERATIONS CENTER</p>", unsafe_allow_html=True)
        with st.form("login_form"):
            username = st.text_input("Username")
            password = st.text_input("Password", type="password")
            submitted = st.form_submit_button("SIGN IN", use_container_width=True)
        st.markdown("<p class='small-muted' style='text-align:center'>Demo access: admin / admin123</p>", unsafe_allow_html=True)
        st.markdown("</div>", unsafe_allow_html=True)
        if submitted:
            if username == st.secrets.get("APP_USERNAME", "admin") and password == st.secrets.get("APP_PASSWORD", "admin123"):
                st.session_state["authenticated"] = True
                st.rerun()
            else:
                st.error("Invalid username or password.")

def make_timeline(df):
    work = df.copy()
    try:
        work["event_time"] = pd.to_datetime(work["timestamp"], errors="coerce")
        work = work.dropna(subset=["event_time"]).set_index("event_time")
        series = work.resample("1min").size().rename("Events").reset_index()
        if not series.empty:
            return style_fig(px.area(series, x="event_time", y="Events", title="Network activity timeline",
                                     color_discrete_sequence=["#20a4e8"]), 300)
    except Exception:
        pass
    work = df.head(30).copy()
    work["Event"] = range(1, len(work)+1)
    return style_fig(px.line(work, x="Event", y="connection_count", title="Connection activity",
                             color_discrete_sequence=["#20a4e8"]), 300)

if not st.session_state.get("authenticated", False):
    login()
    st.stop()

# ---------------------------- SIDEBAR ---------------------------------------
with st.sidebar:
    st.markdown("<h2 style='margin-bottom:0'>🛡️ SentinelX</h2>", unsafe_allow_html=True)
    st.markdown("<p class='small-muted'>SECURITY INTELLIGENCE PLATFORM</p>", unsafe_allow_html=True)
    st.markdown("<div class='panel'><span class='status-dot'>● SYSTEM ONLINE</span><br><span class='small-muted'>Threat engine ready</span></div>", unsafe_allow_html=True)
    page = st.radio("WORKSPACE", ["Security overview", "Threat explorer", "Data protection", "System information"], label_visibility="visible")
    st.divider()
    st.markdown("**DATA SOURCE**")
    st.caption("Upload a network activity CSV or load the built-in synthetic dataset.")
    if st.button("↻ Load demo dataset", use_container_width=True):
        st.session_state["raw_df"] = generate_demo_logs(2500, seed=42)
        st.session_state["source_name"] = "synthetic_demo.csv"
        st.session_state.pop("results", None)
        st.rerun()
    st.markdown("<p class='small-muted'>Required fields</p>", unsafe_allow_html=True)
    st.code("timestamp, src_ip, dst_ip,\nprotocol, bytes, duration,\nfailed_login_count,\nconnection_count", language="text")
    st.divider()
    st.caption("Signed in · Local demo account")
    if st.button("Sign out", use_container_width=True):
        st.session_state.clear()
        st.rerun()

# ---------------------------- HEADER ----------------------------------------
h1, h2 = st.columns([3,1])
with h1:
    st.markdown("<h1 style='margin-bottom:0'>Security Operations Center</h1>", unsafe_allow_html=True)
    st.markdown("<p style='color:#829bb9;margin-top:3px'>BIG DATA ANALYTICS  /  THREAT MONITORING</p>", unsafe_allow_html=True)
with h2:
    st.markdown("<div style='text-align:right;padding-top:18px;color:#7f96b5'>● LIVE ANALYTICS&nbsp;&nbsp; <b style='color:#43d99a'>ACTIVE</b></div>", unsafe_allow_html=True)

# File uploader stays on main view for discoverability
uploaded = st.file_uploader("Import security event logs", type=["csv"], label_visibility="collapsed")
if uploaded is not None:
    try:
        chunks = list(pd.read_csv(uploaded, chunksize=50000))
        st.session_state["raw_df"] = pd.concat(chunks, ignore_index=True)
        st.session_state["source_name"] = uploaded.name
        st.session_state.pop("results", None)
    except Exception as exc:
        st.error(f"CSV could not be read: {exc}")

if "raw_df" not in st.session_state:
    st.markdown("<div class='panel' style='margin-top:14px'><h3>Welcome to SentinelX</h3><p>Load the demo dataset from the sidebar or import a CSV file to start analyzing security events.</p></div>", unsafe_allow_html=True)
    st.stop()

raw = st.session_state["raw_df"]
meta1, meta2, meta3 = st.columns([2,1,1])
meta1.markdown(f"**SOURCE:** `{st.session_state.get('source_name','uploaded.csv')}`")
meta2.markdown(f"**RECORDS:** `{len(raw):,}`")
meta3.markdown(f"**FIELDS:** `{len(raw.columns)}`")

with st.expander("Preview imported records"):
    st.dataframe(raw.head(50), use_container_width=True, height=220)

run1, run2 = st.columns([1,3])
with run1:
    sensitivity = st.select_slider("Detection sensitivity", options=[0.01,0.02,0.03,0.05,0.08,0.10,0.15,0.20], value=0.05,
                                   format_func=lambda x: f"{x:.0%}")
with run2:
    st.markdown("<div style='padding-top:27px'></div>", unsafe_allow_html=True)
    if st.button("▶  RUN THREAT ANALYSIS", type="primary"):
        try:
            with st.spinner("Analyzing event patterns and calculating risk scores..."):
                st.session_state["results"] = detect_threats(raw, contamination=sensitivity)
            st.toast("Threat analysis completed", icon="✅")
        except Exception as exc:
            st.error(str(exc))

if "results" not in st.session_state:
    st.info("Run threat analysis to populate the security dashboard.")
    st.stop()

result = st.session_state["results"]
summary = summarize_results(result)
flagged = result[result["is_threat"]].copy()
high = int((result["risk_level"] == "High").sum())
medium = int((result["risk_level"] == "Medium").sum())
low = int((result["risk_level"] == "Low").sum())

# ---------------------------- PAGE CONTENT ----------------------------------
if page == "Security overview":
    st.markdown("### Executive threat overview")
    a,b,c,d = st.columns(4)
    a.metric("TOTAL EVENTS", f"{summary['total']:,}", "Processed")
    b.metric("THREATS DETECTED", f"{summary['threats']:,}", f"{summary['threat_rate']:.1%} of events")
    c.metric("HIGH RISK", f"{high:,}", "Priority review")
    d.metric("ANOMALY ENGINE", "ONLINE", "Isolation Forest")

    st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)
    left, right = st.columns([1.55,1])
    with left:
        st.plotly_chart(make_timeline(result), use_container_width=True, config={"displayModeBar":False})
    with right:
        risk_df = pd.DataFrame({"Risk level":["High","Medium","Low"],"Events":[high,medium,low]})
        fig = px.pie(risk_df, names="Risk level", values="Events", hole=.66,
                     title="Risk distribution", color="Risk level",
                     color_discrete_map={"High":"#ff5470","Medium":"#f6b94a","Low":"#29c78a"})
        fig.update_traces(textposition="outside", textinfo="percent+label")
        st.plotly_chart(style_fig(fig,300), use_container_width=True, config={"displayModeBar":False})

    lower1, lower2 = st.columns([1,1])
    with lower1:
        proto = result["protocol"].value_counts().rename_axis("Protocol").reset_index(name="Events")
        fig = px.bar(proto, x="Protocol", y="Events", title="Traffic by protocol",
                     color="Protocol", color_discrete_sequence=["#258ee8","#38c6c8","#9477e8"])
        st.plotly_chart(style_fig(fig,270), use_container_width=True, config={"displayModeBar":False})
    with lower2:
        reasons = flagged["detection_reason"].value_counts().head(6).rename_axis("Detection reason").reset_index(name="Count")
        if reasons.empty:
            reasons = pd.DataFrame({"Detection reason":["No threats flagged"],"Count":[0]})
        fig = px.bar(reasons, x="Count", y="Detection reason", orientation="h",
                     title="Top threat indicators", color_discrete_sequence=["#f26b83"])
        st.plotly_chart(style_fig(fig,270), use_container_width=True, config={"displayModeBar":False})

    st.markdown("### Latest priority alerts")
    if flagged.empty:
        st.success("No events were flagged in this analysis.")
    else:
        cols = [c for c in ["timestamp","src_ip","dst_ip","protocol","risk_score","risk_level","detection_reason"] if c in flagged.columns]
        st.dataframe(flagged.sort_values("risk_score", ascending=False)[cols].head(12),
                     use_container_width=True, hide_index=True)

elif page == "Threat explorer":
    st.markdown("### Threat event explorer")
    q1,q2,q3 = st.columns(3)
    with q1:
        risk_filter = st.multiselect("Risk level", ["High","Medium","Low"], default=["High","Medium"])
    with q2:
        protocol_filter = st.multiselect("Protocol", sorted(result["protocol"].dropna().unique().tolist()))
    with q3:
        only_threats = st.checkbox("Show flagged events only", value=True)
    view = result.copy()
    if risk_filter:
        view = view[view["risk_level"].isin(risk_filter)]
    if protocol_filter:
        view = view[view["protocol"].isin(protocol_filter)]
    if only_threats:
        view = view[view["is_threat"]]
    st.caption(f"{len(view):,} matching records")
    st.dataframe(view, use_container_width=True, height=480)
    st.download_button("⬇ Export filtered events", view.to_csv(index=False).encode("utf-8"),
                       "sentinelx_filtered_events.csv", "text/csv")

elif page == "Data protection":
    st.markdown("### Secure analysis export")
    st.markdown("<div class='panel'><b>Fernet authenticated encryption</b><p class='small-muted'>Protects the analysis CSV at rest. Keep the key separate from the encrypted file.</p></div>", unsafe_allow_html=True)
    st.dataframe(pd.DataFrame({"Control":["Encrypted output","Authentication","Key handling"],
                               "Status":["Available","Fernet authenticated encryption","Local demo key file — protect separately"]}),
                 use_container_width=True, hide_index=True)
    if st.button("🔐 ENCRYPT ANALYSIS CSV"):
        try:
            out = Path("output")
            out.mkdir(exist_ok=True)
            csv_path = out / "security_analysis.csv"
            result.to_csv(csv_path, index=False)
            encrypt_file(csv_path, out / "security_analysis.csv.fernet", out / "fernet.key")
            st.success("Encrypted output created in the local output/ directory.")
            st.warning("Do not share or commit output/fernet.key. Store it in a separate secure location.")
        except Exception as exc:
            st.error(f"Encryption failed: {exc}")
    st.download_button("⬇ Download analysis CSV", result.to_csv(index=False).encode("utf-8"),
                       "security_analysis.csv", "text/csv")

elif page == "System information":
    st.markdown("### Detection engine status")
    st.markdown("<div class='panel'><span class='status-dot'>● OPERATIONAL</span><h3>Hybrid threat detection pipeline</h3><p class='small-muted'>Feature preprocessing → Isolation Forest → rule-based indicators → risk score.</p></div>", unsafe_allow_html=True)
    st.write("**Input schema**")
    st.code(", ".join(REQUIRED_COLUMNS))
    st.write("**Detection rules**")
    st.markdown("""
    - Failed login count ≥ 8: possible brute-force behavior.
    - Connection count ≥ 30: possible connection scan.
    - Bytes ≥ 1,000,000 and duration ≤ 0.2 seconds: high-volume short transfer.
    - Isolation Forest: statistically unusual feature combinations.
    """)
    st.warning("This is an academic prototype. An anomaly is not proof of malicious activity. Validate thresholds against a labeled benchmark before drawing research conclusions.")

st.markdown("<hr><p class='small-muted' style='text-align:center'>SENTINELX · BIG DATA SECURITY ANALYTICS · ACADEMIC PROTOTYPE</p>", unsafe_allow_html=True)
