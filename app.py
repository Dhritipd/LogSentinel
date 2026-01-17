import streamlit as st
import pandas as pd
from log_analyzer import analyze_log
from report_generator import generate_report

# -------------------------------------------------
# Page Config
# -------------------------------------------------
st.set_page_config(
    page_title="SOC Security Log Analyzer",
    page_icon="🛡️",
    layout="wide"
)

# -------------------------------------------------
# Custom CSS (Dark SOC Theme)
# -------------------------------------------------
st.markdown("""
<style>
body {
    background-color: #0e1117;
}
.metric-card {
    background-color: #161b22;
    padding: 20px;
    border-radius: 10px;
    text-align: center;
    color: white;
    font-size: 18px;
}
.high {
    color: #ff4b4b;
    font-weight: bold;
}
.medium {
    color: #ffa500;
    font-weight: bold;
}
.low {
    color: #2ecc71;
    font-weight: bold;
}
</style>
""", unsafe_allow_html=True)

# -------------------------------------------------
# Header
# -------------------------------------------------
st.title("🛡️ SOC Security Log Analyzer")
st.caption(
    "Analyze Linux authentication logs to detect, classify, and respond to security incidents."
)
st.markdown("---")

# -------------------------------------------------
# Controls
# -------------------------------------------------
uploaded_file = st.file_uploader(
    "📂 Upload Linux Authentication Log",
    type=["log", "txt"]
)

col1, col2 = st.columns(2)

with col1:
    threshold = st.slider(
        "🔢 Failed Login Threshold",
        min_value=2,
        max_value=10,
        value=3
    )

with col2:
    time_window = st.slider(
        "⏱ Time Window (minutes)",
        min_value=1,
        max_value=30,
        value=5
    )

# -------------------------------------------------
# Main Logic
# -------------------------------------------------
if uploaded_file:
    with open("temp.log", "wb") as f:
        f.write(uploaded_file.getbuffer())

    incidents = analyze_log("temp.log", threshold, time_window)

    # -------------------------------------------------
    # Summary Metrics
    # -------------------------------------------------
    total_incidents = len(incidents)
    high_severity = sum(1 for i in incidents if i["Severity"] == "High")
    unique_ips = len(set(i["IP Address"] for i in incidents))

    m1, m2, m3 = st.columns(3)

    with m1:
        st.markdown(
            f"<div class='metric-card'>🚨<br><b>{total_incidents}</b><br>Total Incidents</div>",
            unsafe_allow_html=True
        )

    with m2:
        st.markdown(
            f"<div class='metric-card'>🔥<br><b>{high_severity}</b><br>High Severity</div>",
            unsafe_allow_html=True
        )

    with m3:
        st.markdown(
            f"<div class='metric-card'>🌐<br><b>{unique_ips}</b><br>Attacking IPs</div>",
            unsafe_allow_html=True
        )

    st.markdown("---")

    # -------------------------------------------------
    # Incident Table
    # -------------------------------------------------
    if incidents:
        st.subheader("🚨 Detected Security Incidents")

        df = pd.DataFrame(incidents)

        def highlight_severity(val):
            if val == "High":
                return "color: #ff4b4b; font-weight: bold"
            elif val == "Medium":
                return "color: #ffa500; font-weight: bold"
            else:
                return "color: #2ecc71; font-weight: bold"

        st.dataframe(
            df.style.applymap(highlight_severity, subset=["Severity"]),
            use_container_width=True
        )

        # -------------------------------------------------
        # Visualization
        # -------------------------------------------------
        st.subheader("📊 Failed Attempts per IP")
        chart_df = df[["IP Address", "Failed Attempts"]].set_index("IP Address")
        st.bar_chart(chart_df)

        # -------------------------------------------------
        # Incident Report Download
        # -------------------------------------------------
        generate_report(incidents)

        with open("incident_report.txt", "rb") as f:
            st.download_button(
                "⬇ Download Incident Report",
                f,
                file_name="incident_report.txt"
            )
    else:
        st.success("✅ No attack patterns detected")
