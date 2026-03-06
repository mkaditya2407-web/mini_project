import streamlit as st
import plotly.graph_objects as go
import pandas as pd
from datetime import datetime

from utils import calculate_risk

# --- PAGE CONFIGURATION ---
st.set_page_config(
    page_title="Phishing Threat Defense",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# --- CUSTOM CSS ---
st.markdown("""
<style>
    /* Global Dashboard Styling */
    .stApp {
        background-color: #0e1117;
    }
    h1, h2, h3 {
        color: #e0e6ed;
        font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
    }
    .metric-card {
        background-color: #1e2530;
        border-radius: 10px;
        padding: 20px;
        box-shadow: 0 4px 6px rgba(0,0,0,0.3);
        border: 1px solid #2d3748;
    }
    .risk-critical { color: #ff4b4b !important; font-weight: bold; }
    .risk-medium { color: #ffa421 !important; font-weight: bold; }
    .risk-low { color: #21c354 !important; font-weight: bold; }
    
    .keyword-highlight {
        background-color: #ff4b4b40;
        color: #ffb4b4;
        padding: 0 4px;
        border-radius: 4px;
        border: 1px solid #ff4b4b;
    }
    .url-highlight {
        background-color: #3182ce40;
        color: #90cdf4;
        padding: 0 4px;
        border-radius: 4px;
        border: 1px solid #3182ce;
    }
</style>
""", unsafe_allow_html=True)

# --- HELPER FUNCTIONS ---
def get_color_for_score(score):
    if score < 30: return "#21c354"
    if score < 70: return "#ffa421"
    return "#ff4b4b"

def highlight_text(text, dictionary):
    result = text
    for url in dictionary.get('extracted_urls', []):
        result = result.replace(url, f'<span class="url-highlight">{url}</span>')
    for kw in dictionary.get('flagged_keywords', []):
        # Case insensitive replace for keywords
        import re
        result = re.sub(f'(?i)({kw})', r'<span class="keyword-highlight">\1</span>', result)
    return result

# --- HEADER ---
st.title("🛡️ Threat Defense & Phishing Analysis Center")
st.markdown("Advanced telemetry for real-time communication channels.")
st.divider()

# --- SIDEBAR ---
with st.sidebar:
    st.image("https://img.icons8.com/nolan/256/shield.png", width=80)
    st.subheader("System Status")
    st.success("🟢 ML Engine: Online")
    st.success("🟢 Heuristic Scanner: Online")
    st.info("ℹ️ Live feeds are currently running in simulated sandboxed mode.")
    
    st.divider()
    st.subheader("Recent Threat Activity")
    # Mock data for sidebar history
    hist_data = pd.DataFrame({
        "Channel": ["Email", "SMS", "WhatsApp", "Email"],
        "Risk": ["CRITICAL", "LOW", "MEDIUM", "LOW"],
        "Time": ["10:42 AM", "10:38 AM", "10:15 AM", "09:59 AM"]
    })
    st.dataframe(hist_data, use_container_width=True, hide_index=True)

# --- MAIN LAYOUT ---
col1, space, col2 = st.columns([1.2, 0.1, 1.5])

with col1:
    st.subheader("📡 Input Telemetry")
    
    # Advanced Tabbed Input Interface
    tab_email, tab_sms, tab_wa = st.tabs(["📧 Email Gateway", "📱 SMS Feed", "💬 WhatsApp Node"])
    
    with tab_email:
        st.markdown("**Simulate Email Intercept**")
        email_sender = st.text_input("Sender Address", "unknown@external.net")
        email_subject = st.text_input("Subject", "URGENT Notice")
        email_body = st.text_area("Email Body Payload", height=150, placeholder="Paste email content here...")
        analyze_email = st.button("Analyze Email Payload", use_container_width=True, type="primary")
        
    with tab_sms:
        st.markdown("**Simulate SMS Intercept**")
        sms_sender = st.text_input("Sender Number", "+1 (555) 019-2834")
        sms_body = st.text_area("SMS Message Payload", height=100, placeholder="Paste SMS content here...")
        analyze_sms = st.button("Analyze SMS Payload", use_container_width=True, type="primary")
        
    with tab_wa:
        st.markdown("**Simulate WhatsApp Intercept**")
        wa_sender = st.text_input("Contact / Group", "Unknown Business Account")
        wa_body = st.text_area("WhatsApp Message Payload", height=100, placeholder="Paste WhatsApp content here...")
        analyze_wa = st.button("Analyze WhatsApp Payload", use_container_width=True, type="primary")

# Logic to determine which input to analyze
message_to_analyze = None
channel_analyzed = None

if analyze_email and (email_body or email_subject):
    message_to_analyze = f"Subject: {email_subject}\n\n{email_body}"
    channel_analyzed = "Email"
elif analyze_sms and sms_body:
    message_to_analyze = sms_body
    channel_analyzed = "SMS"
elif analyze_wa and wa_body:
    message_to_analyze = wa_body
    channel_analyzed = "WhatsApp"

with col2:
    st.subheader("🔬 Analysis Results")
    
    if message_to_analyze:
        with st.spinner("Running ML vectors and heuristic engines..."):
            report = calculate_risk(message_to_analyze, channel_analyzed)
            score = report['score']
            color = get_color_for_score(score)
            
            # Top row metrics
            m1, m2, m3 = st.columns(3)
            with m1:
                st.markdown(f"""
                <div class="metric-card">
                    <p style="margin:0; font-size:14px; color:#a0aec0;">Total Risk Score</p>
                    <h2 style="margin:0; color:{color};">{score}/100</h2>
                </div>
                """, unsafe_allow_html=True)
            with m2:
                risk_class = "risk-low" if score < 30 else "risk-medium" if score < 70 else "risk-critical"
                st.markdown(f"""
                <div class="metric-card">
                    <p style="margin:0; font-size:14px; color:#a0aec0;">Assessment</p>
                    <h3 class="{risk_class}" style="margin:0;">{report['level']}</h3>
                </div>
                """, unsafe_allow_html=True)
            with m3:
                st.markdown(f"""
                <div class="metric-card">
                    <p style="margin:0; font-size:14px; color:#a0aec0;">Model Confidence</p>
                    <h3 style="margin:0; color:#cbd5e0;">{report['details']['spam_probability']}</h3>
                </div>
                """, unsafe_allow_html=True)
                
            st.write("")
            
            # Middle layout: Gauge and Breakdown
            g_col, b_col = st.columns([1, 1])
            
            with g_col:
                fig = go.Figure(go.Indicator(
                    mode="gauge+number",
                    value=score,
                    domain={'x': [0, 1], 'y': [0, 1]},
                    gauge={
                        'axis': {'range': [0, 100], 'tickwidth': 1, 'tickcolor': "white"},
                        'bar': {'color': color},
                        'bgcolor': "rgba(0,0,0,0)",
                        'borderwidth': 2,
                        'bordercolor': "#2d3748",
                        'steps': [
                            {'range': [0, 30], 'color': 'rgba(33, 195, 84, 0.1)'},
                            {'range': [30, 70], 'color': 'rgba(255, 164, 33, 0.1)'},
                            {'range': [70, 100], 'color': 'rgba(255, 75, 75, 0.1)'}],
                    }
                ))
                fig.update_layout(height=250, margin=dict(l=20, r=20, t=30, b=20), paper_bgcolor="rgba(0,0,0,0)", font={'color': "white"})
                st.plotly_chart(fig, use_container_width=True)

            with b_col:
                st.markdown("##### ⚠️ Threat Indicators Identified")
                if report['harms']:
                    for harm in report['harms']:
                        st.markdown(f"- ⚠️ {harm}")
                else:
                    st.success("No specific threat vectors identified.")
                    
                st.markdown("##### 🔍 Telemetry Breakdown")
                st.caption(f"**URLs Found:** {len(report['details']['extracted_urls'])}")
                st.caption(f"**Keywords Flagged:** {', '.join(report['details']['flagged_keywords']) if report['details']['flagged_keywords'] else 'None'}")
                st.caption(f"**Payload Size:** {report['details']['message_length']} bytes")

            # Bottom: Payload Highlighting
            st.markdown("##### 📝 Payload Syntax Analysis")
            highlighted = highlight_text(message_to_analyze, report['details'])
            st.markdown(f"""
            <div style="background-color: #1a202c; padding: 15px; border-radius: 8px; font-family: monospace; border-left: 4px solid {color}; line-height: 1.6;">
                {highlighted}
            </div>
            """, unsafe_allow_html=True)

    else:
        st.info("👈 Please input a payload from Email, SMS, or WhatsApp on the left to begin analysis.")
        
        # Idle state graphics placeholder
        st.markdown(f"""
        <div style="height: 300px; display: flex; align-items: center; justify-content: center; border: 1px dashed #4a5568; border-radius: 10px; opacity: 0.5;">
            <h2 style="color: #a0aec0;">System Standing By...</h2>
        </div>
        """, unsafe_allow_html=True)
